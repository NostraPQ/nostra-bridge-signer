// The split for mainnet: one signer service per server, holding only that server's keys, and the coordinator asking
// them over a private port. A signer service reads both chains itself (its own Nostra node, Robinhood RPC), signs only
// what it sees itself, and halts the vault when a pending batch doesn't match: alone if it holds 2 keys, else together with another
// server that sees the mismatch too (config.peers, lib/brake.js).
//
//   signer service: POST /sign { kind: "in"|"out", index, ... } -> { sig }    GET /health
//                   POST /sign { kind: "release", index, first, count, epoch } -> { part } (the reserve, node 1.2.0: lib/reserve.js)
//                   GET /brake -> { keys, pause, halt } (its own pause or halt part, only while its own watcher sees a mismatch)
//   coordinator:    RemoteSigner (the same methods as a local Signer, async)
import { createServer } from 'node:http';
import { answer, checkDeclared, hasBody, limitServer, readBody, TooLarge } from './http.js';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { Brake, haltSigsFrom } from './brake.js';
import { getJson } from './getjson.js';
import { Blind, BLIND_COINS, CURRENT_S, decide, judge } from './wayback.js';
import { proofValid } from './depositproof.js';
import { callData, entriesHash, haltDigest, hexOf, rpcClient, sendTx, wordsOf } from './evm.js';
import { loadSignerPqKeys, loadSignerSecret } from './keys.js';
import { nostraApi } from './nostra.js';
import { ReserveSigner, loadPqSigners, reserveReader } from './reserve.js';
import { NostraScanner } from './scan.js';
import { Signer } from './signer.js';
import { Store } from './store.js';
import { encode, getBatch, vaultState, VaultReader } from './vault.js';
import { checkFrozen, isMainnet, MAINNET } from './frozen.js';
import { LockCheck } from './lockcheck.js';

const json = v => JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? x.toString() : x));
const hex = b => '0x' + Buffer.from(b).toString('hex');
const HALT_SIGS = 2; // the vault's own number for halt()
export const MAX_LIST_BYTES = 8_000_000; // the deposit list: about 57,000 addresses; the coordinator gives out none above 40,000 (lib/service.js)
export const PROOFS_AT_ONCE = 20; // addresses in one question for proofs (about 7 KB each)

// Was `address` in a payment of a block up to `height`? The node lists only an account's newest 50 payments. When there are more, "more than
// listed" doesn't mean old: anyone can send 51 payments to a new deposit address within a minute, and refusing it would stop the way back for
// everybody. So then this address's payments in the blocks above `height` are counted: any beyond those are older. If a
// payment of its own came while counting, or those blocks were replaced, nothing is decided: the next round asks again. (Another block alone
// changes nothing: after a long time away the counting takes longer than a block, and would never be done.)
export async function usedUpTo({ api, address, height }) {
  const a = await api.account(address);
  const done = a.payments.filter(p => p.height !== null);
  if (done.some(p => p.height <= height)) return true;
  if (Number(a.count) <= done.length) return false;
  const { height: tip } = await api.status();
  let newer = 0, last = null;
  for (let h = height + 1; h <= tip; h++) { last = await api.block(h); newer += last.payments.filter(p => p.from === address || p.to === address).length; }
  const again = await api.account(address);
  if (Number(again.count) !== Number(a.count) || (last && (await api.block(tip)).id !== last.id)) throw new Error(`the chain moved while ${address} was looked up: asking again next round`);
  return Number(a.count) > newer;
}

// The deposit list as the coordinator publishes it (only the coordinator's server holds the deposit seed). A signer keeps the FIRST
// Robinhood address it saw for each deposit address, for good: a later change is refused and logged. A new address must
//   - be PROVEN: its public keys, which hash to it, and their signature over this bridge and its Robinhood address (lib/depositproof.js), so
//     a stranger's address can never be passed off as a deposit address. The list itself stays small: the proofs are asked for
//     apart, for new addresses only, and checked once;
//   - be UNUSED on this server's own node (`usedBefore`);
// and at most `maxNew` new ones are looked at a round and `maxList` kept in all, so a hostile list can't fill this server.
// Without a right proof an address never counts, but it isn't forgotten either: no proof yet, a wrong one (ALARM), or a node or coordinator
// that doesn't answer, and it is asked again next round, while refresh() says the list isn't `complete` and the kept line waits (lib/scan.js
// needsList). So a fault, or someone between here and the coordinator, can hold up the way back while it lasts, but never make this server miss
// a payment and number differently from the others ever after.
// Addresses kept from before deposit proofs stay, whatever happens: dropping one would renumber the bridge-outs. They are proven the same way, and
// /health counts those that aren't (`unproven`).
//   proofs: async (addresses, timeoutMs) -> their proofs, in any order, some may be missing.  bridge: { chainId, vault, genesis }
const DEPOSIT = /^0x[0-9a-f]{64}$/, ROBINHOOD = /^0x[0-9a-f]{40}$/i;
export class TrustedDeposits {
  constructor({ store, name = 'deposits-seen', log = () => {}, usedBefore = async () => false, proofs, bridge, verify = proofValid, maxNew = 60, maxList = 100_000 }) {
    if (typeof proofs !== 'function' || !bridge) throw new Error('a deposit list needs its proofs');
    Object.assign(this, { store, name, log, usedBefore, proofs, bridge, verify, maxNew, maxList });
    this.late = new Set(); // refused for good: already used before this server heard of them
    this.list = store?.get(name, []) ?? []; // [{ deposit, robinhood, proven }]
    this.byDeposit = new Map(this.list.map(d => [d.deposit, d.robinhood]));
    this.asked = new Map(); // address -> the round it was last looked at: those that wait longest go first
    this.rounds = 0;
    this.wrong = new Set(); // addresses whose proof is wrong: said once
    this.waiting = 0; // listed, and not decided yet
    this.unsaved = false;
  }
  get unproven() { return this.list.filter(d => !d.proven).length; }
  // Checks proofs for `entries`: a map address -> true, false (wrong) or undefined (none yet). `why`: the first thing that went wrong.
  async _prove(entries, asksUntil = Infinity) {
    const result = new Map();
    let why = null;
    for (let i = 0; i < entries.length; i += PROOFS_AT_ONCE) {
      if (Date.now() >= asksUntil) { why = 'the coordinator is slow: the rest of the new deposit addresses in the next rounds'; break; }
      const some = entries.slice(i, i + PROOFS_AT_ONCE), got = new Map();
      try {
        const answer = await this.proofs(some.map(d => d.deposit), Math.min(15_000, Math.max(1, asksUntil - Date.now())));
        if (!Array.isArray(answer)) throw new Error('not a list');
        for (const p of answer.slice(0, some.length)) if (typeof p?.deposit === 'string') got.set(p.deposit, p);
      } catch (error) { why = `the proofs of new deposit addresses can't be read: ${error.message}`; break; }
      for (const d of some) if (got.has(d.deposit)) result.set(d.deposit, this.verify(got.get(d.deposit), this.bridge, { deposit: d.deposit, robinhood: d.robinhood.toLowerCase() }));
      await new Promise(ok => setImmediate(ok)); // let /health and /brake answer in between
    }
    return { result, why };
  }
  // Returns { complete, why, accepted }: complete when every well-formed address of `list` is accepted or refused for good.
  // `asksUntil`: no more questions to the coordinator after it; `until`: no more new addresses looked at (readDeposits).
  async refresh(list, { until = Infinity, asksUntil = Infinity } = {}) {
    if (!Array.isArray(list)) throw new Error('the coordinator\'s deposit list is not a list');
    this.rounds++;
    let why = null;
    const accepted = [];
    const fresh = new Map();
    for (const d of list) {
      if (typeof d?.deposit !== 'string' || typeof d.robinhood !== 'string' || !DEPOSIT.test(d.deposit) || !ROBINHOOD.test(d.robinhood)) continue;
      const seen = this.byDeposit.get(d.deposit);
      if (seen !== undefined) { if (seen.toLowerCase() !== d.robinhood.toLowerCase()) this.log(`deposit ${d.deposit} was ${seen}, the coordinator now says ${d.robinhood}: kept the first`); continue; }
      if (!this.late.has(d.deposit) && !fresh.has(d.deposit)) fresh.set(d.deposit, { deposit: d.deposit, robinhood: d.robinhood });
    }
    for (const a of this.asked.keys()) if (!fresh.has(a)) this.asked.delete(a);
    const room = Math.max(0, Math.min(this.maxNew, this.maxList - this.list.length, this.maxList - this.late.size));
    const turn = [...fresh.values()].sort((a, b) => (this.asked.get(a.deposit) ?? 0) - (this.asked.get(b.deposit) ?? 0)).slice(0, room);
    for (const d of turn) this.asked.set(d.deposit, this.rounds);
    try {
      const { result, why: noProofs } = await this._prove(turn, asksUntil);
      why = noProofs;
      for (const d of turn) {
        const proof = result.get(d.deposit);
        if (proof === undefined) { why ??= `no proof yet that ${d.deposit} is a deposit address: it doesn't count until then`; continue; }
        if (!proof) {
          why = `ALARM: the proof that ${d.deposit} is a deposit address is WRONG: it doesn't count, and the way back waits`;
          if (!this.wrong.has(d.deposit) && this.wrong.size < 1000) { this.wrong.add(d.deposit); this.log(`${why}. Someone listed an address they hold no keys of, or changed the list on its way`); }
          continue;
        }
        if (Date.now() >= until) { why ??= 'no time left in this round: the rest of the new deposit addresses in the next ones'; continue; }
        let used;
        try { used = await this.usedBefore(d.deposit); } catch (error) { why ??= error.message; continue; }
        if (used) {
          this.late.add(d.deposit); fresh.delete(d.deposit);
          this.log(`ALARM: the coordinator lists ${d.deposit} as a deposit address, but it was already used before this server heard of it: refused`);
          continue;
        }
        const robinhood = d.robinhood.toLowerCase();
        this.byDeposit.set(d.deposit, robinhood);
        this.wrong.delete(d.deposit);
        this.list.push({ deposit: d.deposit, robinhood, proven: true });
        fresh.delete(d.deposit);
        accepted.push(d.deposit);
        this.unsaved = true;
      }
      // The addresses kept from before deposit proofs, in what is left of this round.
      if (!why) {
        const old = this.list.filter(d => !d.proven && !this.wrong.has(d.deposit)).slice(0, Math.max(0, this.maxNew - turn.length));
        const { result: kept } = await this._prove(old, asksUntil);
        for (const d of old) {
          const proof = kept.get(d.deposit);
          if (proof) { d.proven = true; this.unsaved = true; }
          else if (proof === false) { this.wrong.add(d.deposit); this.log(`ALARM: ${d.deposit}, kept as a deposit address since before deposit proofs, has a WRONG proof: the coordinator may not hold its keys`); }
        }
      }
    } finally { if (this.unsaved) { this.store?.set(this.name, this.list); this.unsaved = false; } } // (a write that fails is tried again next round)
    this.waiting = fresh.size;
    if (fresh.size && !why) why = this.list.length >= this.maxList || this.late.size >= this.maxList ? `ALARM: this server keeps at most ${this.maxList} deposit addresses: ${fresh.size} listed ones don't count` : `${fresh.size} new deposit addresses left for the next rounds`;
    return { complete: fresh.size === 0, why, accepted };
  }
  robinhoodOf(deposit) { return this.byDeposit.get(deposit); }
}

// A round's reading of the deposit list, all of it within about `limitMs`, so a slow or hostile coordinator can't hold up what comes after
// it in the round: the coins, the vault's batches and the reserve. The coordinator is asked nothing more once three
// quarters of the time are gone; the rest is for looking the new addresses up on this server's own node. What was decided by then is kept
// and saved, and the next round goes on from there. Until the whole list is through, the kept line waits as if it hadn't been read.
export async function readDeposits({ url, nostra, deposits, scanner, limitMs = 60_000 }) {
  const start = Date.now(), until = start + limitMs, asksUntil = start + limitMs * 0.75;
  const { height } = await nostra.status(); // before the list is asked for: an address that isn't in it can only be paid in a later block
  const list = await getJson(`${url}/deposits`, { timeoutMs: Math.min(15_000, Math.max(1, asksUntil - Date.now())), maxBytes: MAX_LIST_BYTES }).answer;
  // After a time away there can be more new addresses than one refresh() looks at: on, as long as each brings some (at most 600 a round).
  let done = null;
  for (let i = 0; i < 10 && !done?.complete && (done === null || (done.accepted.length && Date.now() < asksUntil)); i++) {
    done = await deposits.refresh(list.deposits, { until, asksUntil });
    for (const a of done.accepted) scanner.toLook.add(a);
  }
  if (done.complete) { scanner.toLook.clear(); scanner.listedTo = Math.max(scanner.listedTo, height); return; } // (every waiting block is read again now)
  for (const a of scanner.toLook) { if (Date.now() >= until) break; await scanner.lookAgain(a); scanner.toLook.delete(a); }
  throw new Error(done.why);
}

export class RemoteSigner {
  constructor({ index, address, url, timeoutMs = 20_000 }) { Object.assign(this, { index, address, url: url.replace(/\/$/, ''), timeoutMs }); this.lastSigned = null; }
  async _post(body, timeoutMs = this.timeoutMs) {
    const response = await fetch(`${this.url}/sign`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: json({ index: this.index, ...body }), signal: AbortSignal.timeout(timeoutMs) });
    const answer = await response.json().catch(() => ({}));
    if (!response.ok || !(answer.sig || answer.part)) throw new Error(`signer ${this.index}: ${answer.error ?? response.status}`);
    this.lastSigned = { what: body.kind, at: Math.floor(Date.now() / 1000) };
    return answer.part ?? Buffer.from(answer.sig.replace(/^0x/, ''), 'hex');
  }
  // The reserve (node 1.2.0): this signer's post-quantum part of a release batch, as JSON { index, lattice, hash }.
  // Up to 90 s: a 2-key server signs two post-quantum parts one after the other (about 7 s each under its 25% CPU cap), after a fresh read.
  signRelease({ first, count, epoch }) { return this._post({ kind: 'release', first, count, epoch }, 90_000); }
  signIn(number, lock) { return this._post({ kind: 'in', number, nostraAddress: lock.nostraAddress, nUnits: lock.nUnits }); }
  signOut({ epoch, first, entries }) { return this._post({ kind: 'out', epoch, first, entries: entries.map(e => ({ to: e.to, nUnits: e.nUnits })) }); }
  signHalt() { throw new Error('remote signers halt by themselves'); }
}

// Every lock checked again before signing (lib/lockcheck.js): on this server's RPC, plus the extra Robinhood Chain
// sources listed one per line in config.reserve.check.extraFile (a systemd credential: their URLs carry provider keys); with
// fewer than check.minSources it signs nothing. On mainnet the check with the vault's pinned code is required. The signer service
// and tools/lockcheck-now.mjs (the deploy's check before it updates anything) build it here, the same way.
export async function lockCheckFor(config, rpc, d) {
  const check = config.reserve?.check ?? {};
  const credential = f => (f.startsWith('$CREDENTIALS_DIRECTORY/') ? resolve(process.env.CREDENTIALS_DIRECTORY ?? '/nonexistent', f.slice(23)) : resolve(config.dir, f));
  const extraFile = check.extraFile ? credential(check.extraFile) : null;
  const extra = extraFile && existsSync(extraFile) ? readFileSync(extraFile, 'utf8').split('\n').map(s => s.trim()).filter(s => /^https:\/\//.test(s) || /^http:\/\/127\.0\.0\.1[:/]/.test(s)) : []; // https, or this machine (tests)
  const sources = [{ name: 'its RPC', rpc }, ...extra.map((u, i) => ({ name: `extra source ${i + 1} (${new URL(u).host})`, rpc: rpcClient(u) }))];
  if (isMainnet(d.vault) && check.codeHash !== MAINNET.codeHash) throw new Error('mainnet: config.reserve needs check.codeHash, the vault\'s pinned code (lib/frozen.js)');
  const lockCheck = new LockCheck({ sources, vault: d.vault, codeHash: check.codeHash ?? null, minSources: check.minSources ?? 1 });
  for (const s of sources.slice(1)) if (Number(await s.rpc.chainId()) !== config.chainId) throw new Error(`${s.name} is not chain ${config.chainId}`);
  return { lockCheck, sources };
}

// One server's signer service. config: { dir, rhRpc, chainId, deployment, confirmBlocks | confirmTag, nostraApi,
// coordinatorUrl, keys: [{ index, file }], depth, feeCoins, minCoins, maxCoins, host, port, stateDir, pollMs, haltWith, peers }
// haltWith: the key of this server that pays a halt's gas (it needs a little ETH on Robinhood Chain); without it this server can only
// give its signature. peers: the other signer services' addresses, for the brakes (needed when a server holds 1 key).
export async function startSignerService(config, { log = console.log } = {}) {
  const store = new Store(resolve(config.dir, config.stateDir ?? 'state'));
  const rpc = rpcClient(config.rhRpc);
  const nostra = nostraApi(config.nostraApi);
  const d = config.deployment;
  const chainId = Number(await rpc.chainId());
  if (chainId !== config.chainId) throw new Error(`Robinhood RPC is chain ${chainId}, not ${config.chainId}`);
  const status = await nostra.status();
  const genesis = '0x' + status.genesis;
  const onVault = '0x' + wordsOf(await rpc.ethCall(d.vault, callData('nostraGenesis()')))[0].toString(16).padStart(64, '0');
  if (onVault !== genesis) throw new Error(`the vault pays for ${onVault}, this node is on ${genesis}`);
  const vaultSigners = wordsOf(await rpc.ethCall(d.vault, callData('signers()'))).map(w => '0x' + w.toString(16).padStart(40, '0'));

  const vaultReader = new VaultReader({ rpc, vault: d.vault, fromBlock: d.fromBlock, confirm: config.confirmBlocks ?? 240, confirmTag: config.confirmTag, store });
  const mainnet = isMainnet(d.vault);
  if (mainnet && String(d.payer).toLowerCase() !== MAINNET.payer) throw new Error(`mainnet: deployment.json names payout account ${d.payer}, not ${MAINNET.payer}`);
  // The way back's coins are never used again (lib/scan.js). On mainnet always; elsewhere when config.wayBack = { payer, payerUntil } says so.
  const coinWatch = mainnet ? { payer: MAINNET.payer, payerUntil: MAINNET.payerUntil, known: config.wayBackKnown } : config.wayBack;
  const params = { depth: config.depth, fromHeight: config.fromHeight ?? d.nostraFromHeight, feeCoins: config.feeCoins, minCoins: config.minCoins, maxCoins: config.maxCoins, ...(coinWatch && { watch: coinWatch }) };
  // A new deposit address must be unused on this server's node up to the block it has numbered (a payment made a moment ago is newer).
  const usedBefore = address => usedUpTo({ api: nostra, address, height: scanner.height });
  const coordinatorUrl = config.coordinatorUrl.replace(/\/$/, '');
  const proofs = async (addresses, timeoutMs) => (await getJson(`${coordinatorUrl}/deposits/proofs?of=${addresses.join(',')}`, { timeoutMs, maxBytes: 200_000 }).answer).proofs;
  const deposits = new TrustedDeposits({ store, log, usedBefore, proofs, bridge: { chainId, vault: d.vault, genesis } });
  checkFrozen(params, d.vault); // mainnet: fee, min, max and start height never change (lib/frozen.js)
  const scanner = new NostraScanner({ api: nostra, deposits, params, store, needsList: true });
  const keys = new Map();
  for (const { index, file } of config.keys) {
    const path = file.startsWith('$CREDENTIALS_DIRECTORY/') ? resolve(process.env.CREDENTIALS_DIRECTORY ?? '/nonexistent', file.slice(23)) : resolve(config.dir, file);
    const secret = loadSignerSecret(path, index);
    const signer = new Signer({ index, secret, chainId, vault: d.vault, genesis, vaultReader, scanner });
    if (signer.address.toLowerCase() !== vaultSigners[index]) throw new Error(`key file ${index} is not the vault's signer ${index}`);
    keys.set(index, { signer, secret });
  }
  const brake = new Brake({ keys: [...keys.keys()], peers: config.peers ?? [], log });
  // The reserve's way in (config.reserve, node 1.2.0): the same keys' post-quantum halves, checked against the 8 public keys.
  let reserve = null;
  if (config.reserve) {
    const pqSigners = loadPqSigners(resolve(config.dir, config.reserve.pqSigners ?? 'pq-signers.json'));
    const held = new Map();
    for (const { index, file } of config.keys) {
      const path = file.startsWith('$CREDENTIALS_DIRECTORY/') ? resolve(process.env.CREDENTIALS_DIRECTORY ?? '/nonexistent', file.slice(23)) : resolve(config.dir, file);
      const pq = loadSignerPqKeys(path, index);
      if (Buffer.compare(Buffer.from(pq.lattice.publicKey), Buffer.from(pqSigners[index].lattice)) || Buffer.compare(Buffer.from(pq.hash.publicKey), Buffer.from(pqSigners[index].hash))) throw new Error(`key file ${index} is not the bridge rule's signer ${index}`);
      held.set(index, pq);
    }
    const { lockCheck, sources } = await lockCheckFor(config, rpc, d);
    reserve = new ReserveSigner({ held, read: reserveReader({ nostra, pqSigners, vault: d.vault, chainId: config.chainId }), vaultReader, nostra, payAlso: (config.nostraPayAlso ?? []).map(u => nostraApi(u)), lockCheck, brake, log });
    log(`reserve: every lock checked on ${sources.length} Robinhood Chain source(s) (${lockCheck.minSources} needed)`);
  }
  const health = { rounds: 0, lastRound: null, lastError: null, halts: [] };

  // The watcher: every unpaid batch must hold exactly the next bridge-outs this server sees on its own node (lib/wayback.js), and no coin of
  // the way back may have been used again (lib/scan.js).
  const blind = new Blind({ maxCoins: config.blindCoins ?? BLIND_COINS, store });
  const said = new Map(); // batch id -> what was last logged about it
  const entriesOf = b => {
    const queued = vaultReader.outs(), entries = [];
    for (let n = b.first; n < b.first + b.count; n++) { const q = queued.get(n); if (!q || q.batchId !== b.id) return null; entries.push({ to: q.to, nUnits: q.nUnits }); }
    return hexOf(entriesHash(entries)) === b.entriesHash ? entries : null;
  };
  const nodeCurrent = now => scanner.tipTime !== null && now - scanner.tipTime <= (config.nodeCurrentS ?? CURRENT_S);
  const wayBack = (now = Math.floor(Date.now() / 1000)) => ({ // for /health
    coinWatch: Boolean(coinWatch), nodeCurrent: nodeCurrent(now), tipAge: scanner.tipTime === null ? null : now - scanner.tipTime, letPassUnchecked: Number(blind.total() / 100_000_000n), refusedDeposits: deposits.late.size,
    deposits: deposits.list.length, unproven: deposits.unproven, wrongProofs: deposits.wrong.size, waitingDeposits: deposits.waiting, listCurrent: !scanner.held, reused: scanner.reused.slice(-5),
  });
  let listOldSince = null;
  const watch = async () => {
    const now = Math.floor(Date.now() / 1000);
    const node = nodeCurrent(now);
    const current = node && !scanner.held; // without the whole deposit list for an hour it can't tell either
    if (scanner.reused.length && !said.has('reused')) { said.set('reused', true); log(`watch: ALARM: COINS OF THE WAY BACK WERE USED AGAIN, this server signs no way back: ${JSON.stringify(scanner.reused.slice(-5))}`); }
    const st = await vaultState(rpc, d.vault, d.token);
    if (st.halted || st.paused) { brake.clear('halt'); return; }
    // With its own node up to date and only the list missing, nothing may pass unchecked: whoever holds the coordinator's server decides what the list says.
    // (`held` counts blocks: after a long stop it is true at once, when one question fails. So it halts for this only after 10 minutes of it.)
    listOldSince = node && !current ? (listOldSince ?? now) : null;
    const cant = node && !current ? { settling: now - listOldSince < Math.min(600, st.hold / 6), behind: 'THE DEPOSIT LIST IS OLD ON THIS SERVER', repair: 'its way to the coordinator', blind: new Blind({ maxCoins: 0 }) } : {};
    const { numbered, near } = scanner.outs();
    // What was let pass unchecked is checked once this node is up to date again.
    if (current) for (const id of [...blind.let.keys()].filter(id => id < st.batchesPaid || id >= st.batchCount)) {
      if (id >= st.batchCount) { blind.done(id); continue; } // voided
      const b = await getBatch(rpc, d.vault, id);
      if (judge({ batch: b, numbered, near }) === 'right') { blind.done(id); log(`watch: batch ${id}, let pass unchecked, was right`); } else if (said.get(id) !== 'wrong') { said.set(id, 'wrong'); log(`watch: ALARM: batch ${id}, let pass unchecked, was FALSE`); }
    }
    let unsure = false;
    for (let id = st.batchesPaid; id < st.batchCount; id++) {
      const b = await getBatch(rpc, d.vault, id);
      const verdict = judge({ batch: b, entries: entriesOf(b), numbered, near });
      if (verdict === 'right') blind.done(id);
      const { act, why } = scanner.reused.length ? { act: 'halt', why: 'coins of the way back were used again' } : decide({ verdict, batch: b, hold: st.hold, now, current, blind, ...cant });
      if (act === 'ok') continue;
      if (act !== 'halt') {
        unsure = true;
        const what = `${act}${why.startsWith('ALARM')}`;
        if (said.get(id) !== what) { said.set(id, what); log(`watch: batch ${id}: ${why}`); }
        continue;
      }
      log(`watch: batch ${id}: ${why}`);
      const digest = haltDigest({ chainId, vault: d.vault, epoch: st.epoch });
      const own = [...keys.values()].slice(0, HALT_SIGS).map(k => k.signer.signHalt(st.epoch));
      brake.show('halt', st.epoch, own.map(hex));
      const sigs = await brake.gather('halt', st.epoch, own, HALT_SIGS, (got, offered) => haltSigsFrom(got, offered, { digest, signers: vaultSigners, need: HALT_SIGS }));
      if (sigs.length < HALT_SIGS) { log(`watch: ALARM, not halted yet: ${sigs.length} of the ${HALT_SIGS} signatures a halt needs (its own is shown to the other signer servers; asking again next round)`); return; }
      if (config.haltWith === undefined) { log('watch: ALARM: the 2 halt signatures are there, but no key of this server pays gas (haltWith): another server must send the halt'); return; }
      const r = await sendTx(rpc, keys.get(config.haltWith).secret, { to: d.vault, data: encode.halt(sigs) });
      health.halts.push({ batch: id, tx: r.transactionHash, at: Math.floor(Date.now() / 1000) });
      log(`watch: HALTED the vault, tx ${r.transactionHash}`);
      return;
    }
    if (!unsure) brake.clear('halt'); // unsure (its bridge-outs are old): a signature already shown stays
  };

  let running = Promise.resolve();
  const roundOnce = async () => {
    let roundError = null;
    for (const [name, step] of [
      ['vault', () => vaultReader.sync()],
      ['deposits', () => readDeposits({ url: coordinatorUrl, nostra, deposits, scanner })],
      ['nostra', () => scanner.sync()],
      ['watch', () => watch()],
      ...(reserve ? [['reserve', () => reserve.watch()]] : []),
    ]) {
      try { await step(); } catch (error) { roundError = { step: name, message: error.message, at: Math.floor(Date.now() / 1000) }; health.errors = (health.errors ?? 0) + 1; log(`${name}: ${error.message}`); }
    }
    health.lastError = roundError; // the newest round's error only (null when it went through); the log keeps them all
    health.rounds++;
    health.lastRound = Math.floor(Date.now() / 1000);
  };
  const round = () => (running = running.then(roundOnce, roundOnce));
  let stopped = false;
  let timer;
  const loop = async () => {
    if (stopped) return;
    // Never waited for: a slow peer must not hold up a round.
    if (brake.checkDue()) brake.checkPeers().catch(error => log(`brake: ${error.message}`));
    await round();
    if (!stopped) timer = setTimeout(loop, config.pollMs ?? 15_000);
  };

  // A body is read only by POST /sign, at most 100,000 bytes; any other body, or one too big, is never read (lib/http.js).
  const server = limitServer(createServer(async (req, res) => {
    let read = false;
    const send = (code, body) => answer(req, res, code, { 'content-type': 'application/json', 'cache-control': 'no-store' }, json(body), { close: hasBody(req) && !read });
    try {
      checkDeclared(req, 100_000);
      if (req.method === 'GET' && req.url === '/health') {
        return send(200, { keys: [...keys.values()].map(k => ({ index: k.signer.index, address: k.signer.address, lastSigned: k.signer.lastSigned })), nostraHeight: scanner.tip, robinhoodBlock: vaultReader.latest, confirmedBlock: vaultReader.confirmed, numbered: scanner.outs().numbered.length, brake: brake.health, wayBack: wayBack(), ...health, ...(reserve && { reserve: reserve.health }) });
      }
      if (req.method === 'GET' && req.url === '/brake') return send(200, brake.view());
      if (req.method !== 'POST' || req.url !== '/sign') return send(404, { error: 'POST /sign, GET /health or GET /brake' });
      const body = await readBody(req, 100_000);
      read = true;
      const q = JSON.parse(body);
      const k = keys.get(q.index);
      if (!k) return send(404, { error: `this server holds no key ${q.index}` });
      await round(); // sign from what this server sees NOW, never from an older read
      let sig;
      if (q.kind === 'release') {
        if (!reserve) return send(404, { error: 'this server signs no reserve releases (no config.reserve)' });
        return send(200, { part: await reserve.signRelease(q.index, { first: q.first, count: q.count, epoch: q.epoch }) });
      }
      if (q.kind === 'in') sig = k.signer.signIn(Number(q.number), { nostraAddress: q.nostraAddress, nUnits: BigInt(q.nUnits) });
      else if (q.kind === 'out' && scanner.reused.length) throw new Error('the way back is stopped on this server until a person has checked it');
      else if (q.kind === 'out') sig = k.signer.signOut({ epoch: Number(q.epoch), first: Number(q.first), entries: q.entries.map(e => ({ to: e.to, nUnits: BigInt(e.nUnits) })) });
      else return send(400, { error: 'kind is in or out' });
      return send(200, { sig: hex(sig) });
    } catch (error) {
      return send(error instanceof TooLarge ? 413 : 409, { error: error.message });
    }
  }));
  await new Promise(ok => server.listen(config.port, config.host ?? '127.0.0.1', ok));
  log(`signer service for key(s) ${[...keys.keys()].join(', ')} on ${config.host ?? '127.0.0.1'}:${server.address().port}, vault ${d.vault}`);
  loop();
  return { port: server.address().port, keys, health, round, vaultReader, scanner, deposits, brake, stop: async () => { stopped = true; clearTimeout(timer); await new Promise(ok => server.close(ok)); } };
}
