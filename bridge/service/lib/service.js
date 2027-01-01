// The coordinator in one process: the vault reader, the Nostra scanner, the signers (local on a test network, remote
// signer services on mainnet), the coordinator, the watcher, and a small read API for the page (plus one write: a deposit address for a Robinhood address).
import { createServer } from 'node:http';
import { resolve } from 'node:path';
import { callData, checksum, isAddress, rpcClient, wordsOf } from './evm.js';
import { isNostraAddress, nostraApi, nostraKeys } from './nostra.js';
import { Coordinator } from './coordinator.js';
import { creditList } from './credits.js';
import { answer, checkDeclared, clientKey, clientOf, hasBody, limitServer, PerClient, readBody, TooLarge, wideKey } from './http.js';
import { Deposits, NostraScanner } from './scan.js';
import { PROOFS_AT_ONCE, RemoteSigner } from './remote.js';
import { loadPqSigners, reserveReader } from './reserve.js';
import { Signer } from './signer.js';
import { readSecret, Store } from './store.js';
import { UNIT, VaultReader } from './vault.js';
import { checkFrozen } from './frozen.js';

const json = v => JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? x.toString() : x));
const BODY_MAX = 4096; // the one body this API reads: POST /deposit { "robinhood": "0x…" }, well under 100 bytes (lib/http.js)

export async function startService(config, { log = console.log } = {}) {
  const dir = config.dir;
  // `$CREDENTIALS_DIRECTORY`: the keys systemd hands over (LoadCredential); otherwise a folder next to the config.
  const privateDir = config.privateDir ?? 'private';
  const priv = privateDir === '$CREDENTIALS_DIRECTORY' ? process.env.CREDENTIALS_DIRECTORY : resolve(dir, privateDir);
  if (!priv) throw new Error('privateDir is $CREDENTIALS_DIRECTORY but systemd gave no credentials');
  const store = new Store(resolve(dir, config.stateDir ?? 'state'));
  const rpc = rpcClient(config.rhRpc);
  const nostra = nostraApi(config.nostraApi, { payTo: config.nostraPayAlso ?? [] });
  const d = config.deployment;

  // The networks must be the ones the vault was made for.
  const chainId = Number(await rpc.chainId());
  if (chainId !== config.chainId) throw new Error(`Robinhood RPC is chain ${chainId}, not ${config.chainId}`);
  const status = await nostra.status();
  const genesisOnVault = '0x' + wordsOf(await rpc.ethCall(d.vault, callData('nostraGenesis()')))[0].toString(16).padStart(64, '0');
  if (genesisOnVault !== '0x' + status.genesis) throw new Error(`the vault pays for genesis ${genesisOnVault}, the Nostra node is on ${status.genesis}`);
  const network = { name: status.network, genesis: status.genesis, feePerKB: status.feePerKB ?? '10000' };

  const vaultReader = new VaultReader({ rpc, vault: d.vault, fromBlock: d.fromBlock, confirm: config.confirmBlocks, confirmTag: config.confirmTag, store });
  // Every deposit address comes with a proof that its keys are here (lib/depositproof.js), in a folder of its own.
  const deposits = new Deposits({ seed: readSecret(priv, 'deposit.seed'), store, bridge: { chainId, vault: d.vault, genesis: '0x' + status.genesis }, proofs: new Store(resolve(dir, config.stateDir ?? 'state', 'deposit-proofs')) });
  // Every new address is one more in the list each signer server reads and keeps (at most 100,000, and 8 MB: about 57,000). So none are
  // given out above `depositsStop`, and there is an alarm long before.
  const alarmAt = config.depositsAlarm ?? 20_000, stopAt = config.depositsStop ?? 40_000;
  if (!(alarmAt < stopAt && stopAt <= 50_000)) throw new Error('depositsAlarm must be below depositsStop, and that at most 50,000: the signer servers read no longer list');
  let proving = { made: 0, left: null, cant: 0 }, said = 0;
  const depositsNote = () => (deposits.list.length >= stopAt ? `ALARM: ${deposits.list.length} deposit addresses: NO NEW ONES are given out` : deposits.list.length >= alarmAt ? `ALARM: ${deposits.list.length} deposit addresses, no new ones from ${stopAt} on: is someone filling the list?` : proving.cant ? `ALARM: ${proving.cant} deposit addresses are not from this deposit seed` : '');
  const roundDeposits = async () => {
    proving = deposits.proveMissing();
    if (proving.made) log(`deposits: ${proving.made} proof(s) made, ${proving.left} to go`);
    const note = depositsNote();
    if (note && (said === 0 || deposits.list.length >= said + 1000)) { said = deposits.list.length; log(`deposits: ${note}`); }
  };
  const params = { depth: config.depth, fromHeight: config.fromHeight ?? d.nostraFromHeight, feeCoins: config.feeCoins, minCoins: config.minCoins, maxCoins: config.maxCoins, batchMax: config.batchMax ?? 16, payerNonceBase: d.payerNonceBase };
  checkFrozen(params, d.vault); // mainnet: fee, min, max and start height never change (lib/frozen.js)
  const scanner = new NostraScanner({ api: nostra, deposits, params, store });
  // Remote signers (mainnet: one signer service per server, config.signers = [{ index, url }]) or all 8 keys here (testnet).
  const onVault = d.signers.map(a => a.toLowerCase());
  const remote = Array.isArray(config.signers);
  const signers = remote
    ? config.signers.map(({ index, url }) => new RemoteSigner({ index, address: d.signers[index], url }))
    : Array.from({ length: 8 }, (_, index) => new Signer({
      index, secret: readSecret(priv, `signer-${index}.key`), chainId, vault: d.vault, genesis: '0x' + status.genesis, vaultReader, scanner,
    }));
  if (remote && new Set(config.signers.map(x => x.index)).size !== 8) throw new Error('config.signers must name each of the 8 signers once');
  signers.forEach(s => { if (s.address.toLowerCase() !== onVault[s.index]) throw new Error(`signer ${s.index}'s key is not the vault's signer ${s.index}`); });
  const payer = nostraKeys(readSecret(priv, 'payer.entropy'));
  if (d.payer && d.payer !== payer.address) throw new Error('the payer key is not the deployment\'s payer');
  // Node 1.2.0's reserve (config.reserveRule = { from: its switch block, pqSigners: file }): the payer stops at `from`, and the
  // coordinator gathers the signers' post-quantum parts for each batch of final locks (lib/reserve.js).
  const reserveRule = config.reserveRule ? {
    from: config.reserveRule.from, maxBatch: config.reserveRule.maxBatch,
    read: reserveReader({ nostra, pqSigners: loadPqSigners(resolve(dir, config.reserveRule.pqSigners ?? 'pq-signers.json')), vault: d.vault, chainId }),
  } : null;
  if (reserveRule && !(Number.isInteger(reserveRule.from) && reserveRule.from > 0)) throw new Error('reserveRule.from is the switch block of node 1.2.0');
  const coordinator = new Coordinator({
    rpc, operator: readSecret(priv, 'operator.key'), chainId, vault: d.vault, token: d.token, genesis: '0x' + status.genesis,
    nostra, network, payer, signers, vaultReader, scanner, store, params, remote, deposits, sweep: config.sweep ?? null, reserve: config.reserveFrom ?? null, reserveRule, payAlso: (config.nostraPayAlso ?? []).map(u => nostraApi(u)), log,
  });

  // ---- the loop: one round at a time, so the operator's transactions never race ----
  const health = { rounds: 0, lastRound: null, lastError: null };
  let stopped = false;
  let timer;
  // One round at a time, even when called from outside: a second call waits for the first.
  let running = Promise.resolve();
  const round = () => (running = running.then(roundOnce, roundOnce));
  const roundOnce = async () => {
    let roundError = null;
    for (const [name, step] of [['vault', () => vaultReader.sync()], ['nostra', () => scanner.sync()], ['deposits', roundDeposits], ['in', () => coordinator.roundIn()], ['out', () => coordinator.roundOut()], ['watch', () => coordinator.roundWatch()], ['sweep', () => coordinator.roundSweep()], ['reserve', () => coordinator.roundReserve()], ['credits', () => coordinator.roundCredits()]]) {
      try { await step(); } catch (error) { roundError = { step: name, message: error.message, at: Math.floor(Date.now() / 1000) }; health.errors = (health.errors ?? 0) + 1; log(`${name}: ${error.message}`); }
    }
    health.lastError = roundError; // the newest round's error only (null when it went through); the log keeps them all
    health.rounds++;
    health.lastRound = Math.floor(Date.now() / 1000);
  };
  const loop = async () => { if (stopped) return; await round(); if (!stopped) timer = setTimeout(loop, config.pollMs ?? 15_000); };

  // ---- views for the page ----
  const lockView = (l) => {
    const c = coordinator.status.in;
    const sent = coordinator.state.inSent[l.number];
    const cut = config.reserveFrom?.lock;
    // `reserve`: from the cut-off on, the lock is paid from the 500M reserve by the chain's rule from block reserveFrom.block on.
    // Node 1.2.0: once the payer stopped, every lock from its stop point on is paid from the reserve. `reserve`: waits for the
    // opening (or a resume); `released`: in a release batch, paid 30 blocks after it; `paid`: paid from the reserve.
    const r = coordinator.status.reserve;
    const fromReserve = c.payerStopped && l.number >= (c.paidThrough ?? 0);
    const state = fromReserve
      ? (!l.confirmed ? 'confirming' : r && l.number < Number(r.credited) ? 'paid' : r && l.number < Number(r.next) && r.active && (r.controls > 0 || !r.paused) ? 'released' : !r?.active || r?.paused ? 'reserve' : 'signing')
      : cut !== undefined && l.number >= cut ? (l.confirmed ? 'reserve' : 'confirming') : !l.confirmed ? 'confirming' : l.number < (c.paidThrough ?? 0) ? 'paid' : l.number < (c.sentThrough ?? 0) ? 'sent' : 'signing';
    return {
      number: l.number, holder: checksum(l.holder), nostraAddress: l.nostraAddress, amount: l.amount, coins: (Number(l.nUnits) / 1e8).toString(), nUnits: l.nUnits,
      tx: l.tx, block: l.block, state, confirmations: Math.max(0, vaultReader.latest - l.block + 1), confirmBlocks: config.confirmBlocks,
      blocksToFinal: Math.max(0, l.block - vaultReader.confirmed), // Robinhood blocks until this lock counts as confirmed (0 once it does)
      ...(sent && { paymentId: sent.id, signedBy: sent.signers }),
      ...(cut !== undefined && l.number >= cut && { paidBy: 'reserve', paysFromBlock: config.reserveFrom.block }),
      ...(fromReserve && { paidBy: 'reserve', reserveFrom: config.reserveRule.from }),
    };
  };
  const outViews = () => {
    const { numbered, refused, waiting } = scanner.outs();
    const queued = vaultReader.outs();
    const st = coordinator.status.out?.vault;
    const batches = coordinator.status.out?.batches ?? {};
    const views = [];
    for (const p of waiting) views.push({ state: 'confirming', paymentId: p.id, from: p.from, deposit: p.deposit, robinhood: checksum(p.robinhood), amount: p.amount, height: p.height, confirmations: p.confirmations, depth: params.depth });
    for (const p of refused) views.push({ state: 'refused', reason: p.reason, paymentId: p.id, from: p.from, deposit: p.deposit, robinhood: checksum(p.robinhood), amount: p.amount, height: p.height });
    for (const p of numbered) {
      const q = queued.get(p.number);
      const base = { number: p.number, paymentId: p.id, from: p.from, deposit: p.deposit, robinhood: checksum(p.robinhood), amount: p.amount, fee: String(BigInt(params.feeCoins) * 100_000_000n), nUnits: p.nUnits, tokens: p.nUnits * UNIT, height: p.height };
      if (q?.paidTx) views.push({ ...base, state: 'paid', batchId: q.batchId, proposeTx: q.proposeTx, paidTx: q.paidTx });
      else if (q) views.push({ ...base, state: 'proposed', batchId: q.batchId, proposeTx: q.proposeTx, paysAt: batches[q.batchId]?.paysAt ?? null });
      else views.push({ ...base, state: 'signing', queuePosition: st ? p.number - st.nextOut : null });
    }
    return views;
  };
  // What the bridge paid, one row per lock, newest first (lib/credits.js): the record, and the lock on Robinhood Chain when it
  // is the vault's own (same Nostra address and amount). `lockMatches` false would mean a batch paid what the vault never locked.
  const creditViews = () => {
    const locks = vaultReader.locks();
    return creditList(coordinator.state.credits).map(c => {
      const l = locks[c.lock];
      const ok = Boolean(l && l.number === c.lock && l.nostraAddress === c.to && String(l.nUnits) === c.nUnits);
      return {
        lock: c.lock, to: c.to, coins: (Number(c.nUnits) / 1e8).toString(), nUnits: c.nUnits, paidBy: c.paidBy, paidAtBlock: c.paidAtBlock, paidAtTime: c.paidAtTime,
        releaseId: c.releaseId ?? null, releasedAtBlock: c.releasedAtBlock ?? null, paymentId: c.paymentId ?? null,
        holder: ok ? checksum(l.holder) : null, amount: ok ? String(l.amount) : null, robinhoodTx: ok ? l.tx : null, robinhoodBlock: ok ? l.block : null, lockMatches: ok,
      };
    });
  };
  const statusView = () => ({
    network: { nostra: network.name, genesis: network.genesis, nostraHeight: scanner.tip, robinhoodChainId: chainId, robinhoodBlock: vaultReader.latest, confirmedBlock: vaultReader.confirmed },
    contracts: { vault: checksum(d.vault), token: checksum(d.token), fromBlock: d.fromBlock },
    params: { ...params, confirm: config.confirmTag ? 'finalized' : `${config.confirmBlocks} blocks`, confirmBlocks: config.confirmBlocks, hold: coordinator.status.out?.vault?.hold ?? null, rate: '2 $NOSTRA = 1 coin', release: '6 of 8', halt: '2 of 8, or the guardian', resume: '6 of 8' },
    vault: coordinator.status.out?.vault ?? null,
    in: { ...coordinator.status.in, payer: payer.address },
    out: { note: coordinator.status.out?.note ?? '', numbered: scanner.outs().numbered.length },
    watch: coordinator.status.watch,
    reserve: config.reserveRule ? { from: config.reserveRule.from, ...(coordinator.status.reserve ?? { note: 'not run yet' }) } : null, // the way in from the 500M reserve (node 1.2.0)
    sweep: config.sweep ? (coordinator.status.sweep ?? { cap: config.sweep.cap, note: 'not run yet' }) : null, // the refill of the payer (lib/coordinator.js roundSweep)
    deposits: { count: deposits.list.length, proven: deposits.proved.size, alarmAt, stopAt, note: depositsNote() },
    signers: signers.map(s => ({ index: s.index, address: s.address, lastSigned: s.lastSigned })),
    health,
  });

  // ---- the API ----
  let made = []; // times of new deposit addresses in the last minute, for everyone: a backstop
  // New deposit addresses per client: at most PER_CLIENT in 10 minutes, so one caller can't use up the backstop
  // and lock everyone out of the way back. The client is the caller's address; behind the web server's Caddy (an address in
  // config.trustedProxies) it is the last X-Forwarded-For entry, the one Caddy adds; an IPv6 client counts by its /64 (lib/http.js).
  // Counts in /status health.clients.
  const PER_CLIENT = 3;
  const perClient = new PerClient({ max: PER_CLIENT, windowMs: 10 * 60_000 });
  // Behind it, 10 times that for an IPv6 /48; and for everyone together 30 a minute, from `depositsSlow` addresses on only 10 (review N1).
  const perWide = new PerClient({ max: 10 * PER_CLIENT, windowMs: 10 * 60_000 });
  const slowAt = config.depositsSlow ?? 10_000;
  const trusted = new Set((config.trustedProxies ?? []).map(clientKey));
  health.clients = { proxied: 0, direct: 0, limited: 0 };
  const server = limitServer(createServer(async (req, res) => {
    // A body is read only by POST /deposit, at most BODY_MAX bytes; any other body, or one too big, is never read: the answer
    // closes the connection (lib/http.js).
    let read = false;
    const { key: who, proxied } = clientOf(req, trusted);
    health.clients[proxied ? 'proxied' : 'direct']++;
    const send = (code, body) => answer(req, res, code, { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type', 'access-control-allow-methods': 'GET, POST, OPTIONS', 'cache-control': 'no-store' }, json(body), { close: hasBody(req) && !read });
    try {
      if (!['GET', 'HEAD', 'POST', 'OPTIONS'].includes(req.method)) return send(405, { error: 'GET, POST or OPTIONS only.' });
      checkDeclared(req, BODY_MAX);
      if (req.method === 'OPTIONS') return send(204, {});
      const url = new URL(req.url, 'http://x');
      const path = url.pathname.replace(/^\/bridge-api/, '').replace(/\/$/, '') || '/';
      const parts = path.split('/').filter(Boolean);
      const limit = Math.min(200, Number(url.searchParams.get('limit') ?? 50) || 50);
      if (req.method === 'GET' && path === '/status') return send(200, statusView());
      // The deposit list, for the signer services on the other servers (public data: who asked for which deposit address).
      // Every sweep (coins of paid bridge-outs moved from a deposit address to the payer), newest first: public, as the payments are.
      if (req.method === 'GET' && path === '/sweeps') return send(200, { cap: config.sweep?.cap ?? null, sweeps: [...(coordinator.state.sweeps ?? [])].reverse().slice(0, limit) });
      if (req.method === 'GET' && path === '/deposits') return send(200, { deposits: deposits.list.map(({ robinhood, deposit }) => ({ robinhood, deposit })) });
      // The proofs for some of them, ?of=<address>,<address> (at most 20): a signer server asks once for each new address (lib/depositproof.js).
      if (req.method === 'GET' && path === '/deposits/proofs') {
        const of = (url.searchParams.get('of') ?? '').split(',');
        if (of.length > PROOFS_AT_ONCE || !of.every(isNostraAddress)) return send(400, { error: `Ask like /deposits/proofs?of=0x…,0x… for at most ${PROOFS_AT_ONCE} deposit addresses.` });
        return send(200, { proofs: [...new Set(of)].map(a => deposits.proofOf(a)).filter(Boolean) });
      }
      if (req.method === 'GET' && parts[0] === 'locks') {
        const locks = vaultReader.locks().map(lockView).reverse();
        if (parts[1] !== undefined) { const l = locks.find(x => x.number === Number(parts[1])); return l ? send(200, l) : send(404, { error: 'There is no lock with this number yet.' }); }
        const holder = url.searchParams.get('holder')?.toLowerCase();
        const n = url.searchParams.get('nostra')?.toLowerCase();
        return send(200, { locks: locks.filter(l => (!holder || l.holder.toLowerCase() === holder) && (!n || l.nostraAddress === n)).slice(0, limit) });
      }
      if (req.method === 'GET' && parts[0] === 'outs') {
        const outs = outViews().reverse();
        if (parts[1] !== undefined) { const o = outs.find(x => x.number === Number(parts[1])); return o ? send(200, o) : send(404, { error: 'There is no bridge-out with this number yet.' }); }
        const rh = url.searchParams.get('robinhood')?.toLowerCase();
        const from = url.searchParams.get('from')?.toLowerCase();
        return send(200, { outs: outs.filter(o => (!rh || o.robinhood.toLowerCase() === rh) && (!from || o.from === from)).slice(0, limit) });
      }
      if (parts[0] === 'deposit') {
        let rh = parts[1];
        if (req.method === 'POST') {
          const body = await readBody(req, BODY_MAX);
          read = true;
          try { rh = JSON.parse(body).robinhood; } catch { return send(400, { error: 'Send JSON like { "robinhood": "0x..." }.' }); }
        }
        if (!isAddress(rh ?? '')) return send(400, { error: 'This is not a Robinhood Chain address: 0x and 40 hex characters.' });
        if (rh.toLowerCase() === '0x' + '0'.repeat(40)) return send(400, { error: 'The zero address can\'t receive tokens.' });
        if (req.method === 'GET' && !deposits.byRobinhood.has(rh.toLowerCase())) return send(404, { error: 'No deposit address for this Robinhood address yet. POST /deposit to make one.' });
        if (req.method !== 'GET' && req.method !== 'POST') return send(405, { error: 'GET or POST' });
        if (!deposits.byRobinhood.has(rh.toLowerCase())) {
          if (deposits.list.length >= stopAt) return send(503, { error: 'No new deposit addresses can be made right now. The ones already made work as before.' });
          const now = Date.now();
          const wide = wideKey(who);
          if (!perClient.can(who, now) || (wide && !perWide.can(wide, now))) { health.clients.limited++; return send(429, { error: `This connection made ${PER_CLIENT} new deposit addresses in the last 10 minutes. Use one of them, or try again later.` }); }
          made = made.filter(x => now - x < 60_000);
          if (made.length >= (deposits.list.length >= slowAt ? 10 : 30)) return send(429, { error: 'Many new deposit addresses this minute. Try again in a minute.' });
          made.push(now);
          perClient.add(who, now);
          if (wide) perWide.add(wide, now);
        }
        const deposit = deposits.forRobinhood(rh);
        return send(200, { robinhood: checksum(rh), deposit, feeCoins: params.feeCoins, minCoins: params.minCoins + params.feeCoins, maxCoins: params.maxCoins + params.feeCoins, depth: params.depth, rate: 2,
          outs: outViews().filter(o => o.deposit === deposit).reverse() });
      }
      // What the bridge paid (way in), newest first: all, or to one Nostra address. Public, as the chain's balances are.
      if (req.method === 'GET' && parts[0] === 'credits' && parts.length <= 2) {
        if (parts[1] === undefined) return send(200, { credits: creditViews().slice(0, limit) });
        const address = parts[1].toLowerCase();
        if (!isNostraAddress(address)) return send(400, { error: 'This is not a Nostra address: 0x and 64 hex characters.' });
        return send(200, { address, credits: creditViews().filter(c => c.to === address).slice(0, limit) });
      }
      if (req.method === 'GET' && parts[0] === 'nostra' && isNostraAddress(parts[1] ?? '')) {
        return send(200, { locks: vaultReader.locks().map(lockView).filter(l => l.nostraAddress === parts[1]).reverse(), outs: outViews().filter(o => o.from === parts[1]).reverse() });
      }
      return send(404, { error: 'Not found. Try /status, /locks, /outs, /credits/<0x Nostra address>, /deposit/<0x Robinhood address>.' });
    } catch (error) {
      return send(error instanceof TooLarge ? 413 : 500, { error: error.message });
    }
  }));
  await new Promise(ok => server.listen(config.port, config.host ?? '127.0.0.1', ok));
  log(`bridge testnet service on http://${config.host ?? '127.0.0.1'}:${server.address().port}  vault ${d.vault}  payer ${payer.address}`);
  loop();
  return {
    port: server.address().port, coordinator, vaultReader, scanner, signers, deposits, payer, round, statusView,
    stop: async () => { stopped = true; clearTimeout(timer); await new Promise(ok => server.close(ok)); },
  };
}
