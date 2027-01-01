// The way in from the 500M reserve (node 1.2.0's bridge rule, lib/rule/bridge.js = the node's own file).
//
// Vault v2 lock k is paid by release entry k: { to: the lock's Nostra address, amount: its coin units }. 6 of the 8 signers
// sign a release batch with their post-quantum keys (the same 24 words as their Ethereum keys); every node checks the 6
// signatures, the order (first = the rule's `next`), the limits, and pays 30 blocks later out of the reserve.
//
// Each signer service (lib/remote.js) builds every entry from ITS OWN reading of the vault (finalized locks only); only lock
// numbers come from the coordinator. Its watcher compares every pending release on its own Nostra node with its own
// reading and pauses on any mismatch (the reserve's halt): alone if it holds 2 keys, else together with another server that sees
// the mismatch too (lib/brake.js).
// The coordinator (lib/coordinator.js roundReserve) gathers 6 parts and sends the batch to the nodes.
import { readFileSync } from 'node:fs';
import { Brake, partFromJson, partToJson, pausePartsFrom } from './brake.js';
import { PAUSE, controlMessage, decodeBridgeItem, encodeControl, encodeRelease, makeBridge, releaseMessage, signPart, signaturesValid } from './rule/bridge.js';
import { fromHex, toHex } from './rule/bytes.js';

const UNIT = 20_000_000_000n; // token units per coin unit: 2 $NOSTRA (18 decimals) per coin (8 decimals)
const MIN_LOCK = 100n * 10n ** 18n;
const MAX_LOCK = 1_000_000n * 10n ** 18n;

// The 8 signers' public post-quantum keys, as in the node's rules.js (bridge/mainnet/pq-signers.json).
export function loadPqSigners(file) {
  const list = JSON.parse(readFileSync(file, 'utf8'));
  if (!Array.isArray(list) || list.length !== 8) throw new Error(`${file}: 8 signers expected`);
  return list.map(s => ({ lattice: fromHex(s.lattice, 1952), hash: fromHex(s.hash, 32) }));
}

// The rule as this process checks it: made from the 8 public keys and vault v2, and equal to what its node runs (the same
// set id, so the same keys and thresholds; the same vault and chain). Anything else: no signing.
export function ruleFromNode(view, pqSigners, { vault, chainId }) {
  if (!view?.setId) throw new Error('the Nostra node has no bridge rule');
  if (view.source?.vault !== vault.toLowerCase() || String(view.source?.chainId) !== String(chainId)) {
    throw new Error(`the node's bridge rule pays for vault ${view.source?.vault} on chain ${view.source?.chainId}, not ${vault.toLowerCase()} on ${chainId}: is it node 1.2.0?`);
  }
  const bridge = makeBridge({
    from: view.from, closeHeight: view.closeHeight ?? null, signers: pqSigners, source: { chainId: BigInt(chainId), vault: vault.toLowerCase() },
    threshold: view.threshold, pause: view.pause, resume: view.resume, wait: view.wait, window: view.window.blocks, limit: BigInt(view.window.limit),
  });
  if (bridge.setId !== view.setId) throw new Error(`the node's signer set ${view.setId.slice(0, 12)}… is not these 8 keys (${bridge.setId.slice(0, 12)}…)`);
  return bridge;
}

// Reads the node's rule and network each time (never cached across rounds).
export function reserveReader({ nostra, pqSigners, vault, chainId }) {
  return async () => {
    const [status, view] = await Promise.all([nostra.status(), nostra.bridge()]);
    const network = { name: status.network, genesis: status.genesis };
    return { view, network, bridge: ruleFromNode(view, pqSigners, { vault, chainId }), height: view.height };
  };
}

// The checks every lock must pass, as the vault's own rules: a lock that fails can't have come from it, so nothing is signed.
export function lockProblem(lock) {
  const amount = BigInt(lock.amount);
  const nUnits = BigInt(lock.nUnits);
  if ((lock.assetId ?? 0) !== 0) return `lock ${lock.number} is asset ${lock.assetId}, not $NOSTRA`;
  if (amount < MIN_LOCK || amount > MAX_LOCK) return `lock ${lock.number} is outside 100 to 1,000,000 $NOSTRA`;
  if (amount % UNIT !== 0n || nUnits * UNIT !== amount) return `lock ${lock.number} is not 2 $NOSTRA per coin unit`;
  if (!/^0x[0-9a-f]{64}$/.test(lock.nostraAddress) || /^0x0{24}/.test(lock.nostraAddress)) return `lock ${lock.number} has a Nostra address the rule refuses`;
  return null;
}

// The entries for locks first … first+count−1, from this process's own FINALIZED vault reading.
export function entriesFor(vaultReader, first, count) {
  const locks = vaultReader.locks();
  const entries = [];
  for (let k = Number(first); k < Number(first) + count; k++) {
    const lock = locks[k];
    if (!lock || !lock.confirmed) throw new Error(`lock ${k} is not final here yet`);
    const problem = lockProblem(lock);
    if (problem) throw new Error(problem);
    entries.push({ to: lock.nostraAddress, amount: BigInt(lock.nUnits) });
  }
  return entries;
}

export { partFromJson };

// The signer service's side. `held`: Map(index -> post-quantum keys) of the keys this server holds.
// `lockCheck` (lib/lockcheck.js): every lock is checked again on each Robinhood Chain source before a key signs it.
// No ceiling of its own on what the reserve releases a window: the rule's limit is the one (20 Dec 2026).
const RESEND_BLOCKS = 3; // a pause sent but not in a block this many blocks later is sent again
export class ReserveSigner {
  constructor({ held, read, vaultReader, nostra, payAlso = [], lockCheck = null, brake = new Brake({ keys: [...held.keys()] }), log = () => {} }) {
    Object.assign(this, { held, read, vaultReader, nostra, payAlso, lockCheck, brake, log });
    this.pauseParts = null; // { sequence, parts }: this server's own, signed once for a control
    this.pauseSentFor = null; // the control count a pause was last sent for (only when a node took it)
    this.pauseSentAt = null; // the node's height then
    this.checked = new Set(); // ids of pending batches already found right (a batch's id is the hash of what it pays)
    this.health = { watched: 0, problems: [], pauses: [], sources: lockCheck?.sources.length ?? 0, minSources: lockCheck?.minSources ?? 0, refused: [] };
  }

  // Signs locks first … first+count−1 in `epoch`, only if the node's rule is active, open, in that epoch and at `first`.
  async signRelease(index, { first, count, epoch }) {
    const keys = this.held.get(index);
    if (!keys) throw new Error(`this server holds no key ${index}`);
    const { view, network, bridge } = await this.read();
    if (!view.active) throw new Error(`the reserve rule starts at block ${view.from}`);
    if (view.paused) throw new Error('the reserve is paused');
    if (Number(epoch) !== view.controls) throw new Error(`the bridge is in epoch ${view.controls} on this server's node, not ${epoch}`);
    if (String(first) !== view.next) throw new Error(`the next lock to release is ${view.next}, not ${first}`);
    count = Number(count);
    if (!Number.isInteger(count) || count < 1 || count > bridge.maxBatch) throw new Error(`a batch has 1 to ${bridge.maxBatch} locks`);
    const entries = entriesFor(this.vaultReader, first, count);
    try {
      if (this.lockCheck) await this.lockCheck.confirmAll(this.vaultReader.locks().slice(Number(first), Number(first) + count));
    } catch (error) {
      this.health.refused = [...this.health.refused.slice(-9), { at: Math.floor(Date.now() / 1000), first: String(first), count, why: error.message }];
      this.log(`reserve: REFUSED locks ${first}..${Number(first) + count - 1}: ${error.message}`);
      throw error;
    }
    const message = releaseMessage(network, bridge, { first: BigInt(first), epoch: view.controls, entries });
    const part = signPart(keys, index, message);
    this.log(`reserve: key ${index} signed locks ${first}..${Number(first) + count - 1} in epoch ${view.controls}`);
    return partToJson(part);
  }

  // The watcher: every pending release must pay exactly what this server's own vault reading says. On a mismatch it signs its part
  // of a pause and shows it (GET /brake), asks its peers for theirs unless it holds `pause` (2) keys itself, and sends the pause
  // as soon as it has 2 good parts.
  async watch() {
    let rule;
    try { rule = await this.read(); } catch (error) {
      if (!/is it node 1\.2\.0/.test(error.message)) throw error;
      this.health.note = error.message; // the node still runs 1.1.0's rule: nothing to watch yet
      return;
    }
    const { view, network, bridge } = rule;
    this.health.note = null;
    this.health.watched++;
    if (!view.active || view.paused || !view.pending?.length) { this.health.problems = []; this.brake.clear('pause'); return; } // nothing waiting to be paid: nothing to check (and the node's releases list is rate-limited)
    // Only batches not yet checked: the node's releases list is rate-limited, and a checked batch can't change.
    if (view.pending.every(b => this.checked.has(b.id))) { this.health.problems = []; this.brake.clear('pause'); return; }
    const fresh = Date.now() - (this.vaultReader.syncedAt ?? 0) < 5 * 60_000;
    const { batches } = await this.nostra.releases(BigInt(view.credited));
    const locks = this.vaultReader.locks();
    const problems = [];
    let anyUnsure = false;
    for (const batch of batches) {
      if (this.checked.has(batch.id)) continue;
      const before = problems.length;
      let unsure = false;
      for (const e of batch.entries) {
        if (e.status !== 'pending') continue;
        const lock = locks[Number(e.lock)];
        if (!lock) { if (fresh) problems.push(`lock ${e.lock} is released, but the vault has no such lock (it has ${locks.length})`); else unsure = true; continue; }
        if (lock.nostraAddress !== e.to || BigInt(lock.nUnits) !== BigInt(e.amount)) problems.push(`lock ${e.lock} is released to ${e.to} for ${e.amount}, but the vault says ${lock.nostraAddress} for ${lock.nUnits}`);
      }
      if (problems.length === before && !unsure) this.checked.add(batch.id);
      anyUnsure ||= unsure;
    }
    this.health.problems = problems;
    if (!problems.length) { if (!anyUnsure) this.brake.clear('pause'); return; } // unsure (its vault reading is old): a part already shown stays
    this.log(`reserve watch: ${problems.join(' | ')}`);
    const message = controlMessage(network, bridge, { action: PAUSE, sequence: view.controls, voidFrom: 0n });
    if (this.pauseParts?.sequence !== view.controls) this.pauseParts = { sequence: view.controls, parts: [...this.held].slice(0, bridge.pause).map(([index, keys]) => signPart(keys, index, message)) };
    const own = this.pauseParts.parts;
    this.brake.show('pause', view.controls, own.map(partToJson));
    // Sent once a node took it; sent again if the rule is still not paused RESEND_BLOCKS blocks later (dropped before a block).
    if (this.pauseSentFor === view.controls && Number(view.height) - this.pauseSentAt < RESEND_BLOCKS) return;
    const parts = await this.brake.gather('pause', view.controls, own, bridge.pause, (got, offered) => pausePartsFrom(got, offered, { message, bridge, need: bridge.pause }));
    if (parts.length < bridge.pause) { this.log(`reserve watch: ALARM, not paused yet: ${parts.length} of the ${bridge.pause} parts a pause needs (its own is shown to the other signer servers; asking again next round)`); return; }
    const bytes = encodeControl({ action: PAUSE, sequence: view.controls, voidFrom: 0n }, parts);
    decodeBridgeItem(bytes, { ...network, bridge }); // never send what the rule can't read
    const sent = await postItem([this.nostra, ...this.payAlso], toHex(bytes));
    // A pause's id is its message, whoever signed it: "already sent" = another server's pause for this control waits in that node.
    const already = !sent.ok && sent.problems.find(p => /already sent/.test(p));
    if (already) Object.assign(sent, { ok: true, via: `another signer server (${already.split(': ')[0]} has it)` });
    if (sent.ok) { this.pauseSentFor = view.controls; this.pauseSentAt = Number(view.height); }
    this.health.pauses.push({ sequence: view.controls, at: Math.floor(Date.now() / 1000), ...sent });
    this.log(`reserve watch: PAUSE ${sent.ok ? `sent with keys ${parts.map(p => p.index).join(' + ')}: taken by ${sent.via}` : `NOT SENT, no node took it (${sent.problems.join(' | ')}): trying again next round`}`);
  }
}

// Sends a bridge item to the first node that takes it.
export async function postItem(nodes, hex) {
  const problems = [];
  for (const node of nodes) {
    try { const r = await node.postBridge(hex); return { ok: true, id: r.id, via: node.base, problems }; } catch (error) { problems.push(`${node.base}: ${error.message}`); }
  }
  return { ok: false, problems };
}

// The coordinator's side: the next batch of final locks from `next`, 6 parts gathered, checked here, sent.
export async function sendNextRelease({ read, vaultReader, signers, nodes, state, maxBatch = 64, log = () => {} }) {
  const { view, network, bridge } = await read();
  const status = { active: view.active, from: view.from, paused: view.paused, controls: view.controls, next: view.next, credited: view.credited, pending: view.pending?.length ?? 0, reserveLeft: view.reserve?.left, windowUsed: view.window.used, note: '' };
  if (!view.active) { status.note = `the reserve rule starts at block ${view.from}`; return status; }
  if (view.paused) { status.note = view.controls === 0 ? 'waiting for the opening (a 6-key resume)' : 'paused: waiting for a 6-key resume'; return status; }
  const next = Number(view.next);
  // One batch on its way at a time: the chain's `next` moves when it is in a block. Sent again after 5 minutes.
  if (state.sent && state.sent.first === next && state.sent.epoch === view.controls && Date.now() - state.sent.at < 5 * 60_000) { status.note = `locks ${next}.. sent, waiting for a block`; return status; }
  const locks = vaultReader.locks();
  let room = BigInt(view.window.limit) - BigInt(view.window.used);
  const left = BigInt(view.reserve.left);
  if (left < room) room = left;
  let count = 0;
  let total = 0n;
  while (count < Math.min(maxBatch, bridge.maxBatch) && next + count < locks.length && locks[next + count].confirmed && !lockProblem(locks[next + count])) {
    const n = BigInt(locks[next + count].nUnits);
    if (total + n > room) break;
    total += n;
    count++;
  }
  if (!count) {
    const lock = locks[next];
    status.note = !lock ? 'no lock waiting' : !lock.confirmed ? `lock ${next} is not final yet` : lockProblem(lock) ?? `the daily limit or the reserve has room for less than lock ${next}`;
    return status;
  }
  const entries = entriesFor(vaultReader, next, count);
  const message = releaseMessage(network, bridge, { first: BigInt(next), epoch: view.controls, entries });
  const parts = new Map();
  const refusals = [];
  await Promise.all(signers.map(async s => {
    try {
      const part = partFromJson(await s.signRelease({ first: next, count, epoch: view.controls }));
      if (part.index !== s.index || !signaturesValid({ message, signatures: [part] }, bridge)) throw new Error(`key ${s.index}: not a valid part for this batch`);
      parts.set(part.index, part);
    } catch (error) { refusals.push(error.message); }
  }));
  if (parts.size < bridge.threshold) { status.note = `locks ${next}..${next + count - 1}: ${parts.size} of 8 signed (${refusals[0] ?? ''})`; return status; }
  const six = [...parts.values()].sort((a, b) => a.index - b.index).slice(0, bridge.threshold); // exactly `threshold`: the rule refuses more
  const bytes = encodeRelease({ first: BigInt(next), epoch: view.controls, entries }, six);
  decodeBridgeItem(bytes, { ...network, bridge });
  const sent = await postItem(nodes, toHex(bytes));
  if (!sent.ok) { status.note = `locks ${next}..${next + count - 1}: no node took the batch: ${sent.problems.join(' | ')}`; log(`reserve: ${status.note}`); return status; }
  state.sent = { first: next, count, epoch: view.controls, at: Date.now(), id: sent.id, signers: six.map(p => p.index), total: String(total) };
  log(`reserve: released locks ${next}..${next + count - 1} (${Number(total) / 1e8} coins), signed by ${six.map(p => p.index).join(', ')}, item ${String(sent.id).slice(0, 12)}… via ${sent.via}`);
  status.note = `locks ${next}..${next + count - 1} sent`;
  return status;
}
