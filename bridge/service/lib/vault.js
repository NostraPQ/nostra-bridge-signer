// Vault v2 on Robinhood Chain: call data for its functions, its views, and a reader that follows its events.
// The reader keeps two views: events up to the confirmed block (kept for good) and the newer ones (read again every
// round, so a block the sequencer drops never sticks).
import { addrWord, b32Word, bytesTail, callData, keccakHex, word, wordsOf } from './evm.js';

export const UNIT = 20_000_000_000n; // token units per coin unit: 2 $NOSTRA per coin
export const COIN = 100_000_000n;

const TOPIC = {
  Locked: keccakHex('Locked(uint256,address,bytes32,uint256,uint256,uint32)'),
  Seeded: keccakHex('Seeded(address,uint256)'),
  BatchProposed: keccakHex('BatchProposed(uint256,uint64,uint32,uint256,uint32,uint256)'),
  OutQueued: keccakHex('OutQueued(uint64,address,uint256,uint256)'),
  OutPaid: keccakHex('OutPaid(uint64,address,uint256,uint256)'),
  BatchPaid: keccakHex('BatchPaid(uint256,uint256)'),
  BatchVoided: keccakHex('BatchVoided(uint256,uint64,uint32)'),
  Halted: keccakHex('Halted(address,uint32)'),
  Resumed: keccakHex('Resumed(uint32,uint64)'),
  Paused: keccakHex('Paused(address)'),
  Unpaused: keccakHex('Unpaused(address)'),
};
const NAME = Object.fromEntries(Object.entries(TOPIC).map(([k, v]) => [v, k]));

const entriesTail = entries => word(entries.length) + entries.map(e => addrWord(e.to) + word(e.nUnits)).join('');
function bytesArrayTail(list) {
  const tails = list.map(bytesTail);
  let offset = 32 * list.length;
  const heads = tails.map(t => { const h = word(offset); offset += t.length / 2; return h; });
  return word(list.length) + heads.join('') + tails.join('');
}
const hexSig = s => (typeof s === 'string' ? s.replace(/^0x/, '') : Buffer.from(s).toString('hex'));

export const encode = {
  lock: (amount, nostraAddress) => callData('lock(uint256,bytes32)', word(amount), b32Word(nostraAddress)),
  seed: amount => callData('seed(uint256)', word(amount)),
  unpause: () => callData('unpause()'),
  pause: () => callData('pause()'),
  guardianHalt: () => callData('guardianHalt()'),
  approve: (spender, amount) => callData('approve(address,uint256)', addrWord(spender), word(amount)),
  transfer: (to, amount) => callData('transfer(address,uint256)', addrWord(to), word(amount)),
  faucet: () => callData('faucet()'),
  propose(first, entries, sigs) {
    const a = entriesTail(entries);
    return callData('propose(uint64,(address,uint256)[],bytes[])', word(first), word(96), word(96 + a.length / 2), a, bytesArrayTail(sigs.map(hexSig)));
  },
  execute: (batchId, entries) => callData('execute(uint256,(address,uint256)[])', word(batchId), word(64), entriesTail(entries)),
  halt: sigs => callData('halt(bytes[])', word(32), bytesArrayTail(sigs.map(hexSig))),
  resume: (voidFromBatch, sigs) => callData('resume(uint64,bytes[])', word(voidFromBatch), word(64), bytesArrayTail(sigs.map(hexSig))),
};

// Reads every view the services and the page need, at `block`.
export async function vaultState(rpc, vault, token, block = 'latest') {
  const one = async sig => wordsOf(await rpc.ethCall(vault, callData(sig), block))[0];
  // Three at a time, not all 13 at once: a public RPC turns away bursts (18 Dec, "Too Many Requests").
  const sigs = ['paused()', 'halted()', 'outEpoch()', 'nextOut()', 'batchesPaid()', 'batchCount()', 'totalLocked()', 'seeded()', 'paidOut()', 'pendingTokens()', 'availableOut()', 'hold()', 'lockCount()'];
  const got = [];
  for (let i = 0; i < sigs.length; i += 3) got.push(...await Promise.all(sigs.slice(i, i + 3).map(one)));
  const [paused, halted, epoch, nextOut, batchesPaid, batchCount, totalLocked, seeded, paidOut, pending, available, hold, lockCount] = got;
  const balance = wordsOf(await rpc.ethCall(token, callData('balanceOf(address)', addrWord(vault)), block))[0];
  return {
    paused: paused === 1n, halted: halted === 1n, epoch: Number(epoch), nextOut: Number(nextOut), batchesPaid: Number(batchesPaid),
    batchCount: Number(batchCount), totalLocked, seeded, paidOut, pending, availableOut: available, hold: Number(hold), lockCount: Number(lockCount), balance,
  };
}

export async function getBatch(rpc, vault, id, block = 'latest') {
  const w = wordsOf(await rpc.ethCall(vault, callData('getBatch(uint256)', word(id)), block));
  return { id, first: Number(w[0]), count: Number(w[1]), proposedAt: Number(w[2]), paysAt: Number(w[3]), epoch: Number(w[4]), paid: w[5] === 1n, total: w[6], entriesHash: '0x' + w[7].toString(16).padStart(64, '0') };
}

export function parseLog(log) {
  const name = NAME[log.topics[0]];
  if (!name) return null;
  const t = log.topics.map(x => BigInt(x));
  const d = wordsOf(log.data);
  const addr = v => '0x' + v.toString(16).padStart(40, '0');
  const base = { name, block: Number(BigInt(log.blockNumber)), tx: log.transactionHash, index: Number(BigInt(log.logIndex)) };
  switch (name) {
    case 'Locked': return { ...base, number: Number(t[1]), holder: addr(t[2]), nostraAddress: '0x' + t[3].toString(16).padStart(64, '0'), amount: d[0], nUnits: d[1], assetId: Number(d[2]) };
    case 'Seeded': return { ...base, from: addr(t[1]), amount: d[0] };
    case 'BatchProposed': return { ...base, batchId: Number(t[1]), first: Number(d[0]), count: Number(d[1]), total: d[2], epoch: Number(d[3]), paysAt: Number(d[4]) };
    case 'OutQueued': return { ...base, number: Number(t[1]), to: addr(t[2]), batchId: Number(t[3]), nUnits: d[0] };
    case 'OutPaid': return { ...base, number: Number(t[1]), to: addr(t[2]), batchId: Number(t[3]), amount: d[0] };
    case 'BatchPaid': return { ...base, batchId: Number(t[1]), total: d[0] };
    case 'BatchVoided': return { ...base, batchId: Number(t[1]), first: Number(d[0]), count: Number(d[1]) };
    case 'Halted': return { ...base, by: addr(t[1]), epoch: Number(d[0]) };
    case 'Resumed': return { ...base, epoch: Number(d[0]), voidFromBatch: Number(d[1]) };
    default: return { ...base };
  }
}

// Follows the vault's events. `confirm` blocks behind the newest count as confirmed (on mainnet the services use the
// finalized block instead). `chunk`: blocks per eth_getLogs call.
export class VaultReader {
  // `confirmTag` ('finalized' on mainnet): a block counts as confirmed once the chain calls it so, instead of `confirm` behind.
  constructor({ rpc, vault, fromBlock, confirm = 240, confirmTag, chunk = 10_000, store, name = 'vault-events' }) {
    Object.assign(this, { rpc, vault, confirm, confirmTag, chunk, store, name });
    const saved = store?.get(name);
    this.cursor = saved?.cursor ?? fromBlock - 1; // last block read into `kept`
    this.kept = (saved?.kept ?? []).map(reviveBig);
    this.recent = [];
    this.latest = this.cursor;
    this.confirmed = this.cursor;
  }
  async _logs(from, to) {
    const out = [];
    for (let a = from; a <= to; a += this.chunk) {
      const b = Math.min(to, a + this.chunk - 1);
      const logs = await this.rpc.logs({ address: this.vault, fromBlock: '0x' + a.toString(16), toBlock: '0x' + b.toString(16) });
      for (const l of logs) { if (l.removed) continue; const p = parseLog(l); if (p) out.push(p); }
    }
    return out.sort((x, y) => x.block - y.block || x.index - y.index);
  }
  async sync() {
    const latest = Number(await this.rpc.blockNumber());
    const confirmed = Math.max(this.cursor, this.confirmTag ? Math.min(latest, Number(await this.rpc.blockNumber(this.confirmTag))) : latest - this.confirm);
    if (confirmed > this.cursor) {
      this.kept.push(...(await this._logs(this.cursor + 1, confirmed)));
      this.cursor = confirmed;
      this.store?.set(this.name, { cursor: this.cursor, kept: this.kept });
    }
    this.recent = latest > confirmed ? await this._logs(confirmed + 1, latest) : [];
    this.latest = latest;
    this.confirmed = confirmed;
    this.syncedAt = Date.now();
  }
  events() { return [...this.kept, ...this.recent]; }
  // Locks in order, each marked confirmed or not. Numbers must run 0, 1, 2 ... with no gap.
  locks() {
    const out = [];
    for (const e of this.kept) if (e.name === 'Locked') out.push({ ...e, confirmed: true });
    for (const e of this.recent) if (e.name === 'Locked') out.push({ ...e, confirmed: false });
    out.forEach((l, i) => { if (l.number !== i) throw new Error(`lock numbers out of order at ${i}`); });
    return out;
  }
  // Every bridge-out the vault knows: queued in a live batch, or paid. Voided batches drop out.
  outs() {
    const queued = new Map();
    const voided = new Set();
    for (const e of this.events()) {
      if (e.name === 'OutQueued') queued.set(e.number, { number: e.number, to: e.to, nUnits: e.nUnits, batchId: e.batchId, proposeTx: e.tx, proposeBlock: e.block });
      else if (e.name === 'BatchVoided') { for (const [n, q] of queued) if (q.batchId === e.batchId && !q.paidTx) { queued.delete(n); voided.add(n); } }
      else if (e.name === 'OutPaid') { const q = queued.get(e.number); if (q) Object.assign(q, { paidTx: e.tx, paidBlock: e.block, amount: e.amount }); }
    }
    return queued;
  }
}

function reviveBig(e) {
  const out = { ...e };
  for (const k of ['amount', 'nUnits', 'total']) if (typeof out[k] === 'string') out[k] = BigInt(out[k]);
  return out;
}
