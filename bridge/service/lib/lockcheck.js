// A lock is checked again before any key signs its release (20 Dec 2026). The vault reader's event list
// is one RPC's word; here every Robinhood Chain source this server has (its own RPC, plus `extra` ones such as a second provider)
// is asked, apart from that list:
//   - the vault's code is the reviewed code (keccak-256 of eth_getCode = `codeHash`);
//   - the lock's block is at or below the source's finalized block;
//   - lockCount() is above the lock's number, and getLock(number) gives the same holder, amount, Nostra address and units (state
//     at `latest`: the public RPC keeps no old state, and a lock never changes once it is in the vault);
//   - the lock's transaction receipt: succeeded, in that block, with exactly this one Locked event from the vault;
//   - the block's hash at that height is the receipt's, and the same on every source.
// Any difference, error or missing answer refuses, and nothing is signed. Fewer sources than `minSources` refuses too. A lock found
// right is remembered by number, transaction and block hash (it can't change once final).
import { callData, keccakHex, word, wordsOf } from './evm.js';
import { parseLog } from './vault.js';

const hex = n => '0x' + Number(n).toString(16);
const addr = w => '0x' + w.toString(16).padStart(40, '0');
const b32 = w => '0x' + w.toString(16).padStart(64, '0');

export class LockCheck {
  // sources: [{ name, rpc }] (rpc: lib/evm.js rpcClient); vault: its address; codeHash: '0x…' (64 hex), or null to skip
  constructor({ sources, vault, codeHash = null, minSources = 1 }) {
    if (!Array.isArray(sources) || !sources.length) throw new Error('LockCheck needs at least one Robinhood Chain source');
    if (codeHash !== null && !/^0x[0-9a-f]{64}$/.test(codeHash)) throw new Error('codeHash is 0x and 64 lowercase hex');
    Object.assign(this, { sources, vault: vault.toLowerCase(), codeHash, minSources });
    this.good = new Map(); // lock number -> `${tx}:${blockHash}` once every source agreed
  }

  // Throws, naming the source and what differs, unless every source confirms `lock` (a vault reader's Locked event).
  async confirm(lock) {
    if (this.sources.length < this.minSources) throw new Error(`lock ${lock.number}: ${this.sources.length} Robinhood Chain source(s), ${this.minSources} needed`);
    const known = this.good.get(lock.number);
    if (known && known.startsWith(`${lock.tx}:`)) return;
    const hashes = await Promise.all(this.sources.map(s => this.on(s, lock).catch(error => { throw new Error(`lock ${lock.number}: ${s.name}: ${error.message}`); })));
    if (new Set(hashes).size !== 1) throw new Error(`lock ${lock.number}: the sources disagree on block ${lock.block}'s hash (${hashes.map((h, i) => `${this.sources[i].name} ${h.slice(0, 12)}…`).join(', ')})`);
    this.good.set(lock.number, `${lock.tx}:${hashes[0]}`);
  }

  async confirmAll(locks) { for (const l of locks) await this.confirm(l); }

  // One source's checks; returns the block hash it gives for the lock's block.
  async on({ rpc }, lock) {
    const v = this.vault;
    const [fin, code, count, got, receipt, block] = await Promise.all([
      rpc.call('eth_getBlockByNumber', ['finalized', false]),
      this.codeHash ? rpc.call('eth_getCode', [v, 'latest']) : null,
      rpc.ethCall(v, callData('lockCount()')),
      rpc.ethCall(v, callData('getLock(uint256)', word(lock.number))).catch(() => null),
      rpc.call('eth_getTransactionReceipt', [lock.tx]),
      rpc.call('eth_getBlockByNumber', [hex(lock.block), false]),
    ]);
    if (!fin?.number || Number(BigInt(fin.number)) < lock.block) throw new Error(`block ${lock.block} is not final there (finalized ${fin?.number ? Number(BigInt(fin.number)) : 'unknown'})`);
    if (this.codeHash && keccakHex(code ?? '0x') !== this.codeHash) throw new Error('the vault\'s code is not the reviewed code');
    if (!(wordsOf(count ?? '0x')[0] > BigInt(lock.number))) throw new Error('the vault has no such lock (lockCount)');
    const [holder, amount, nostra, nUnits] = wordsOf(got ?? '0x');
    if (amount === undefined) throw new Error('getLock gave no answer');
    if (addr(holder) !== lock.holder.toLowerCase() || amount !== BigInt(lock.amount) || b32(nostra) !== lock.nostraAddress || nUnits !== BigInt(lock.nUnits)) throw new Error('getLock differs from the Locked event');
    if (!receipt) throw new Error(`no receipt for ${lock.tx}`);
    if (receipt.status !== '0x1') throw new Error('the lock\'s transaction failed');
    if (Number(BigInt(receipt.blockNumber)) !== lock.block) throw new Error(`the receipt is in block ${Number(BigInt(receipt.blockNumber))}, not ${lock.block}`);
    const events = receipt.logs.filter(l => l.address.toLowerCase() === v).map(parseLog).filter(e => e?.name === 'Locked' && e.number === lock.number);
    const e = events[0];
    if (events.length !== 1 || e.holder !== lock.holder.toLowerCase() || e.nostraAddress !== lock.nostraAddress || e.amount !== BigInt(lock.amount) || e.nUnits !== BigInt(lock.nUnits) || e.assetId !== 0) throw new Error('the receipt\'s Locked event differs');
    if (!block?.hash || block.hash !== receipt.blockHash) throw new Error(`block ${lock.block}'s hash differs from the receipt's`);
    return block.hash;
  }
}
