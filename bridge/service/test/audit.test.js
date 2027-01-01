// The bridge review's fixes (20 Dec 2026) without a network: the lock check on every source before signing, no daily
// ceiling of the signers' own, the pause sent again when no node took it, the frozen mainnet settings.
//   node --test test/audit.test.js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { addrWord, b32Word, callData, keccakHex, word } from '../lib/evm.js';
import { checkFrozen, MAINNET } from '../lib/frozen.js';
import { LockCheck } from '../lib/lockcheck.js';
import { ReserveSigner } from '../lib/reserve.js';
import { loadSignerPqKeys } from '../lib/keys.js';
import { makeSignerKey } from '../../release-service/src/keyfile.js';
import { makeBridge } from '../lib/rule/bridge.js';

const VAULT = '0x' + '5a'.repeat(20);
const LOCKED = keccakHex('Locked(uint256,address,bytes32,uint256,uint256,uint32)');
const CODE = '0x6080604052';
const lock = { number: 7, holder: '0x' + '11'.repeat(20), nostraAddress: '0x' + 'ab'.repeat(32), amount: 600n * 10n ** 18n, nUnits: 300n * 10n ** 8n, assetId: 0, tx: '0x' + 'cd'.repeat(32), block: 1000, confirmed: true };
const hx = n => '0x' + BigInt(n).toString(16);

// A fake Robinhood RPC that tells the truth about `lock`, unless `lie` changes one answer.
function rpc(lie = {}) {
  const calls = { n: 0 };
  const blockHash = lie.blockHash ?? '0x' + 'be'.repeat(32);
  const answers = {
    finalized: { number: hx(lie.finalized ?? 1200) },
    code: lie.code ?? CODE,
    count: '0x' + word(lie.count ?? 9),
    getLock: '0x' + addrWord(lie.holder ?? lock.holder) + word(lie.amount ?? lock.amount) + b32Word(lie.nostra ?? lock.nostraAddress) + word((lie.amount ?? lock.amount) / 20_000_000_000n),
    receipt: lie.noReceipt ? null : {
      status: lie.failed ? '0x0' : '0x1', blockNumber: hx(lie.receiptBlock ?? lock.block), blockHash,
      logs: [{ address: VAULT, topics: [LOCKED, '0x' + word(lock.number), '0x' + addrWord(lock.holder), '0x' + b32Word(lie.logNostra ?? lock.nostraAddress)], data: '0x' + word(lock.amount) + word(lock.nUnits) + word(0), blockNumber: hx(lock.block), transactionHash: lock.tx, logIndex: '0x0' }],
    },
    block: { number: hx(lock.block), hash: lie.otherBlockHash ?? blockHash },
  };
  return {
    calls,
    async call(method, params) {
      calls.n++;
      if (method === 'eth_getBlockByNumber') return params[0] === 'finalized' ? answers.finalized : answers.block;
      if (method === 'eth_getCode') return answers.code;
      if (method === 'eth_getTransactionReceipt') return answers.receipt;
      throw new Error(`unexpected ${method}`);
    },
    async ethCall(to, data) {
      calls.n++;
      if (data === callData('lockCount()')) return answers.count;
      if (data.startsWith(callData('getLock(uint256)', word(0)).slice(0, 10))) return answers.getLock;
      throw new Error('unexpected call');
    },
  };
}
const check = (sources, more = {}) => new LockCheck({ sources: sources.map((r, i) => ({ name: `source ${i + 1}`, rpc: r })), vault: VAULT, codeHash: keccakHex(CODE), ...more });

test('A1 a lock is signed only when every source confirms it; any lie, gap or missing answer refuses', async () => {
  const a = rpc(), b = rpc();
  await check([a, b]).confirm(lock);
  const cases = [
    [{ nostra: '0x' + 'ee'.repeat(32) }, /getLock differs/],
    [{ amount: lock.amount * 2n }, /getLock differs/],
    [{ count: 7 }, /no such lock/],
    [{ finalized: 999 }, /not final there/],
    [{ code: '0x6080604053' }, /not the reviewed code/],
    [{ noReceipt: true }, /no receipt/],
    [{ failed: true }, /transaction failed/],
    [{ receiptBlock: 1001 }, /receipt is in block 1001/],
    [{ logNostra: '0x' + 'ee'.repeat(32) }, /Locked event differs/],
    [{ otherBlockHash: '0x' + 'ff'.repeat(32) }, /hash differs from the receipt/],
  ];
  for (const [lie, why] of cases) await assert.rejects(check([rpc(), rpc(lie)]).confirm(lock), why, JSON.stringify(lie, (k, v) => (typeof v === 'bigint' ? String(v) : v)));
  // two sources, each consistent with itself, on different chains: their block hashes differ
  await assert.rejects(check([rpc(), rpc({ blockHash: '0x' + '77'.repeat(32) })]).confirm(lock), /disagree on block 1000's hash/);
  // too few sources
  await assert.rejects(check([rpc()], { minSources: 2 }).confirm(lock), /1 Robinhood Chain source\(s\), 2 needed/);
  // a lock found right is not asked again
  const c = check([a]);
  await c.confirm(lock);
  const n = a.calls.n;
  await c.confirm(lock);
  assert.equal(a.calls.n, n);
});

// 8 throwaway post-quantum key sets, as the signer services load them.
const dir = mkdtempSync(join(tmpdir(), 'audit-keys-'));
const pq = Array.from({ length: 8 }, (_, i) => loadSignerPqKeys(makeSignerKey({ dir, index: i, who: 'test', entropy: randomBytes(32) }).secretFile, i));
rmSync(dir, { recursive: true, force: true });
const bridge = makeBridge({ from: 100, signers: pq.map(k => ({ lattice: k.lattice.publicKey, hash: k.hash.publicKey })), source: { chainId: 4663n, vault: VAULT }, threshold: 6, pause: 2, resume: 6 });
const network = { name: 'nostra-test-1', genesis: 'cb'.repeat(32) };
const locks = Array.from({ length: 9 }, (_, n) => ({ ...lock, number: n }));
const view = (used, extra = {}) => ({ active: true, paused: false, controls: 1, next: '7', credited: '7', height: 500, window: { blocks: 1440, limit: String(50_000_000n * 10n ** 8n), used: String(used) }, pending: [], ...extra });
const signer = ({ answer, ...more } = {}) => new ReserveSigner({ held: new Map([[0, pq[0]], [1, pq[1]]]), read: async () => answer ?? { view: view(0), network, bridge }, vaultReader: { locks: () => locks, syncedAt: Date.now() }, ...more });

test('A2 no ceiling of the signers\' own (20 Dec): a key signs whatever the window has released, up to the rule; a lock the check refuses is refused, and noted', async () => {
  const busy = signer({ answer: { view: view(49_999_700n * 10n ** 8n), network, bridge } }); // the rule's whole window but 300 coins
  const part = await busy.signRelease(0, { first: 7, count: 1, epoch: 1 });
  assert.equal(part.index, 0);
  assert.equal('dailyCap' in busy.health, false);
  const lying = signer({ lockCheck: { sources: [1], minSources: 1, confirmAll: async () => { throw new Error('lock 7: source 2: getLock differs from the Locked event'); } } });
  await assert.rejects(lying.signRelease(0, { first: 7, count: 1, epoch: 1 }), /getLock differs/);
  assert.match(lying.health.refused[0].why, /getLock differs/);
});

test('A3 the automatic pause: sent again when no node took it, and again if the rule is still open 3 blocks later', async () => {
  let height = 500, accept = false;
  const posted = [];
  const node = { base: 'node', releases: async () => ({ batches: [{ id: 'x', entries: [{ lock: '7', to: '0x' + 'ee'.repeat(32), amount: '1', status: 'pending' }] }] }), postBridge: async h => { posted.push(h); if (!accept) throw new Error('busy'); return { id: 'p' }; } };
  const s = signer({ nostra: node });
  s.read = async () => ({ view: view(0, { height, pending: [{ id: 'x' }] }), network, bridge });
  await s.watch();
  assert.equal(posted.length, 1); assert.equal(s.pauseSentFor, null, 'not taken: not marked as sent');
  accept = true;
  await s.watch();
  assert.equal(posted.length, 2); assert.equal(s.pauseSentFor, 1);
  height = 502; await s.watch();
  assert.equal(posted.length, 2, 'taken 2 blocks ago: not again yet');
  height = 503; await s.watch();
  assert.equal(posted.length, 3, 'still open 3 blocks later: sent again');
});

test('A4 mainnet services refuse to start with a changed fee, minimum, maximum or start height', () => {
  const frozen = { feeCoins: 20, minCoins: 50, maxCoins: 500_000, fromHeight: 5650 };
  assert.doesNotThrow(() => checkFrozen(frozen, MAINNET.vault));
  for (const [k, v] of [['feeCoins', 10], ['minCoins', 49], ['maxCoins', 600_000], ['fromHeight', 5000]]) assert.throws(() => checkFrozen({ ...frozen, [k]: v }, MAINNET.vault.toUpperCase().replace('0X', '0x')), new RegExp(`${k} is ${v}.*frozen`));
  assert.doesNotThrow(() => checkFrozen({ ...frozen, feeCoins: 10 }, VAULT), 'other vaults (testnet, tests) are free');
});
