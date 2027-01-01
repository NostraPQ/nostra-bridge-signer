// The refill (lib/coordinator.js roundSweep) against a fake Nostra node, vault reader and scanner, so every amount is exact.
//   node --test test/sweep.test.js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { Coordinator } from '../lib/coordinator.js';
import { COIN, nostraKeys } from '../lib/nostra.js';
import { Deposits } from '../lib/scan.js';

const network = { name: 'nostra-test-1', genesis: 'ab'.repeat(32), feePerKB: '100000' };
const FEE1 = 1_321_000n; // 13,210 bytes at 100,000 a kB
const FEE2 = 1_125_800n; // 11,258 bytes
const C = n => BigInt(n) * COIN;
const hex = b => Buffer.from(b).toString('hex');
const RH_A = '0x' + '11'.repeat(20);
const RH_B = '0x' + '22'.repeat(20);

function world({ payer = 0, cap = 25_000, min = 1, perRound = 1 } = {}) {
  const deposits = new Deposits({ seed: randomBytes(32) });
  const A = deposits.forRobinhood(RH_A);
  const B = deposits.forRobinhood(RH_B);
  const payerKeys = nostraKeys(randomBytes(32));
  const accounts = new Map();
  const acct = a => { if (!accounts.has(a)) accounts.set(a, { spendable: 0n, nonce: 0, pending: [], keysStored: false, sent: 0n }); return accounts.get(a); };
  acct(payerKeys.address).spendable = C(payer);
  const sent = [];
  const nostra = {
    tip: 1000,
    async status() { return { height: this.tip }; },
    async account(a) { const x = acct(a); return { spendable: String(x.spendable), nonce: String(x.nonce), nextNonce: String(x.nonce + x.pending.length), keysStored: x.keysStored, sent: String(x.sent) }; },
    async pay(h) {
      const b = Buffer.from(h, 'hex');
      let from, at;
      if (b[0] === 1) {
        const lattice = hex(b.subarray(1, 1953));
        from = [RH_A, RH_B].map(r => deposits.keysFor(r)).find(k => hex(k.lattice.publicKey) === lattice)?.address;
        at = 1 + 1952 + 32;
      } else { from = '0x' + hex(b.subarray(1, 33)); at = 33; }
      const p = { form: b[0], from, to: '0x' + hex(b.subarray(at, at + 32)), amount: b.readBigUInt64BE(at + 32), fee: b.readBigUInt64BE(at + 40), nonce: Number(b.readBigUInt64BE(at + 48)), expires: b.readUInt32BE(at + 56) };
      const x = acct(from);
      assert.equal(p.nonce, x.nonce + x.pending.length, 'the counter the node expects');
      assert.ok(p.amount + p.fee <= x.spendable, 'the node refuses a payment over the spendable balance');
      x.pending.push(p);
      sent.push(p);
      return { id: randomBytes(32).toString('hex'), via: 'fake', problems: [] };
    },
    mine() {
      for (const x of accounts.values()) {
        for (const p of x.pending) { x.spendable -= p.amount + p.fee; x.nonce++; x.sent += p.amount; x.keysStored = true; acct(p.to).spendable += p.amount; }
        x.pending = [];
      }
      this.tip++;
    },
  };
  // What the scanner and the vault say: set per test.
  const scan = { numbered: [], refused: [], waiting: [] };
  const vault = { queued: new Map(), confirmed: 500 };
  const scanner = { outs: () => scan };
  const vaultReader = { outs: () => vault.queued, confirmed: 0, get confirmedBlock() { return vault.confirmed; } };
  Object.defineProperty(vaultReader, 'confirmed', { get: () => vault.confirmed });
  const saved = new Map();
  const store = { get: (k, d) => (saved.has(k) ? structuredClone(saved.get(k)) : d), set: (k, v) => saved.set(k, structuredClone(v)) };
  const make = (s = store) => new Coordinator({
    nostra, network, payer: payerKeys, signers: [], vaultReader, scanner, store: s, params: {}, deposits, sweep: { cap, min, perRound }, log: () => {},
  });
  // Helpers: a payment into a deposit address, and its fate.
  let place = 0;
  const into = (deposit, robinhood, coins) => { acct(deposit).spendable += C(coins); return { id: randomBytes(32).toString('hex'), from: '0x' + 'cc'.repeat(32), deposit, robinhood, amount: String(C(coins)), height: 100 + place++ }; };
  const number = (p, n) => { const out = { ...p, number: n, nUnits: BigInt(p.amount) - C(20) }; scan.numbered[n] = out; return out; };
  const pay = (o, { block = 400, to = o.robinhood } = {}) => vault.queued.set(o.number, { number: o.number, to, nUnits: o.nUnits, batchId: 0, paidTx: '0x' + 'ee'.repeat(32), paidBlock: block });
  const queue = o => vault.queued.set(o.number, { number: o.number, to: o.robinhood, nUnits: o.nUnits, batchId: 0 });
  return { A, B, payerKeys, nostra, scan, vault, make, store, into, number, pay, queue, acct, sent };
}

test('S1 only the coins of a paid, final bridge-out move, to the payer, once', async () => {
  const w = world();
  const o0 = w.number(w.into(w.A, RH_A, 100), 0);
  w.pay(o0);
  w.scan.refused.push({ ...w.into(w.A, RH_A, 30), reason: 'below 70 coins' });
  w.scan.waiting.push({ ...w.into(w.A, RH_A, 70), confirmations: 12 });
  w.queue(w.number(w.into(w.A, RH_A, 80), 1)); // proposed, not paid yet
  const c = w.make();
  await c.roundSweep();
  assert.equal(w.sent.length, 1);
  const s = w.sent[0];
  assert.deepEqual([s.form, s.from, s.to, s.amount, s.fee, s.nonce], [1, w.A, w.payerKeys.address, C(100) - FEE1, FEE1, 0]);
  assert.equal(s.expires, 1060);
  assert.equal(c.status.sweep.last.bridgeOuts.join(), '0');
  await c.roundSweep(); // still on its way: nothing more
  w.nostra.mine();
  await c.roundSweep();
  assert.equal(w.sent.length, 1, 'no second sweep');
  assert.equal(w.acct(w.A).spendable, C(30 + 70 + 80), 'the refused, waiting and unpaid coins stay');
  assert.equal(w.acct(w.payerKeys.address).spendable, C(100) - FEE1);
  assert.equal(c.state.sweeps[0].done, 'in a block');
  assert.equal(c.status.sweep.swept, String(C(100) - FEE1));
});

test('S2 not final on Robinhood Chain, or the vault paid another address or amount: nothing moves', async () => {
  const w = world();
  const o0 = w.number(w.into(w.A, RH_A, 100), 0);
  w.pay(o0, { block: 501 }); // paid, but above the finalized block 500
  await w.make().roundSweep();
  assert.equal(w.sent.length, 0);
  w.pay(o0, { to: '0x' + '99'.repeat(20) }); // final, but to someone else
  await w.make().roundSweep();
  assert.equal(w.sent.length, 0);
  w.vault.queued.get(0).to = RH_A; w.vault.queued.get(0).nUnits = C(81); // the right address, another amount
  await w.make().roundSweep();
  assert.equal(w.sent.length, 0);
  w.pay(o0);
  await w.make().roundSweep();
  assert.equal(w.sent.length, 1);
});

test('S3 the state folder lost after a sweep: the chain counts stop a second one', async () => {
  const w = world();
  w.pay(w.number(w.into(w.A, RH_A, 100), 0));
  await w.make().roundSweep();
  w.nostra.mine();
  const empty = { get: (k, d) => d, set: () => {} };
  const again = w.make(empty);
  await again.roundSweep();
  await again.roundSweep();
  assert.equal(w.sent.length, 1);
});

test('S4 coins that came another way (mined to the deposit address) stay', async () => {
  const w = world();
  w.pay(w.number(w.into(w.A, RH_A, 100), 0));
  w.acct(w.A).spendable += C(500); // a block reward, not a bridge-out
  await w.make().roundSweep();
  assert.equal(w.sent[0].amount, C(100) - FEE1);
});

test('S5 the cap: the payer never goes above it; the rest stays in the deposit address', async () => {
  const w = world({ payer: 24_920 });
  w.pay(w.number(w.into(w.A, RH_A, 100), 0));
  const c = w.make();
  await c.roundSweep();
  assert.equal(w.sent[0].amount, C(80));
  assert.equal(c.status.sweep.aboveCap, String(C(100) - FEE1 - C(80)));
  w.nostra.mine();
  await c.roundSweep(); // the payer is at 25,000 now
  assert.equal(w.sent.length, 1);
  assert.match(c.status.sweep.note, /cap of 25000/);
  // The payer spends (a lock paid): room again, and the rest moves.
  w.acct(w.payerKeys.address).spendable -= C(1_000);
  await c.roundSweep();
  assert.equal(w.sent.length, 2);
  assert.equal(w.sent[1].amount, C(100) - FEE1 - C(80) - FEE2);
  assert.equal(w.sent[1].form, 2);
});

test('S6 sweeps on their way count against the cap', async () => {
  const w = world({ payer: 24_850, perRound: 1 });
  w.pay(w.number(w.into(w.A, RH_A, 100), 0));
  w.pay(w.number(w.into(w.B, RH_B, 100), 1));
  const c = w.make();
  await c.roundSweep();
  assert.equal(w.sent.length, 1);
  assert.equal(c.status.sweep.later, String(C(100) - FEE1), 'one a round: the other waits');
  await c.roundSweep(); // not mined: the first still counts
  assert.equal(w.sent.length, 2);
  assert.equal(w.sent[1].amount, C(25_000) - C(24_850) - (C(100) - FEE1));
  w.nostra.mine();
  await c.roundSweep();
  assert.equal(w.acct(w.payerKeys.address).spendable, C(25_000));
  assert.deepEqual(c.state.sweeps.map(s => s.done), ['in a block', 'in a block']);
});

test('S7 a sweep that expires unmined is sent again with the same counter', async () => {
  const w = world();
  w.pay(w.number(w.into(w.A, RH_A, 100), 0));
  const c = w.make();
  await c.roundSweep();
  w.acct(w.A).pending = []; // the node dropped it
  w.nostra.tip += 61;
  await c.roundSweep();
  assert.equal(c.state.sweeps[0].done, 'expired');
  assert.equal(w.sent.length, 2);
  assert.equal(w.sent[1].nonce, 0);
  w.nostra.mine();
  await c.roundSweep();
  assert.equal(w.acct(w.payerKeys.address).spendable, C(100) - FEE1);
});

test('S8 a later paid bridge-out to the same address moves with the short form', async () => {
  const w = world();
  w.pay(w.number(w.into(w.A, RH_A, 100), 0));
  const o1 = w.number(w.into(w.A, RH_A, 80), 1);
  w.queue(o1);
  const c = w.make();
  await c.roundSweep();
  w.nostra.mine();
  w.pay(o1);
  await c.roundSweep();
  assert.equal(w.sent.length, 2);
  assert.deepEqual([w.sent[1].form, w.sent[1].from, w.sent[1].nonce, w.sent[1].amount, w.sent[1].fee], [2, w.A, 1, C(80) - FEE2, FEE2]);
  w.nostra.mine();
  await c.roundSweep();
  assert.equal(w.sent.length, 2);
  assert.equal(w.acct(w.A).spendable, 0n);
});

test('S9 off without config.sweep', async () => {
  const w = world();
  w.pay(w.number(w.into(w.A, RH_A, 100), 0));
  const c = w.make();
  c.sweep = null;
  await c.roundSweep();
  assert.equal(w.sent.length, 0);
});
