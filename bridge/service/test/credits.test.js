// What the bridge paid to each address (lib/credits.js) against a fake Nostra node: the block each reserve batch paid in
// (bridge.js startBlock: first block at or after at + wait whose start isn't paused), voided entries left out, the payer's
// payments, and the node's log read only when something new was credited.
//   node --test test/credits.test.js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { creditList, paidBlock, syncCredits } from '../lib/credits.js';

const A = '0x' + 'aa'.repeat(32), B = '0x' + 'bb'.repeat(32), T = '0x' + 'ee'.repeat(32);
const ctl = (height, action, voidFrom = '0') => ({ height, action, voidFrom });

test('C1 the block a batch pays in, as the rule pays it (pauses and resumes replayed)', () => {
  const open = [ctl(100, 'resume', '4')];
  assert.equal(paidBlock(110, 30, open), 140, 'no pause: at + wait');
  assert.equal(paidBlock(110, 30, []), 140, 'no controls');
  assert.equal(paidBlock(110, 30, [...open, ctl(120, 'pause'), ctl(125, 'resume')]), 155, 'paused and resumed: the wait starts again at the resume');
  assert.equal(paidBlock(110, 30, [...open, ctl(120, 'pause'), ctl(150, 'resume')]), 180, 'paused over the due block: the resume + the full wait');
  assert.equal(paidBlock(110, 30, [...open, ctl(140, 'pause')]), 140, 'paused in the due block: the credit came first');
  assert.equal(paidBlock(110, 30, [...open, ctl(139, 'pause'), ctl(141, 'resume')]), 171, 'paused just before it was due');
  assert.equal(paidBlock(110, 30, [...open, ctl(120, 'pause')]), null, 'still paused: not paid');
  assert.equal(paidBlock(110, 30, [...open, ctl(120, 'pause'), ctl(150, 'resume'), ctl(150, 'pause'), ctl(160, 'resume')]), 190, 'resumed and paused again in one block');
  assert.equal(paidBlock(110, 30, [...open, ctl(110, 'pause'), ctl(112, 'resume')]), 142, 'paused in the release\'s own block');
});

function node({ payments = {}, rel, view, times = {} }) {
  const calls = { releases: 0, bridge: 0, payment: 0, block: 0 };
  return {
    calls,
    async payment(id) { calls.payment++; return payments[id]; },
    async releases(from) { calls.releases++; assert.equal(typeof from, 'bigint'); return rel(); },
    async bridge() { calls.bridge++; return view(); },
    async block(h) { calls.block++; return { height: h, time: times[h] ?? 1_000_000 + h * 60 }; },
  };
}

test('C2 payer payments and reserve batches become one record per lock; voided entries and other addresses stay out', async () => {
  let credited = '7';
  const batches = [
    { height: 110, id: 'b1', first: '4', entries: [{ lock: '4', to: A, amount: '5000', status: 'paid' }, { lock: '5', to: B, amount: '700', status: 'paid' }] },
    { height: 120, id: 'false', first: '6', entries: [{ lock: '6', to: T, amount: '9999999', status: 'voided' }] },
    { height: 130, id: 'b3', first: '6', entries: [{ lock: '6', to: A, amount: '300', status: 'paid' }] },
  ];
  const controls = [ctl(100, 'resume', '4'), ctl(121, 'pause'), ctl(125, 'resume', '6')];
  const n = node({
    payments: { p0: { to: B, amount: '100', height: 50, time: 4000 }, p1: { to: A, amount: '200', height: 55, time: 4300 }, p2: { to: A, amount: '50', height: 56, time: 4360 }, p3: { to: B, amount: '60', height: null } },
    rel: () => ({ credited, next: '7', batches, controls }),
    view: () => ({ wait: 30, startPaused: true, firstLock: '2' }),
  });
  const credits = {};
  const inSent = { 0: { id: 'p0' }, 1: { id: 'p1' }, 2: { id: 'p2' }, 3: { id: 'p3' } };
  assert.equal(await syncCredits({ nostra: n, credits, reserve: { active: true, credited }, inSent, paidThrough: 4 }), true);
  assert.deepEqual(Object.keys(credits.payer), ['0', '1', '2'], 'lock 3: its payment is not in a block yet');
  assert.deepEqual(credits.payer[1], { lock: 1, to: A, nUnits: '200', paidBy: 'payer', paidAtBlock: 55, paidAtTime: 4300, paymentId: 'p1' });
  assert.deepEqual(credits.reserve[4], { lock: 4, to: A, nUnits: '5000', paidBy: 'reserve', paidAtBlock: 155, paidAtTime: 1_000_000 + 155 * 60, releaseId: 'b1', releasedAtBlock: 110 });
  assert.equal(credits.reserve[5].paidAtBlock, 155, 'the resume at 125 restarted the wait');
  assert.equal(credits.reserve[6].releaseId, 'b3', 'lock 6: the batch that paid it, not the voided one');
  assert.equal(credits.reserve[6].paidAtBlock, 160);
  assert.equal(credits.reserveThrough, 7);
  assert.ok(!creditList(credits).some(c => c.to === T), 'the voided entry is nobody\'s credit');
  assert.deepEqual(creditList(credits).map(c => c.lock), [6, 5, 4, 2, 1, 0], 'newest lock first');
  assert.equal(n.calls.block, 2, 'one block read per paying block (155, 160)');

  // nothing new: the node's log is not read again; the payer's waiting payment is looked up again until it is in a block
  const before = { ...n.calls };
  assert.equal(await syncCredits({ nostra: n, credits, reserve: { active: true, credited: '7' }, inSent, paidThrough: 4 }), false);
  assert.equal(n.calls.releases, before.releases);
  assert.equal(n.calls.payment, before.payment + 1);
});

test('C3 a credited lock missing from the node\'s log is not skipped: the record waits and reads again', async () => {
  const logged = [{ height: 110, id: 'b1', first: '4', entries: [{ lock: '4', to: A, amount: '5000', status: 'paid' }] }];
  const n = node({ rel: () => ({ credited: '6', batches: logged, controls: [ctl(100, 'resume', '4')] }), view: () => ({ wait: 30, startPaused: true, firstLock: '2' }) });
  const credits = {};
  const lines = [];
  await syncCredits({ nostra: n, credits, reserve: { active: true, credited: '6' }, inSent: {}, paidThrough: 4, log: t => lines.push(t) });
  assert.deepEqual(Object.keys(credits.reserve), ['4']);
  assert.equal(credits.reserveThrough, undefined, 'lock 5 has no record: not past it');
  assert.match(lines[0], /below 6/);
  logged.push({ height: 112, id: 'b2', first: '5', entries: [{ lock: '5', to: B, amount: '10', status: 'paid' }] });
  await syncCredits({ nostra: n, credits, reserve: { active: true, credited: '6' }, inSent: {}, paidThrough: 4 });
  assert.equal(credits.reserveThrough, 6);
  assert.equal(credits.reserve[5].paidAtBlock, 142);
});

test('C4 before the reserve is open nothing is read from the node\'s log', async () => {
  const n = node({ rel: () => assert.fail('read'), view: () => assert.fail('read') });
  const credits = {};
  assert.equal(await syncCredits({ nostra: n, credits, reserve: { active: false, credited: '2' }, inSent: {}, paidThrough: 0 }), false);
  assert.equal(await syncCredits({ nostra: n, credits, reserve: undefined, inSent: {}, paidThrough: 0 }), false);
  assert.deepEqual(creditList(credits), []);
});
