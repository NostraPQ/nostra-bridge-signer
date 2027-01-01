// The way back's own checks (21 Dec 2026): coins that came in are never used again (whoever holds the deposit seed could send them
// round and be paid every time), a server whose node is behind doesn't halt a true batch, and the deposit list can't fill or
// poison a signer.   node --test test/wayback.test.js
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import { entriesHash, hexOf } from '../lib/evm.js';
import { getJson } from '../lib/getjson.js';
import { COIN } from '../lib/nostra.js';
import { TrustedDeposits, usedUpTo } from '../lib/remote.js';
import { NostraScanner } from '../lib/scan.js';
import { Blind, decide, judge } from '../lib/wayback.js';

const addr = b => '0x' + b.repeat(32), rh = b => '0x' + b.repeat(20);
const D1 = addr('d1'), D2 = addr('d2'), PAYER = addr('aa'), USER = addr('b0'), MINE = addr('b1');
const C = n => String(BigInt(n) * COIN);
let ids = 0;
const pay = (from, to, coins, more = {}) => ({ id: String(++ids).padStart(64, '0'), kind: 'payment', from, to, amount: C(coins), fee: '1321000', ...more });
const store = () => { const m = new Map(); return { get: (k, d) => (m.has(k) ? JSON.parse(m.get(k)) : d), set: (k, v) => m.set(k, JSON.stringify(v)) }; };

// A node whose blocks are `blocks` (height -> payments); a block a minute, the newest one `behind` seconds old.
function chain(blocks, { tip = 100, behind = 30 } = {}) {
  const c = {
    tip, behind, blocks: new Map(Object.entries(blocks).map(([h, p]) => [Number(h), p])),
    status: async () => ({ height: c.tip }),
    block: async h => { if (h > c.tip) throw new Error('no such block'); return { height: h, id: 'id' + h, time: Math.floor(Date.now() / 1000) - c.behind - 60 * (c.tip - h), payments: c.blocks.get(h) ?? [] }; },
    account: async a => {
      const all = [...c.blocks].sort(([x], [y]) => x - y).flatMap(([h, ps]) => ps.filter(p => p.from === a || p.to === a).map(p => ({ ...p, height: h })));
      return { count: all.length, payments: all.slice(-50).reverse() };
    },
  };
  return c;
}
const params = { depth: 10, fromHeight: 1, feeCoins: 20, minCoins: 50, maxCoins: 500_000 };
const list = m => ({ robinhoodOf: d => m[d] });
const guarded = (api, deposits = list({ [D1]: rh('11'), [D2]: rh('22') }), s = store()) => new NostraScanner({ api, deposits, params: { ...params, watch: { payer: PAYER, payerUntil: 50 } }, store: s });

test('W1 coins that came in and leave a deposit address for anything but the sweep are seen at once, in a block of any depth', async () => {
  const api = chain({ 60: [pay(USER, D1, 600)], 99: [pay(D1, D2, 599)] });
  const s = guarded(api);
  await s.sync();
  assert.equal(s.reused.length, 1);
  assert.match(s.reused[0].why, /left a deposit address/);
  assert.equal(s.reused[0].height, 99);
  await s.sync();
  assert.equal(s.reused.length, 1, 'listed once');
});

test('W2 the thief\'s ways round it: through an address of their own, as a huge fee, by a key change, from the payout account, and into a new listed address', async () => {
  const cases = {
    'to their own address': [pay(D1, MINE, 599)],
    'back to the user': [pay(D1, USER, 599)],
    'a sweep with the coins in its fee': [pay(D1, PAYER, 1, { fee: C(590) })],
    'a sweep with a coin of fee (one of many)': [pay(D1, PAYER, 1, { fee: C(1) })],
    'a sweep with a fee well above the real one': [pay(D1, PAYER, 1, { fee: '4000000' })],
    'a sweep of next to nothing (one of many)': [pay(D1, PAYER, 0, { amount: '1' })],
    'a key change': [pay(D1, D1, 0, { kind: 'keyChange' })],
    'from the payout account': [pay(PAYER, D2, 599)],
    'from the payout account to anyone': [pay(PAYER, MINE, 1)],
  };
  for (const [name, payments] of Object.entries(cases)) {
    const s = guarded(chain({ 60: [pay(USER, D1, 600)], 80: payments }));
    await s.sync();
    assert.equal(s.reused.length, 1, name);
  }
});

test('W3 what the bridge itself does is fine: sweeps to the payout account, and the payout account\'s old payments of the way in', async () => {
  const s = guarded(chain({ 20: [pay(PAYER, USER, 50)], 50: [pay(PAYER, USER, 50)], 60: [pay(USER, D1, 600)], 80: [pay(D1, PAYER, 599)], 81: [pay(USER, MINE, 5), pay(USER, D2, 70)] }));
  await s.sync();
  assert.deepEqual(s.reused, []);
  assert.equal(s.outs().numbered.length, 2, 'the numbering is as before');
  const plain = new NostraScanner({ api: chain({ 60: [pay(USER, D1, 600)], 80: [pay(D1, D2, 599)] }), deposits: list({ [D1]: rh('11'), [D2]: rh('22') }), params, store: store() });
  await plain.sync();
  assert.deepEqual(plain.reused, [], 'without the setting (the testnet) nothing is watched');
});

test('W4 it is remembered over a restart, and an address listed late is still caught before its payment counts', async () => {
  const keep = store();
  const m = { [D1]: rh('11') };
  const api = chain({ 95: [pay(MINE, D2, 600)], 96: [pay(D2, MINE, 599)] }); // D2 is not listed yet
  const s = guarded(api, { robinhoodOf: d => m[d] }, keep);
  await s.sync();
  assert.equal(s.reused.length, 0);
  m[D2] = rh('22'); // listed now, 5 blocks before the payment would count
  await s.sync();
  assert.equal(s.reused.length, 1);
  assert.equal(s.outs().numbered.length, 0, 'seen before it counts');
  const again = guarded(chain({}), { robinhoodOf: d => m[d] }, keep);
  assert.equal(again.reused.length, 1);
  // a payment the team made and checked itself is named in the settings, by its id: then it no longer stops anything
  const id = again.reused[0].id;
  const cleared = new NostraScanner({ api, deposits: { robinhoodOf: d => m[d] }, params: { ...params, watch: { payer: PAYER, payerUntil: 50, known: [id] } }, store: keep });
  assert.equal(cleared.reused.length, 0); await cleared.sync(); assert.equal(cleared.reused.length, 0);
});

// A batch in the vault, as getBatch gives it. hold: 1 hour; made `age` seconds ago.
const NOW = 1_800_000_000;
const e = (b, coins) => ({ to: rh(b), nUnits: BigInt(coins) * COIN });
const batch = (first, entries, age = 60, id = 5) => ({ id, first, count: entries.length, proposedAt: NOW - age, paysAt: NOW - age + 3600, total: entries.reduce((s, x) => s + x.nUnits, 0n) * 20_000_000_000n, entriesHash: hexOf(entriesHash(entries)) });
const outs = entries => entries.map(x => ({ robinhood: x.to, nUnits: x.nUnits }));

test('W5 judging a batch: right, false in what both sides have, near (seen, not deep enough yet), or missing here', () => {
  const [a, b, c, bad] = [e('11', 100), e('22', 200), e('33', 300), e('ee', 300)];
  assert.equal(judge({ batch: batch(0, [a, b]), numbered: outs([a, b, c]), near: outs([a, b, c]) }), 'right');
  assert.equal(judge({ batch: batch(0, [a, bad]), numbered: outs([a, b, c]), near: outs([a, b, c]) }), 'false');
  assert.equal(judge({ batch: batch(1, [b, c]), numbered: outs([a, b]), near: outs([a, b, c]) }), 'near');
  assert.equal(judge({ batch: batch(1, [b, c]), numbered: outs([a, b]), near: outs([a, b]) }), 'missing');
  assert.equal(judge({ batch: batch(1, [bad, c]), entries: [bad, c], numbered: outs([a, b]), near: outs([a, b]) }), 'false', 'one entry is known here and differs: no need to wait for the rest');
  assert.equal(judge({ batch: batch(1, [bad]), numbered: outs([a]), near: outs([a, b]) }), 'missing', 'only shallow blocks disagree: they can still change');
  assert.equal(judge({ batch: batch(7, [a]), numbered: outs([a]), near: outs([a]) }), 'missing');
});

test('W6 what to do: a false batch is halted at once; a missing one after 10 minutes when this node is up to date; a node that is behind waits, and lets only small sums pass', () => {
  const hold = 3600, missing = (age, coins = 500, id = 5) => batch(3, [e('11', coins)], age, id);
  const does = (verdict, b, current, blind = new Blind({ maxCoins: 10_000 })) => decide({ verdict, batch: b, hold, now: NOW, current, blind }).act;
  assert.equal(does('right', missing(3000), false), 'ok');
  assert.equal(does('near', missing(3000), false), 'ok');
  assert.equal(does('false', missing(1), true), 'halt');
  assert.equal(does('false', missing(1), false), 'halt');
  assert.equal(does('missing', missing(599), true), 'wait');
  assert.equal(does('missing', missing(600), true), 'halt', 'this node has everything the others have: the bridge-out does not exist');
  assert.equal(does('missing', missing(2699), false), 'wait', 'behind: time to be repaired');
  assert.equal(does('missing', missing(2700), false), 'let');
  assert.equal(does('missing', missing(2700, 10_001), false), 'halt', 'a large sum it can\'t check never passes');
  // many small ones while it is behind: all together never more than the limit
  const blind = new Blind({ maxCoins: 10_000 });
  assert.equal(does('missing', missing(2700, 6_000, 5), false, blind), 'let');
  assert.equal(does('missing', missing(2800, 6_000, 5), false, blind), 'let', 'the same batch counts once');
  assert.equal(does('missing', missing(2700, 4_000, 6), false, blind), 'let');
  assert.equal(does('missing', missing(2700, 1, 7), false, blind), 'halt');
  blind.done(5);
  assert.equal(does('missing', missing(2700, 1, 7), false, blind), 'let', 'proved right since: its room is free again');
  // a short hold (tests, testnet) scales the times
  assert.equal(decide({ verdict: 'missing', batch: { ...missing(0), paysAt: NOW + 20 }, hold: 24, now: NOW, current: true, blind }).act, 'halt');
});

test('W7 the scanner says how old its newest block is, and which payments would count soon', async () => {
  const api = chain({ 60: [pay(USER, D1, 600)], 96: [pay(USER, D2, 70), pay(USER, D2, 5)] }, { behind: 45 });
  const s = guarded(api);
  await s.sync();
  assert.ok(Math.abs(Date.now() / 1000 - 45 - s.tipTime) < 5);
  const o = s.outs();
  assert.equal(o.numbered.length, 1); assert.equal(o.near.length, 2, 'the 5-coin one is below the minimum');
  assert.equal(o.near[1].robinhood, rh('22')); assert.equal(o.near[1].nUnits, 50n * COIN);
});

// (These tests are about the other rules: every address here is proven. The proofs themselves: test/depositproof.test.js.)
const PROVEN = { bridge: {}, proofs: async l => l.map(deposit => ({ deposit })), verify: () => true };
const deposits = (api, keptHeight, more = {}) => new TrustedDeposits({ ...PROVEN, store: store(), usedBefore: a => usedUpTo({ api, address: a, height: keptHeight }), ...more });

test('L1 a listed address that was already used is refused: nobody\'s old address becomes a deposit address', async () => {
  const api = chain({ 20: [pay(USER, MINE, 5000)], 95: [pay(USER, D1, 100)] });
  const logs = [];
  const t = deposits(api, 90, { log: x => logs.push(x) });
  await t.refresh([{ deposit: MINE, robinhood: rh('ee') }, { deposit: D1, robinhood: rh('11') }]);
  assert.equal(t.robinhoodOf(MINE), undefined);
  assert.equal(t.robinhoodOf(D1), rh('11'), 'paid a moment ago, before this server asked: fine');
  assert.equal(t.late.size, 1); assert.match(logs.join(), /ALARM.*already used/);
  await t.refresh([{ deposit: MINE, robinhood: rh('ee') }]);
  assert.equal(logs.length, 1, 'said once');
  t.byDeposit.set(D2, rh('22')); t.list.push({ deposit: D2, robinhood: rh('22') });
  await t.refresh([{ deposit: D2, robinhood: rh('ee') }]);
  assert.equal(t.robinhoodOf(D2), rh('22'), 'the first pair stays, as before');
});

test('L4 more payments than the node lists (50): new ones never make a new address look old, and one old payment is still found', async () => {
  const dust = n => Array.from({ length: n }, () => pay(USER, D1, 1));
  assert.equal(await usedUpTo({ api: chain({ 95: dust(51) }), address: D1, height: 90 }), false, 'all in one block, a minute ago');
  assert.equal(await usedUpTo({ api: chain({ 93: dust(40), 95: dust(300), 100: dust(1) }), address: D1, height: 90 }), false);
  assert.equal(await usedUpTo({ api: chain({ 20: dust(1), 95: dust(50) }), address: D1, height: 90 }), true, 'one old payment under 50 new ones');
  assert.equal(await usedUpTo({ api: chain({ 90: dust(1), 91: dust(50) }), address: D1, height: 90 }), true, 'the last block already numbered is old');
  assert.equal(await usedUpTo({ api: chain({ 95: [...dust(50), pay(D1, D1, 1)] }), address: D1, height: 90 }), false, 'a payment to itself counts once, as in the node');
  // a block that comes in between: an old payment must not hide behind a new one
  const api = chain({ 20: dust(1), 95: dust(50) });
  const read = api.block; let done = false;
  api.block = async h => { const b = await read(h); if (h === 100 && !done) { done = true; api.blocks.set(101, dust(1)); api.tip = 101; } return b; };
  await assert.rejects(usedUpTo({ api, address: D1, height: 90 }), /chain moved/);
  assert.equal(await usedUpTo({ api, address: D1, height: 90 }), true);
  // the whole list: the honest address goes in
  const t = deposits(chain({ 95: dust(60) }), 90);
  await t.refresh([{ deposit: D1, robinhood: rh('11') }]);
  assert.equal(t.robinhoodOf(D1), rh('11')); assert.equal(t.late.size, 0);
});

test('L2 junk in the list is skipped, so many new ones a round at most, and never more than the limit in all', async () => {
  const many = n => Array.from({ length: n }, (_, i) => ({ deposit: '0x' + (i + 1).toString(16).padStart(64, '0'), robinhood: rh('11') }));
  let asked = 0;
  const t = new TrustedDeposits({ ...PROVEN, store: store(), usedBefore: async () => { asked++; return false; }, maxNew: 500, maxList: 1200 });
  await t.refresh([null, 7, 'x', {}, { deposit: D1 }, { deposit: 'zz', robinhood: rh('11') }, { deposit: D1, robinhood: '0x12' }, { deposit: { a: 1 }, robinhood: [] }, { deposit: D1, robinhood: rh('11') }]);
  assert.equal(t.list.length, 1);
  await t.refresh(many(5000)); assert.equal(t.list.length, 501); assert.equal(asked, 501);
  await t.refresh(many(5000)); assert.equal(t.list.length, 1001);
  await t.refresh(many(5000)); assert.equal(t.list.length, 1200);
  await t.refresh(many(5000)); assert.equal(t.list.length, 1200);
  await assert.rejects(t.refresh('not a list'), /not a list/);
  await assert.rejects(t.refresh(undefined), /not a list/);
});

const open = [];
after(() => { for (const s of open) { s.closeAllConnections(); s.close(); } });
const serve = async handler => { const s = createServer(handler); await new Promise(ok => s.listen(0, '127.0.0.1', ok)); open.push(s); return `http://127.0.0.1:${s.address().port}/deposits`; };

test('L3 reading the list: at most so many bytes, so many seconds, nothing unpacked', async () => {
  const good = await serve((q, r) => { r.writeHead(200); r.end('{"deposits":[]}'); });
  assert.deepEqual(await getJson(good, { timeoutMs: 2000, maxBytes: 1000 }).answer, { deposits: [] });
  const endless = await serve((q, r) => { r.writeHead(200); const t = setInterval(() => r.write('x'.repeat(65536)), 1); r.on('close', () => clearInterval(t)); });
  await assert.rejects(getJson(endless, { timeoutMs: 5000, maxBytes: 1_000_000 }).answer, /too big/);
  const drip = await serve((q, r) => { r.writeHead(200); const t = setInterval(() => r.write(' '), 50); r.on('close', () => clearInterval(t)); });
  const t0 = Date.now();
  await assert.rejects(getJson(drip, { timeoutMs: 600, maxBytes: 1000 }).answer, /no whole answer/);
  assert.ok(Date.now() - t0 < 2000);
  const packed = await serve((q, r) => { r.writeHead(200, { 'content-encoding': 'gzip' }); r.end(gzipSync('{"deposits":[]}')); });
  await assert.rejects(getJson(packed, { timeoutMs: 2000, maxBytes: 1000 }).answer, /compressed/);
});
