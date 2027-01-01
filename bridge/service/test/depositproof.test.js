// Deposit proofs (21 Dec 2026, from an independent review): a deposit address must be proven, a round without the deposit list never
// loses a payment, the coordinator stops long before the signers' limits, the unchecked allowance survives a restart.
//   node --test test/depositproof.test.js          (B12_LIB=<folder> runs it against an older lib/, to see the tests fail there)
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { keysAddress } from '../../../chain-1.2.0/payment.js';

const LIB = process.env.B12_LIB ?? new URL('../lib', import.meta.url).pathname;
const lib = name => import(`${LIB}/${name}.js`);
const { COIN, nostraKeys, signPayment } = await lib('nostra');
const { TrustedDeposits, usedUpTo, MAX_LIST_BYTES, readDeposits, PROOFS_AT_ONCE } = await lib('remote');
const { Deposits, NostraScanner } = await lib('scan');
const { Blind, decide } = await lib('wayback');
const { Store } = await lib('store');
const proof = await lib('depositproof').catch(() => ({ makeProof: () => null, proofValid: () => false }));
const { makeProof, proofValid } = proof;

const BRIDGE = { chainId: 4663, vault: '0x3f44b762c7aabcfbc766149102e111d9b61ca1fb', genesis: '0x' + 'cb'.repeat(32) };
const rh = b => '0x' + b.repeat(20);
const store = () => { const m = new Map(); return { get: (k, d) => (m.has(k) ? JSON.parse(m.get(k)) : d), set: (k, v) => m.set(k, JSON.stringify(v, (a, b) => (typeof b === 'bigint' ? String(b) : b))) }; };
const folders = [];
const folder = () => { const f = mkdtempSync(join(tmpdir(), 'proof-')); folders.push(f); return f; };
after(() => folders.forEach(f => rmSync(f, { recursive: true, force: true })));
const stranger = nostraKeys(randomBytes(32)), mine = nostraKeys(randomBytes(32)), bridgeKeys = nostraKeys(randomBytes(32));
const USER = '0x' + 'b0'.repeat(32);
let ids = 0;
const pay = (from, to, coins) => ({ id: String(++ids).padStart(64, '0'), kind: 'payment', from, to, amount: String(BigInt(coins) * COIN), fee: '1321000' });

function chain(blocks, tip) {
  const c = {
    tip, reads: 0, blocks: new Map(Object.entries(blocks).map(([h, p]) => [Number(h), p])),
    status: async () => ({ height: c.tip }),
    block: async h => { if (h > c.tip) throw new Error('no such block'); c.reads++; return { height: h, id: 'id' + h, time: Math.floor(Date.now() / 1000) - 60 * (c.tip - h), payments: c.blocks.get(h) ?? [] }; },
    account: async a => { const all = [...c.blocks].filter(([h]) => h <= c.tip).sort(([x], [y]) => x - y).flatMap(([h, ps]) => ps.filter(p => p.from === a || p.to === a).map(p => ({ ...p, height: h }))); return { count: all.length, payments: all.slice(-50).reverse() }; },
  };
  return c;
}
const params = { depth: 60, fromHeight: 1, feeCoins: 20, minCoins: 50, maxCoins: 500_000 };
// A signer server's reading, wired as in lib/remote.js: `node` its own node, `coord` = { list, proofs, down }.
function server(node, coord, s = store(), logs = []) {
  const scanner = new NostraScanner({ api: node, deposits: { robinhoodOf: d => deposits.robinhoodOf(d) }, params: { ...params, watch: { payer: '0x' + 'aa'.repeat(32), payerUntil: 0 } }, store: s, needsList: true });
  const deposits = new TrustedDeposits({ store: s, log: t => logs.push(t), bridge: BRIDGE, usedBefore: a => usedUpTo({ api: node, address: a, height: scanner.height }), proofs: async of => { if (coord.noProofs) throw new Error('down'); return of.map(a => coord.proofs[a]).filter(Boolean); } });
  const round = async () => {
    let error = null;
    try {
      const { height } = await node.status();
      if (coord.down) throw new Error('the coordinator does not answer');
      const r = await deposits.refresh(coord.list);
      if (r && !r.complete) for (const a of r.accepted ?? []) await scanner.lookAgain?.(a);
      if (r?.complete) scanner.listedTo = Math.max(scanner.listedTo, height); else if (r) throw new Error(r.why);
    } catch (e) { error = e.message; }
    await scanner.sync();
    return error;
  };
  return { scanner, deposits, round, logs, store: s };
}
const listed = (keys, robinhood) => ({ deposit: keys.address, robinhood });
const proofsOf = (...pairs) => Object.fromEntries(pairs.map(([k, r]) => [k.address, makeProof(k, BRIDGE, { deposit: k.address, robinhood: r })]));

test('P1 THE ATTACK: the coordinator server sees a big payment to a stranger\'s fresh address and lists it as its own: it never counts, whatever is served as proof', async () => {
  const thief = rh('ee');
  const forged = {
    'no proof': undefined,
    'their own keys, signed for the stranger\'s address': makeProof(mine, BRIDGE, { deposit: stranger.address, robinhood: thief }),
    'a proof of their own address': makeProof(mine, BRIDGE, { deposit: mine.address, robinhood: thief }),
    'junk': { deposit: stranger.address, lattice: {}, hash: [1], sig: null },
    'the stranger\'s real public keys, another signature': { ...makeProof(stranger, BRIDGE, { deposit: stranger.address, robinhood: rh('11') }), sig: makeProof(mine, BRIDGE, { deposit: stranger.address, robinhood: thief })?.sig },
    'the stranger\'s own proof for another Robinhood address': makeProof(stranger, BRIDGE, { deposit: stranger.address, robinhood: rh('11') }),
  };
  for (const [name, p] of Object.entries(forged)) {
    const node = chain({ 195: [pay(USER, stranger.address, 400_000)] }, 200);
    const s = server(node, { list: [listed(stranger, thief)], proofs: { [stranger.address]: p } });
    await s.round();
    for (let i = 0; i < 4; i++) { node.tip += 40; await s.round(); }
    assert.equal(s.deposits.robinhoodOf(stranger.address), undefined, name);
    assert.equal(s.scanner.outs().numbered.length, 0, `${name}: the vault would pay the thief`);
    assert.equal(s.scanner.outs().near.length, 0, name);
  }
});

test('P2 an address of the bridge with its proof counts at once, is asked for once, and stays proven over a restart', async () => {
  const node = chain({ 195: [pay(USER, bridgeKeys.address, 100)] }, 200);
  const coord = { list: [listed(bridgeKeys, rh('AB'))], proofs: proofsOf([bridgeKeys, rh('ab')]) };
  const s = server(node, coord);
  let asked = 0; const read = s.deposits.proofs; s.deposits.proofs = l => { asked += l.length; return read(l); };
  assert.equal(await s.round(), null);
  assert.equal(s.deposits.robinhoodOf(bridgeKeys.address), rh('ab'), 'in lowercase, as signatures compare it');
  assert.equal(s.deposits.unproven, 0);
  await s.round(); await s.round();
  assert.equal(asked, 1, 'a proof is checked once, then remembered');
  coord.proofs = {};
  const again = server(node, coord, s.store);
  assert.equal(await again.round(), null);
  assert.equal(again.deposits.unproven, 0);
  node.tip = 300; await again.round();
  assert.equal(again.scanner.outs().numbered.length, 1);
});

test('P3 the proof: the chain\'s own address rule; every part of the message counts; it can\'t be a payment, nor a payment a proof', () => {
  const pair = { deposit: bridgeKeys.address, robinhood: rh('ab') };
  assert.equal(keysAddress(bridgeKeys), bridgeKeys.address, 'the chain gives these keys this address');
  const p = makeProof(bridgeKeys, BRIDGE, pair);
  assert.equal(proofValid(p, BRIDGE, pair), true);
  assert.equal(proofValid(p, { ...BRIDGE, vault: '0x3f44b762c7aABcFbc766149102e111d9B61cA1fB' }, pair), true, 'the vault\'s address in any case');
  for (const [name, b, q] of [
    ['another chain', { ...BRIDGE, chainId: 46630 }, pair], ['another vault', { ...BRIDGE, vault: rh('01') }, pair], ['another network', { ...BRIDGE, genesis: '0x' + '00'.repeat(32) }, pair],
    ['another Robinhood address', BRIDGE, { ...pair, robinhood: rh('ac') }], ['another deposit address', BRIDGE, { ...pair, deposit: mine.address }],
  ]) assert.equal(proofValid(p, b, q), false, name);
  for (const k of ['lattice', 'hash', 'sig']) {
    const raw = Buffer.from(p[k], 'base64'); raw[5] ^= 1;
    assert.equal(proofValid({ ...p, [k]: raw.toString('base64') }, BRIDGE, pair), false, `one bit of ${k}`);
    for (const bad of [undefined, null, 7, '', 'A', p[k] + 'AAAA', p[k].slice(4), {}, [], '*'.repeat(p[k].length)]) assert.equal(proofValid({ ...p, [k]: bad }, BRIDGE, pair), false);
  }
  for (const junk of [null, undefined, 5, 'x', [], {}]) assert.equal(proofValid(junk, BRIDGE, pair), false);
  // a real payment by the same keys: form 1 is 2,045 signed bytes, then the two signatures; its first signature is no proof
  const payment = signPayment(bridgeKeys, { to: mine.address, amount: 1n, fee: 1n, nonce: 0 }, { name: 'nostra-mainnet-1', genesis: '11'.repeat(32) });
  const sig = Buffer.from(payment, 'hex').subarray(2045, 2045 + 3309).toString('base64');
  assert.equal(payment.length / 2, 2045 + 3309 + 7856);
  assert.equal(proofValid({ ...p, sig }, BRIDGE, pair), false);
  const message = Buffer.from(proof.proofMessage(BRIDGE, pair));
  assert.ok(message.toString('latin1').startsWith('Nostra bridge deposit address v1\n'), 'the chain signs only messages that start with "Nostra payment", "Nostra key change" or "Nostra bridge release/control"');
  assert.equal(message.length, 33 + 8 + 20 + 32 + 32 + 20);
});

test('P4 the addresses from before deposit proofs stay whatever happens, are proven quietly, and a wrong or missing proof is counted and said, never dropped', async () => {
  const s0 = store();
  const list = [listed(bridgeKeys, rh('ab')), listed(mine, rh('22')), listed(stranger, rh('33'))];
  s0.set('deposits-seen', list); // as the version before deposit proofs stored them
  const node = chain({ 195: [pay(USER, stranger.address, 100), pay(USER, bridgeKeys.address, 100)] }, 300);
  const coord = { list, proofs: { ...proofsOf([bridgeKeys, rh('ab')]), [stranger.address]: makeProof(mine, BRIDGE, { deposit: stranger.address, robinhood: rh('33') }) } };
  const s = server(node, coord, s0);
  assert.equal(await s.round(), null, 'nothing waits for them');
  assert.equal(s.scanner.outs().numbered.length, 2, 'the numbering is as it was');
  assert.equal(s.deposits.unproven, 2);
  assert.equal(s.logs.filter(t => /WRONG proof/.test(t)).length, 1);
  await s.round();
  assert.equal(s.logs.filter(t => /WRONG proof/.test(t)).length, 1, 'said once');
  Object.assign(coord.proofs, proofsOf([mine, rh('22')])); await s.round();
  assert.equal(s.deposits.unproven, 1);
  assert.equal(s.scanner.outs().numbered.length, 2);
});

test('P5 an address without its proof yet: the numbering waits for it and misses nothing; one that has it isn\'t held up behind 100 that don\'t', async () => {
  const node = chain({ 205: [pay(USER, bridgeKeys.address, 100)], 206: [pay(USER, mine.address, 100)] }, 200);
  const coord = { list: [listed(mine, rh('22'))], proofs: proofsOf([mine, rh('22')]) };
  const s = server(node, coord);
  await s.round();
  coord.list.push(listed(bridgeKeys, rh('ab')));
  node.tip = 210; assert.match(String(await s.round()), /no proof yet/);
  node.tip = 400; await s.round();
  assert.equal(s.scanner.outs().numbered.length, 0, 'counting on without it would number everything wrongly');
  assert.equal(s.scanner.held, true);
  Object.assign(coord.proofs, proofsOf([bridgeKeys, rh('ab')]));
  assert.equal(await s.round(), null);
  assert.deepEqual(s.scanner.outs().numbered.map(o => o.robinhood), [rh('ab'), rh('22')], 'both, in chain order');
  assert.equal(s.scanner.held, false);
  const many = Array.from({ length: 100 }, (_, i) => ({ deposit: '0x' + (i + 1).toString(16).padStart(64, '0'), robinhood: rh('11') }));
  const q = server(chain({}, 200), { list: [...many, listed(bridgeKeys, rh('ab'))], proofs: proofsOf([bridgeKeys, rh('ab')]) });
  await q.round(); await q.round();
  assert.equal(q.deposits.robinhoodOf(bridgeKeys.address), rh('ab'));
});

test('P6 the coordinator proves every address it gives out, also those from before; a lost or damaged proof is made again; a foreign address is never proven', () => {
  const dir = folder(), seed = randomBytes(32), list = new Store(dir);
  const before = new Deposits({ seed, store: list }); // as an older coordinator runs
  const a = before.forRobinhood(rh('01')), b = before.forRobinhood(rh('02')), c = before.forRobinhood(rh('03'));
  list.set('deposits', [...list.get('deposits'), { robinhood: rh('04'), deposit: stranger.address, at: 1 }]);
  const open = () => new Deposits({ seed, store: list, bridge: BRIDGE, proofs: new Store(join(dir, 'proofs')) });
  const d = open();
  assert.equal(d.proofOf?.(a), undefined);
  assert.deepEqual(d.proveMissing({ make: 3 }), { made: 3, left: 1, cant: 1 }, 'newest first; the foreign one can\'t be proven');
  assert.deepEqual(d.proveMissing({ make: 3 }), { made: 1, left: 0, cant: 1 });
  for (const [x, r] of [[a, '01'], [b, '02'], [c, '03']]) assert.equal(proofValid(d.proofOf(x), BRIDGE, { deposit: x, robinhood: rh(r) }), true);
  assert.equal(d.proofOf(stranger.address), undefined); assert.equal(d.proofOf('0x' + '00'.repeat(32)), undefined);
  const e = d.forRobinhood(rh('0A'));
  assert.equal(proofValid(d.proofOf(e), BRIDGE, { deposit: e, robinhood: rh('0a') }), true, 'a new one at once');
  assert.equal(readdirSync(join(dir, 'proofs')).filter(f => f.endsWith('.json')).length, 4);
  writeFileSync(join(dir, 'proofs', `${a}.json`), '{"depo'); rmSync(join(dir, 'proofs', `${b}.json`));
  const again = open();
  assert.equal(again.proofOf(a), undefined); assert.ok(again.proofOf(c), 'stored ones are ready right after a restart');
  again.proveMissing({ make: 9 });
  assert.ok(again.proofOf(a)); assert.ok(again.proofOf(b));
  assert.ok(JSON.stringify(list.get('deposits')).length < 1000, 'the list itself stays small');
});

test('Q1 L6: the coordinator answers a last time, an address is made and paid, then nothing answers for 3 hours: its payment still counts', async () => {
  const node = chain({ 202: [pay(USER, bridgeKeys.address, 100)] }, 200);
  const coord = { list: [], proofs: {} };
  const s = server(node, coord);
  await s.round();
  coord.down = true;
  for (node.tip = 203; node.tip < 390; node.tip += 7) await s.round();
  const held = s.scanner.held;
  Object.assign(coord, { down: false, list: [listed(bridgeKeys, rh('ab'))], proofs: proofsOf([bridgeKeys, rh('ab')]) });
  await s.round();
  assert.equal(s.deposits.late.size, 0);
  assert.equal(s.scanner.outs().numbered.length, 1);
  assert.equal(held, true, 'and meanwhile it said that it can\'t tell');
  assert.equal(s.scanner.held, false);
});

test('Q2 L6: this server was off for 2 hours, and in its first round the list, the proofs or one look at an address fails: nothing is missed', async () => {
  for (const fault of ['list', 'proofs', 'account']) {
    const node = chain({ 202: [pay(USER, bridgeKeys.address, 100)] }, 200);
    const coord = { list: [], proofs: {} };
    const first = server(node, coord);
    await first.round();
    node.tip = 330; Object.assign(coord, { list: [listed(bridgeKeys, rh('ab'))], proofs: proofsOf([bridgeKeys, rh('ab')]) });
    const s = server(node, coord, first.store);
    const account = node.account;
    if (fault === 'list') coord.down = true;
    if (fault === 'proofs') coord.noProofs = true;
    if (fault === 'account') node.account = async () => { throw new Error('fetch failed'); };
    await s.round();
    Object.assign(coord, { down: false, noProofs: false }); node.account = account;
    await s.round();
    assert.equal(s.deposits.late.size, 0, fault);
    assert.equal(s.scanner.outs().numbered.length, 1, fault);
  }
});

test('Q3 L6: with the coordinator dead for 5,000 blocks the coins are still watched, and no round reads more than the newest blocks', async () => {
  const node = chain({ 100: [pay(USER, bridgeKeys.address, 600)] }, 200);
  const coord = { list: [listed(bridgeKeys, rh('ab'))], proofs: proofsOf([bridgeKeys, rh('ab')]) };
  const s = server(node, coord);
  await s.round();
  coord.down = true;
  node.tip = 5200; await s.round(); // this server was away for 5,000 blocks as well: read once
  node.reads = 0;
  for (let i = 0; i < 20; i++) { node.tip++; await s.round(); }
  assert.ok(node.reads <= 20 * 68, `${node.reads} blocks read in 20 rounds`);
  node.blocks.set(5230, [pay(bridgeKeys.address, mine.address, 599)]); node.tip = 5230;
  await s.round();
  assert.equal(s.scanner.reused.length, 1, 'seen in the newest block');
  const t = server(node, coord, s.store); // restarted, and a coin left in a block nobody looked at yet, deep by now
  node.blocks.set(5300, [pay(bridgeKeys.address, mine.address, 1)]); node.tip = 5500;
  await t.round();
  assert.equal(t.scanner.reused.length, 2, 'and in the ones that wait for the list');
  assert.ok(t.scanner.height < 200, 'while the kept line waits');
});

test('Q4 L6: while the list is missing, payments to the addresses it knows still show as on their way, so a true batch is not halted; each is numbered once', async () => {
  const node = chain({ 210: [pay(USER, bridgeKeys.address, 100)], 290: [pay(USER, bridgeKeys.address, 200)] }, 200);
  const coord = { list: [listed(bridgeKeys, rh('ab'))], proofs: proofsOf([bridgeKeys, rh('ab')]) };
  const s = server(node, coord);
  await s.round();
  coord.down = true;
  node.tip = 240; await s.round(); assert.equal(s.scanner.held, false, 'not reading the list for a while changes nothing');
  node.tip = 300; await s.round(); node.tip = 400; await s.round(); await s.round();
  const o = s.scanner.outs();
  assert.equal(s.scanner.held, true);
  assert.equal(o.numbered.length, 0);
  assert.deepEqual(o.near.map(x => x.nUnits), [80n * COIN, 180n * COIN], 'each once');
  coord.down = false; await s.round();
  assert.deepEqual(s.scanner.outs().numbered.map(x => x.nUnits), [80n * COIN, 180n * COIN]);
  assert.equal(s.scanner.outs().near.length, 2);
});

test('Q5 an old payment under 50 new ones is still found, or ruled out, while a block comes at every look; the coordinator\'s own reader waits for no list', async () => {
  const dust = n => Array.from({ length: n }, () => pay(USER, mine.address, 1));
  for (const [old, answer] of [[1, true], [0, false]]) {
    const node = chain({ 20: dust(old), 95: dust(60) }, 100);
    const read = node.block; node.block = async h => { node.tip++; return read(h); };
    assert.equal(await usedUpTo({ api: node, address: mine.address, height: 90 }), answer);
  }
  const c = new NostraScanner({ api: chain({ 100: [pay(USER, bridgeKeys.address, 100)] }, 200), deposits: { robinhoodOf: a => (a === bridgeKeys.address ? rh('ab') : undefined) }, params, store: store() });
  await c.sync();
  assert.equal(c.held, false); assert.equal(c.outs().numbered.length, 1);
});

test('Q6 with only the list missing nothing passes unchecked: the coordinator server, which decides what the list says, can\'t switch the check off', () => {
  const NOW = 1_800_000_000;
  const batch = age => ({ id: 1, first: 0, count: 1, paysAt: NOW - age + 3600, total: 100n * COIN * 20_000_000_000n });
  const list = { behind: 'THE DEPOSIT LIST IS OLD ON THIS SERVER', repair: 'its way to the coordinator', blind: new Blind({ maxCoins: 0 }) };
  const does = age => decide({ verdict: 'missing', batch: batch(age), hold: 3600, now: NOW, current: false, ...list });
  assert.equal(does(1200).act, 'wait'); assert.match(does(1200).why, /ALARM: THE DEPOSIT LIST IS OLD.*repair its way/);
  assert.equal(does(2700).act, 'halt');
});

// Found in review (21 Dec): each of S1 to S4 fails on the first version of deposit proofs.
test('S1 back after hours, with more new addresses than one look takes, or one failed question: a true batch in its last quarter is not halted at once', () => {
  const NOW = 1_800_000_000, blind = new Blind({ maxCoins: 0 });
  const does = (left, settling) => decide({ verdict: 'missing', batch: { id: 1, first: 0, count: 1, paysAt: NOW + left, total: 100n * COIN * 20_000_000_000n }, hold: 3600, now: NOW, current: false, blind, settling }).act;
  assert.equal(does(800, true), 'wait');
  assert.equal(does(800, false), 'halt', 'after 10 minutes of it');
  assert.equal(does(119, true), 'halt', 'never paid unchecked');
});

test('S2 an address accepted while another holds the line up: its payments in the waiting blocks show, in chain order, read again only where they are', async () => {
  const node = chain({ 210: [pay(USER, bridgeKeys.address, 100), pay(USER, stranger.address, 70)], 250: [pay(USER, bridgeKeys.address, 200)] }, 200);
  const coord = { list: [listed(stranger, rh('33'))], proofs: proofsOf([stranger, rh('33')]) };
  const s = server(node, coord);
  await s.round();
  coord.down = true; node.tip = 5000; await s.round();
  Object.assign(coord, { down: false, list: [...coord.list, listed(mine, rh('22')), listed(bridgeKeys, rh('ab'))] }); Object.assign(coord.proofs, proofsOf([bridgeKeys, rh('ab')]));
  node.reads = 0;
  assert.match(String(await s.round()), /no proof yet/);
  assert.ok(node.reads < 75, `${node.reads} blocks`);
  assert.deepEqual(s.scanner.outs().near.map(o => o.nUnits / COIN), [80n, 50n, 180n]);
  Object.assign(coord.proofs, proofsOf([mine, rh('22')])); await s.round();
  assert.deepEqual(s.scanner.outs().numbered.map(o => o.nUnits / COIN), [80n, 50n, 180n]);
});

test('S3 a proof file lost while the coordinator runs is made again', () => {
  const dir = folder(), d = new Deposits({ seed: randomBytes(32), store: new Store(dir), bridge: BRIDGE, proofs: new Store(join(dir, 'proofs')) });
  const a = d.forRobinhood(rh('01'));
  rmSync(join(dir, 'proofs', `${a}.json`));
  assert.equal(d.proofOf(a), undefined);
  assert.equal(d.proveMissing().made, 1); assert.ok(d.proofOf(a));
});

test('S4 a deposit address that could not be written to disk once is written the next round', async () => {
  const s0 = store(), set = s0.set; let full = true;
  s0.set = (k, v) => { if (full && k === 'deposits-seen') throw new Error('no space left'); set(k, v); };
  const s = server(chain({}, 200), { list: [listed(bridgeKeys, rh('ab'))], proofs: proofsOf([bridgeKeys, rh('ab')]) }, s0);
  assert.match(String(await s.round()), /no space/);
  full = false; assert.equal(await s.round(), null);
  assert.equal(s0.get('deposits-seen', []).length, 1);
});

// A coordinator that takes `wait` ms for every answer. `known`: how many of its addresses it has proofs for.
async function slowCoordinator(list, wait) {
  let asked = 0;
  const s = createServer((q, r) => { asked++; setTimeout(() => { r.writeHead(200); r.end(q.url === '/deposits' ? JSON.stringify({ deposits: list }) : JSON.stringify({ proofs: new URL(q.url, 'http://x').searchParams.get('of').split(',').map(deposit => ({ deposit })) })); }, wait); });
  await new Promise(ok => s.listen(0, '127.0.0.1', ok));
  after(() => { s.closeAllConnections(); s.close(); });
  return { url: `http://127.0.0.1:${s.address().port}`, asked: () => asked };
}
function slowServer(url, node) {
  const { getJson } = slowServer;
  const scanner = new NostraScanner({ api: node, deposits: { robinhoodOf: d => deposits.robinhoodOf(d) }, params, store: store(), needsList: true });
  const deposits = new TrustedDeposits({ store: store(), bridge: BRIDGE, verify: () => true, usedBefore: a => usedUpTo({ api: node, address: a, height: scanner.height }), proofs: async (of, timeoutMs) => (await getJson(`${url}/deposits/proofs?of=${of.join(',')}`, { timeoutMs, maxBytes: 200_000 }).answer).proofs });
  return { scanner, deposits };
}
slowServer.getJson = (await lib('getjson')).getJson;
const many = n => Array.from({ length: n }, (_, i) => ({ deposit: '0x' + (i + 1).toString(16).padStart(64, '0'), robinhood: rh('11') }));

test('T1 N2: a coordinator that takes 14 s for every answer can\'t hold a round up beyond a minute; what is decided counts, the numbering waits, and it gets there', async () => {
  const list = many(130), c = await slowCoordinator(list, 14_000), node = chain({ 210: [pay(USER, list[0].deposit, 100)], 211: [pay(USER, list[129].deposit, 200)] }, 300);
  const { scanner, deposits } = slowServer(c.url, node);
  scanner.height = scanner.listedTo = scanner.passedTo = 200;
  const took = []; let last;
  for (let i = 0; i < 6; i++) {
    const t0 = Date.now(), had = deposits.list.length;
    last = await readDeposits({ url: c.url, nostra: node, deposits, scanner }).then(() => null, e => e.message);
    took.push(Date.now() - t0);
    await scanner.sync();
    if (last === null) break;
    assert.ok(deposits.list.length > had, 'every round brings it further');
    assert.equal(scanner.held, true); assert.equal(scanner.outs().numbered.length, 0, 'not finished = not read');
    assert.equal(scanner.outs().near[0].nUnits, 80n * COIN, 'a known one shows as on its way');
  }
  assert.ok(Math.max(...took) < 61_000, took.join());
  assert.equal(last, null, `after ${took.length} rounds`);
  assert.equal(scanner.held, false);
  assert.deepEqual(scanner.outs().numbered.map(o => o.nUnits / COIN), [80n, 180n]);
});

test('T2 N2: answers that never quite come in time: each round ends in time, nothing is lost, and the coins are looked at', async () => {
  const c = await slowCoordinator(many(30), 700), node = chain({}, 200);
  const { scanner, deposits } = slowServer(c.url, node);
  for (let i = 0; i < 3; i++) {
    const t0 = Date.now();
    await assert.rejects(readDeposits({ url: c.url, nostra: node, deposits, scanner, limitMs: 1200 }), /no whole answer/); // the list takes 0.7 of the 0.9 s
    assert.ok(Date.now() - t0 < 1300);
    await scanner.sync();
  }
  assert.equal(deposits.list.length, 0); assert.equal(scanner.held, true); assert.ok(scanner.height < 1);
});

test('T3 N2: an address accepted when no time was left is looked for in the waiting blocks the next round', async () => {
  const node = chain({ 210: [pay(USER, bridgeKeys.address, 100)] }, 5000), s = server(node, { list: [], proofs: {} });
  s.scanner.height = s.scanner.listedTo = s.scanner.passedTo = 200;
  await s.scanner.sync();
  const c = await slowCoordinator([listed(bridgeKeys, rh('ab')), listed(mine, rh('22'))], 0), all = proofsOf([bridgeKeys, rh('ab')]);
  s.deposits.proofs = async of => of.map(a => all[a]).filter(Boolean);
  const look = s.scanner.lookAgain; s.scanner.lookAgain = async () => { throw new Error('fetch failed'); };
  await assert.rejects(readDeposits({ url: c.url, nostra: node, ...s }), /fetch failed/);
  await s.scanner.sync(); assert.equal(s.scanner.outs().near.length, 0);
  s.scanner.lookAgain = look;
  await assert.rejects(readDeposits({ url: c.url, nostra: node, ...s }), /no proof yet/);
  await s.scanner.sync(); assert.equal(s.scanner.outs().near.length, 1);
});

test('R1 L9: what was let pass unchecked is remembered over a restart: no fresh allowance', () => {
  const s = store();
  const a = new Blind({ maxCoins: 10_000, store: s });
  assert.equal(a.take(5, 6_000n * COIN), true);
  const b = new Blind({ maxCoins: 10_000, store: s });
  assert.equal(b.total(), 6_000n * COIN);
  assert.equal(b.take(6, 6_000n * COIN), false);
  assert.equal(b.take(5, 6_000n * COIN), true, 'the same batch counts once');
  assert.equal(b.take(5, 11_000n * COIN), false, 'a larger one under a voided one\'s number is not the same');
  b.done(5);
  assert.equal(new Blind({ maxCoins: 10_000, store: s }).total(), 0n);
});

test('R2 L4 + L8: the longest list the coordinator can publish (40,000) fits what a signer reads now, with a quarter to spare', () => {
  const bytes = Buffer.byteLength(JSON.stringify({ deposits: Array.from({ length: 40_000 }, () => ({ robinhood: rh('ab'), deposit: bridgeKeys.address })) }));
  assert.ok(MAX_LIST_BYTES <= 8_000_000, String(MAX_LIST_BYTES));
  assert.ok(bytes < MAX_LIST_BYTES * 0.75, `${bytes} bytes`);
});
