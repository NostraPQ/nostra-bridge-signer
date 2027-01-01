// The two brakes across servers (21 Dec 2026): with one key per server no server can pause the reserve or halt the
// vault alone, so each shows its own signed part when ITS OWN watcher sees a mismatch, and one that sees it too fetches the others'.
// Real post-quantum and Ethereum throwaway keys, real local HTTP servers.   node --test test/brake.test.js
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';
import { gzipSync } from 'node:zlib';
import { Brake, haltSigsFrom, pausePartsFrom } from '../lib/brake.js';
import { evmAddress, haltDigest, recoverAddress, signDigest } from '../lib/evm.js';
import { loadSignerPqKeys } from '../lib/keys.js';
import { ReserveSigner } from '../lib/reserve.js';
import { PAUSE, controlMessage, decodeBridgeItem, makeBridge, signPart, signaturesValid } from '../lib/rule/bridge.js';
import { fromHex, toHex } from '../lib/rule/bytes.js';
import { makeSignerKey } from '../../release-service/src/keyfile.js';

const VAULT = '0x' + '5a'.repeat(20);
const dir = mkdtempSync(join(tmpdir(), 'brake-keys-'));
const pq = Array.from({ length: 8 }, (_, i) => loadSignerPqKeys(makeSignerKey({ dir, index: i, who: 'test', entropy: randomBytes(32) }).secretFile, i));
rmSync(dir, { recursive: true, force: true });
const bridge = makeBridge({ from: 100, signers: pq.map(k => ({ lattice: k.lattice.publicKey, hash: k.hash.publicKey })), source: { chainId: 4663n, vault: VAULT }, threshold: 6, pause: 2, resume: 6 });
const network = { name: 'nostra-test-1', genesis: 'cb'.repeat(32) };
const pauseMessage = sequence => controlMessage(network, bridge, { action: PAUSE, sequence, voidFrom: 0n });
const jsonPart = (index, message, keys = pq[index]) => { const p = signPart(keys, index, message); return { index, lattice: toHex(p.lattice), hash: toHex(p.hash) }; };

// The vault's lock 7, and a release that pays someone else for it.
const lock7 = { number: 7, nostraAddress: '0x' + 'ab'.repeat(32), nUnits: 300n * 10n ** 8n, amount: 600n * 10n ** 18n, assetId: 0, confirmed: true };
const locks = Array.from({ length: 9 }, (_, n) => ({ ...lock7, number: n }));
const falseRelease = [{ id: 'false', entries: [{ lock: '7', to: '0x' + 'ee'.repeat(32), amount: '1', status: 'pending' }] }];
const rightRelease = [{ id: 'right', entries: [{ lock: '7', to: lock7.nostraAddress, amount: String(lock7.nUnits), status: 'pending' }] }];

const open = [];
after(async () => { for (const s of open) { s.closeAllConnections(); await new Promise(ok => s.close(ok)); } });
const serve = async handler => { const s = createServer(handler); await new Promise(ok => s.listen(0, '127.0.0.1', ok)); open.push(s); return `http://127.0.0.1:${s.address().port}`; };
const serveJson = value => serve((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(typeof value === 'string' ? value : JSON.stringify(value)); });

// One signer server: its keys, its own reading of the chain (`batches`, changeable), its brake served on a real port.
async function server(indexes, { batches = falseRelease, peers = [], controls = 3, timeoutMs = 1500 } = {}) {
  const s = { batches, controls, height: 500, paused: false, posted: [], refuse: null, logs: [] };
  s.brake = new Brake({ keys: indexes, peers, timeoutMs, log: t => s.logs.push(t) });
  s.url = await serve((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(s.brake.view())); });
  const node = {
    base: 'node', releases: async () => ({ batches: s.batches }),
    postBridge: async hex => { s.posted.push(hex); if (s.refuse) throw new Error(s.refuse); return { id: 'pause' }; },
  };
  s.signer = new ReserveSigner({
    held: new Map(indexes.map(i => [i, pq[i]])), vaultReader: { locks: () => locks, syncedAt: Date.now() }, nostra: node, brake: s.brake, log: t => s.logs.push(t),
    read: async () => ({ view: { active: true, paused: s.paused, controls: s.controls, next: '8', credited: '7', height: s.height, pending: s.batches.map(b => ({ id: b.id })) }, network, bridge }),
  });
  return s;
}
const decoded = hex => decodeBridgeItem(fromHex(hex), { ...network, bridge });
const signersOf = hex => decoded(hex).signatures.map(x => x.index);

test('B1 two servers with one key each: once both see the false release, the second sends a pause the rule accepts, with both keys', async () => {
  const a = await server([0]);
  const b = await server([4], { peers: [a.url] });
  await b.signer.watch();
  assert.equal(b.posted.length, 0, 'alone: one key pauses nothing');
  assert.match(b.logs.join('\n'), /1 of the 2/);
  await a.signer.watch();
  assert.equal(a.posted.length, 0);
  await b.signer.watch();
  assert.equal(b.posted.length, 1);
  const item = decoded(b.posted[0]);
  assert.equal(item.action, PAUSE); assert.equal(item.sequence, 3);
  assert.deepEqual(signersOf(b.posted[0]), [0, 4]);
  assert.equal(signaturesValid(item, bridge), true);
});

test('B2 a server that sees nothing wrong signs nothing and shows nothing, whatever the others show', async () => {
  const bad = await server([0]);
  await bad.signer.watch();
  const calm = await server([1], { batches: rightRelease, peers: [bad.url] });
  await calm.signer.watch();
  assert.equal(calm.posted.length, 0);
  assert.equal(calm.brake.view().pause, null);
  await bad.signer.watch();
  assert.equal(bad.posted.length, 0, 'one stolen key and a calm server: no pause');
});

test('B3 peers that lie, flood, hang or are down never make a pause, never stop the watcher, and don\'t hide an honest one', async () => {
  const good = jsonPart(2, pauseMessage(3));
  const shows = (parts, forNumber = 3) => ({ keys: [2], pause: { for: forNumber, parts }, halt: null });
  const bad = await Promise.all([
    serveJson(shows([{ ...good, index: 5 }])),                       // another key's number on it
    serveJson(shows([jsonPart(6, pauseMessage(3), pq[7])])),        // signed by the wrong key
    serveJson(shows([jsonPart(6, pauseMessage(2))])),               // a part for an older control
    serveJson(shows([jsonPart(6, pauseMessage(3))], 2)),            // shown for an older control
    serveJson(shows([jsonPart(1, pauseMessage(3))])),               // this server's own key: still one key
    serveJson(shows([{ index: 99, lattice: '00', hash: 'zz' }, null, 'x', { index: '2' }])),
    serveJson(shows('not a list')),
    serveJson('{ not json'),
    serveJson('null'),
    serve((req, res) => { res.writeHead(500); res.end('no'); }),
    serve((req, res) => { res.writeHead(302, { location: 'http://127.0.0.1:1/' }); res.end(); }),
    serve(() => {}),                                                // never answers
    serve((req, res) => { res.writeHead(200); const t = setInterval(() => { if (!res.write('x'.repeat(65536))) return; }, 1); res.on('close', () => clearInterval(t)); }), // never ends
    Promise.resolve('http://127.0.0.1:1'),                          // nothing there
  ]);
  const s = await server([1], { peers: bad });
  const t0 = Date.now();
  await s.signer.watch();
  assert.equal(s.posted.length, 0);
  assert.ok(Date.now() - t0 < 20_000);
  assert.match(s.logs.join('\n'), /1 of the 2/);
  const honest = await serveJson(shows([good]));
  const s2 = await server([1], { peers: [...bad, honest] });
  await s2.signer.watch();
  assert.deepEqual(signersOf(s2.posted[0]), [1, 2]);
});

test('B4 a part is shown only while its own mismatch stands: gone when the release is right, paid or paused; a new control needs a new part', async () => {
  const s = await server([0]);
  await s.signer.watch();
  const first = s.brake.view().pause;
  assert.equal(first.for, 3); assert.equal(first.parts.length, 1); assert.equal(first.parts[0].index, 0);
  await s.signer.watch();
  assert.equal(s.brake.view().pause.parts[0].lattice, first.parts[0].lattice, 'signed once a control, not every round');
  s.controls = 5; // paused and resumed meanwhile, the false release still waiting
  await s.signer.watch();
  assert.equal(s.brake.view().pause.for, 5);
  assert.equal(signaturesValid({ message: pauseMessage(5), signatures: [{ index: 0, lattice: fromHex(s.brake.view().pause.parts[0].lattice), hash: fromHex(s.brake.view().pause.parts[0].hash) }] }, bridge), true);
  s.paused = true;
  await s.signer.watch();
  assert.equal(s.brake.view().pause, null, 'paused');
  s.paused = false; await s.signer.watch();
  assert.notEqual(s.brake.view().pause, null);
  s.batches = [];
  await s.signer.watch();
  assert.equal(s.brake.view().pause, null, 'nothing waiting');
  s.batches = falseRelease; await s.signer.watch();
  assert.notEqual(s.brake.view().pause, null);
  s.batches = rightRelease; await s.signer.watch();
  assert.equal(s.brake.view().pause, null, 'the release is right now');
});

test('B5 a node that already has the pause (another server sent it) counts as sent; it is sent again if the rule is still open 3 blocks later', async () => {
  const s = await server([3, 6]);
  s.refuse = 'This bridge item was already sent.';
  await s.signer.watch();
  assert.equal(s.posted.length, 1);
  assert.deepEqual(signersOf(s.posted[0]), [3, 6], 'a server with 2 keys still needs nobody');
  assert.equal(s.signer.health.pauses[0].ok, true);
  assert.doesNotMatch(s.logs.join('\n'), /NOT SENT/);
  s.height = 502; await s.signer.watch(); assert.equal(s.posted.length, 1);
  s.height = 503; await s.signer.watch(); assert.equal(s.posted.length, 2);
  const t = await server([3, 6]);
  t.refuse = 'Too many bridge items are waiting. Try again after the next block.';
  await t.signer.watch(); await t.signer.watch();
  assert.equal(t.posted.length, 2, 'a real refusal: tried again at once');
  assert.match(t.logs.join('\n'), /NOT SENT/);
});

const secrets = Array.from({ length: 8 }, () => randomBytes(32));
const signers = secrets.map(s => evmAddress(s).toLowerCase());
const digest = haltDigest({ chainId: 4663, vault: VAULT, epoch: 2 });
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hx = b => '0x' + Buffer.from(b).toString('hex');

test('B6 halt signatures: only the vault\'s signers, each once, in the form and order the vault takes', () => {
  const own = [signDigest(digest, secrets[1])];
  const from = (offered, need = 2) => haltSigsFrom(own, offered, { digest, signers, need });
  const who = sigs => sigs.map(s => signers.indexOf(recoverAddress(digest, s).toLowerCase()));
  const other = signDigest(digest, secrets[5]);
  const got = from([hx(other)]);
  assert.deepEqual(who(got).sort(), [1, 5]);
  assert.ok(BigInt(signers[who(got)[0]]) < BigInt(signers[who(got)[1]]), 'by address, lowest first');
  assert.equal(from([hx(signDigest(digest, randomBytes(32)))]).length, 1, 'not a signer');
  assert.equal(from([hx(signDigest(haltDigest({ chainId: 4663, vault: VAULT, epoch: 1 }), secrets[5]))]).length, 1, 'another epoch');
  assert.equal(from([hx(own[0]), hx(signDigest(digest, secrets[1]))]).length, 1, 'its own key again');
  assert.equal(from(['0x', 'zz', null, 7, {}, '0x' + '00'.repeat(65), '0x' + 'ff'.repeat(66)]).length, 1, 'junk');
  // the same signature in its other form (n - s): it recovers to the signer, but the vault refuses it, so it must not take the place
  const s = BigInt(hx(other.subarray(32, 64)));
  const flipped = Buffer.concat([other.subarray(0, 32), Buffer.from((N - s).toString(16).padStart(64, '0'), 'hex'), Buffer.from([other[64] === 27 ? 28 : 27])]);
  assert.equal(recoverAddress(digest, flipped).toLowerCase(), signers[5]);
  assert.equal(from([hx(flipped)]).length, 1);
  assert.deepEqual(from([hx(flipped), hx(other)]).map(hx).includes(hx(other)), true);
  assert.equal(from([0, 2, 3, 4, 5].map(i => hx(signDigest(digest, secrets[i])))).length, 2, 'no more than needed');
});

test('B7 pause parts: its own first, never two of one key, no more than needed', () => {
  const message = pauseMessage(9);
  const own = [signPart(pq[4], 4, message)];
  const got = pausePartsFrom(own, [jsonPart(4, message), jsonPart(7, message), jsonPart(0, message)], { message, bridge, need: 2 });
  assert.deepEqual(got.map(p => p.index), [4, 7]);
  assert.equal(pausePartsFrom([], [jsonPart(7, message)], { message, bridge, need: 2 }).length, 1);
});

test('B8 the brake is tried in quiet times: which servers answer, and with which keys, is known before it is needed', async () => {
  const a = await server([0], { batches: [] });
  const b = await server([4], { batches: [], peers: [a.url, 'http://127.0.0.1:1'] });
  assert.equal(b.brake.health.checkedAt, null);
  await b.brake.checkPeers();
  assert.equal(b.brake.health.up, 1); assert.equal(b.brake.health.of, 2);
  assert.deepEqual(b.brake.health.peers.map(p => [p.ok, p.keys]), [[true, [0]], [false, []]]);
  assert.ok(b.brake.health.checkedAt > 0);
  assert.throws(() => new Brake({ keys: [0], peers: ['ftp://x'] }), /peers/);
  assert.throws(() => new Brake({ keys: [0], peers: 'http://x' }), /peers/);
  // asked again a minute after one didn't answer, 10 minutes after all did; one line in the log when that changes, not each time
  const t0 = b.brake.askedAt;
  assert.equal(b.brake.checkDue(t0 + 59_000), false); assert.equal(b.brake.checkDue(t0 + 60_000), true);
  await b.brake.checkPeers();
  assert.equal(b.logs.length, 1); assert.match(b.logs[0], /1 of 2 other signer servers answer; not: http:\/\/127\.0\.0\.1:1$/);
  const c = await server([5], { batches: [], peers: [a.url] });
  assert.equal(c.brake.checkDue(), true);
  await c.brake.checkPeers(1_000_000);
  assert.equal(c.brake.checkDue(1_000_000 + 599_000), false); assert.equal(c.brake.checkDue(1_000_000 + 600_000), true);
  assert.equal(c.logs.length, 0);
  assert.equal((await server([5])).brake.checkDue(), false, 'no peers: nothing to ask');
});

test('B9 the brake goes the moment 2 good parts are there: servers that hang don\'t hold it up, and are let go', async () => {
  const good = jsonPart(2, pauseMessage(3));
  const honest = await serveJson({ keys: [2], pause: { for: 3, parts: [good] }, halt: null });
  let cut = 0;
  const hang = await serve((req, res) => { res.on('close', () => { cut++; }); });
  const s = await server([1], { peers: [hang, honest, hang], timeoutMs: 30_000 });
  const t0 = Date.now();
  await s.signer.watch();
  assert.deepEqual(signersOf(s.posted[0]), [1, 2]);
  assert.ok(Date.now() - t0 < 10_000, `took ${Date.now() - t0} ms`);
  await new Promise(r => setTimeout(r, 200));
  assert.equal(cut, 2);
  assert.doesNotMatch(s.logs.join('\n'), /gave no part/, 'letting go is not a failure');
});

// Found in review (21 Dec): with fetch, a peer that stops halfway could hold the watcher for good (its time limit
// was lost when memory was cleaned up during the wait), and a small compressed answer could fill the service's memory.
setFlagsFromString('--expose_gc');
const gc = runInNewContext('gc');
const drip = (headers = {}) => serve((req, res) => { res.writeHead(200, { 'content-type': 'application/json', ...headers }); res.write('{"keys":[2],'); const t = setInterval(() => res.write(' '), 300); res.on('close', () => clearInterval(t)); });

test('B10 a peer that answers halfway and then drips is dropped at the time limit, every time, also while memory is being cleaned up', async () => {
  const peers = await Promise.all([drip(), drip(), drip()]);
  const s = await server([1], { peers, timeoutMs: 700 });
  const clean = setInterval(gc, 20);
  try {
    for (let i = 0; i < 6; i++) {
      const t0 = Date.now();
      await Promise.race([s.signer.watch(), new Promise((ok, bad) => setTimeout(() => bad(new Error(`round ${i + 1}: the watcher is still waiting after 15 s`)), 15_000).unref())]);
      assert.ok(Date.now() - t0 < 10_000);
    }
    await Promise.race([s.brake.checkPeers(), new Promise((ok, bad) => setTimeout(() => bad(new Error('checkPeers is still waiting after 5 s')), 5_000).unref())]);
  } finally { clearInterval(clean); }
  assert.equal(s.posted.length, 0);
  assert.equal(s.brake.health.up, 0);
});

test('B11 a compressed answer is refused, never unpacked: a small one that would unpack to 400 MB costs nothing', async () => {
  const good = JSON.stringify({ keys: [2], pause: { for: 3, parts: [jsonPart(2, pauseMessage(3))] }, halt: null });
  const zipped = await serve((req, res) => { res.writeHead(200, { 'content-encoding': 'gzip' }); res.end(gzipSync(good)); });
  const bomb = gzipSync(gzipSync(Buffer.alloc(400 * 1_048_576), { level: 9 }));
  const bombs = await serve((req, res) => { res.writeHead(200, { 'content-encoding': 'gzip, gzip' }); res.end(bomb); });
  assert.ok(bomb.length < 20_000, `${bomb.length} bytes`);
  const s = await server([1], { peers: [zipped, bombs] });
  gc();
  const before = process.memoryUsage().rss;
  await s.signer.watch(); await s.brake.checkPeers();
  assert.equal(s.posted.length, 0, 'the packed part is not taken');
  assert.ok(process.memoryUsage().rss - before < 80 * 1_048_576, `grew ${Math.round((process.memoryUsage().rss - before) / 1_048_576)} MB`);
});

test('B12 the peers are asked once at a time: no second check while one is still open', async () => {
  const s = await server([1], { peers: [await serve(() => {})], timeoutMs: 600 });
  const first = s.brake.checkPeers(1_000);
  assert.equal(s.brake.checkDue(1_000 + 3_600_000), false);
  await first;
  assert.equal(s.brake.checkDue(1_000 + 3_600_000), true);
});

test('B13 an answer in 250,000 pieces of one byte costs no more memory than its bytes', async () => {
  const tiny = () => serve((req, res) => {   // written raw: Node's own response would join the pieces
    const sock = res.socket;
    sock.write('HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n');
    const piece = Buffer.from('1\r\n \r\n'.repeat(8_000));
    let sent = 0;
    const more = () => { while (sent < 248_000 && !sock.destroyed) { sent += 8_000; if (!sock.write(piece)) { sock.once('drain', more); return; } } };
    sock.on('error', () => {});
    more();
  });
  const s = await server([1], { peers: await Promise.all([tiny(), tiny(), tiny()]), timeoutMs: 4000 });
  gc();
  const before = process.memoryUsage();
  let most = 0;
  const look = setInterval(() => { const m = process.memoryUsage(); most = Math.max(most, m.heapUsed + m.external - before.heapUsed - before.external); }, 20);
  await s.brake.checkPeers(); await s.signer.watch();
  clearInterval(look);
  assert.equal(s.posted.length, 0);
  assert.ok(most < 60 * 1_048_576, `grew ${Math.round(most / 1_048_576)} MB`);
});
