// Request bodies (lib/http.js): a body over the limit, declared or streamed, is refused with 413, the connection closes,
// and the server never holds more than the limit; a normal body still works on a kept-alive connection.
//   node --test test/http.test.js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Agent, createServer, request } from 'node:http';
import { answer, checkDeclared, clientKey, clientOf, hasBody, limitServer, PerClient, readBody, TooLarge } from '../lib/http.js';

const MAX = 4096;
// The same wiring as lib/service.js: POST /deposit reads a body; everything else never does.
async function server() {
  const seen = { bytes: 0 };
  const s = limitServer(createServer(async (req, res) => {
    let read = false;
    const send = (code, body) => answer(req, res, code, { 'content-type': 'application/json' }, JSON.stringify(body), { close: hasBody(req) && !read });
    try {
      checkDeclared(req, MAX);
      if (req.method === 'POST' && req.url === '/deposit') { const b = await readBody(req, MAX); read = true; return send(200, { got: b.length }); }
      return send(200, { ok: true });
    } catch (error) { return send(error instanceof TooLarge ? 413 : 500, { error: error.message }); }
  }));
  // what each connection's socket took in (headers included), read by the handler or not: counted, never read here
  s.on('connection', sock => sock.on('close', () => { seen.bytes = Math.max(seen.bytes, sock.bytesRead); }));
  await new Promise(ok => s.listen(0, '127.0.0.1', ok));
  return { s, seen, port: s.address().port };
}

// Streams `total` bytes in 64 KB chunks (chunked encoding) on a kept-alive connection, as Caddy or a browser would, until the
// server answers or closes.
function stream(port, path, total) {
  return new Promise(ok => {
    let sent = 0, status = null, closed = false, headers = null;
    const agent = new Agent({ keepAlive: true });
    const req = request({ agent, host: '127.0.0.1', port, path, method: 'POST', headers: { 'content-type': 'application/octet-stream' } });
    req.on('response', r => { status = r.statusCode; headers = r.headers; r.resume(); r.on('end', () => {}); });
    req.on('error', () => { closed = true; });
    req.on('close', () => { closed = true; agent.destroy(); ok({ sent, status, closed, headers }); });
    const chunk = Buffer.alloc(65536, 0x61);
    const pump = () => {
      while (sent < total && !closed && status === null) {
        sent += chunk.length;
        if (!req.write(chunk)) return req.once('drain', pump);
      }
      if (sent >= total) req.end();
    };
    pump();
  });
}

test('H1 a declared body over the limit: 413 before a byte is read, connection closed', async () => {
  const { s, seen, port } = await server();
  const r = await new Promise(ok => {
    const req = request({ agent: false, host: '127.0.0.1', port, path: '/deposit', method: 'POST', headers: { 'content-length': String(10 * 1024 * 1024) } });
    req.on('response', res => { let t = ''; res.on('data', c => { t += c; }); res.on('end', () => ok({ status: res.statusCode, conn: res.headers.connection, t })); });
    req.on('error', () => {});
    req.write(Buffer.alloc(1024));   // a little of the 10 MB, then wait for the answer
  });
  assert.equal(r.status, 413);
  assert.equal(r.conn, 'close');
  assert.match(r.t, /larger than 4096 bytes/);
  await new Promise(ok => setTimeout(ok, 100));
  assert.ok(seen.bytes > 0 && seen.bytes < 4096, `the socket took in ${seen.bytes} bytes`);
  s.closeAllConnections(); s.close();
});

test('H2 64 MB streamed (chunked): 413 once past the limit, the rest never read, memory flat', async () => {
  const { s, seen, port } = await server();
  global.gc?.();
  const before = process.memoryUsage().rss;
  const r = await stream(port, '/deposit', 64 * 1024 * 1024);
  const grew = process.memoryUsage().rss - before;
  await new Promise(ok => setTimeout(ok, 100));
  assert.equal(r.status, 413, 'the client read a clear 413');
  assert.ok(r.closed, 'the server closed the connection');
  assert.ok(r.sent < 64 * 1024 * 1024, `the client could send only ${r.sent} of 64 MB`);
  assert.ok(seen.bytes > 0 && seen.bytes < 16 * 1024 * 1024, `the server's socket took in ${seen.bytes} bytes`);
  assert.ok(grew < 48 * 1024 * 1024, `memory grew ${(grew / 1e6).toFixed(1)} MB`);
  s.closeAllConnections(); s.close();
});

test('H3 a normal body is read in full, on a kept-alive connection', async () => {
  const { s, port } = await server();
  const body = JSON.stringify({ robinhood: '0x' + '11'.repeat(20) });
  const agent = new Agent({ keepAlive: true });   // as Caddy talks to it: a kept-alive connection
  const r = await new Promise(ok => {
    const req = request({ agent, host: '127.0.0.1', port, path: '/deposit', method: 'POST', headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) } });
    req.on('response', res => { let t = ''; res.on('data', c => { t += c; }); res.on('end', () => ok({ status: res.statusCode, conn: res.headers.connection, t })); });
    req.end(body);
  });
  assert.equal(r.status, 200);
  assert.equal(JSON.parse(r.t).got, body.length);
  assert.notEqual(r.conn, 'close');
  agent.destroy(); s.closeAllConnections(); s.close();
});

test('H4 a body sent where none is read: answered, then the connection closes; 4,096 bytes exactly still pass', async () => {
  const { s, seen, port } = await server();
  const r = await stream(port, '/status', 64 * 1024 * 1024);
  await new Promise(ok => setTimeout(ok, 100));
  assert.equal(r.status, 200);
  assert.ok(r.closed && r.sent < 64 * 1024 * 1024, `closed after ${r.sent} bytes sent`);
  assert.ok(seen.bytes < 16 * 1024 * 1024, `the socket took in ${seen.bytes} bytes`);
  const exact = await new Promise(ok => {
    const req = request({ agent: false, host: '127.0.0.1', port, path: '/deposit', method: 'POST', headers: { 'content-length': String(MAX) } });
    req.on('response', res => { let t = ''; res.on('data', c => { t += c; }); res.on('end', () => ok({ status: res.statusCode, t })); });
    req.end(Buffer.alloc(MAX, 0x62));
  });
  assert.equal(exact.status, 200);
  assert.equal(JSON.parse(exact.t).got, MAX);
  s.closeAllConnections(); s.close();
});

test('H5 Node takes a request for 30 s at most (headers 20 s), not its default 300 s', () => {
  const s = limitServer(createServer());
  assert.equal(s.requestTimeout, 30_000);
  assert.equal(s.headersTimeout, 20_000);
  assert.throws(() => checkDeclared({ headers: { 'content-length': '4097' } }, MAX), TooLarge);
  assert.doesNotThrow(() => checkDeclared({ headers: {} }, MAX));
});

test('H6 a client\'s key: IPv4 as it is, IPv4 inside IPv6 too, IPv6 by its /64 however it is written', () => {
  assert.equal(clientKey('203.0.113.7'), '203.0.113.7');
  assert.equal(clientKey('::ffff:203.0.113.7'), '203.0.113.7');
  const a = clientKey('2001:db8:1:2::1');
  assert.equal(a, '2001:db8:1:2::/64');
  for (const same of ['2001:0db8:0001:0002:ffff:ffff:ffff:fffe', '[2001:db8:1:2::abcd]', '2001:DB8:1:2:0:0:0:9', '2001:db8:1:2::1%eth0']) assert.equal(clientKey(same), a, same);
  assert.notEqual(clientKey('2001:db8:1:3::1'), a, 'the next /64 is another client');
  assert.equal(clientKey('::1'), '0:0:0:0::/64');
  assert.equal(clientKey('fe80::1::2'), 'fe80::1::2', 'not an address: as it is');
});

test('H7 behind the trusted proxy the last X-Forwarded-For entry counts; from anyone else the header is ignored', () => {
  const trusted = new Set(['192.0.2.10']);
  const req = (peer, xff) => ({ socket: { remoteAddress: peer }, headers: xff === undefined ? {} : { 'x-forwarded-for': xff } });
  assert.deepEqual(clientOf(req('192.0.2.10', '203.0.113.7'), trusted), { key: '203.0.113.7', proxied: true });
  assert.deepEqual(clientOf(req('::ffff:192.0.2.10', '10.0.0.1, 2001:db8:1:2::5'), trusted), { key: '2001:db8:1:2::/64', proxied: true }, 'made-up entries in front are skipped');
  assert.deepEqual(clientOf(req('198.51.100.9', '203.0.113.7'), trusted), { key: '198.51.100.9', proxied: false }, 'a client can\'t name itself');
  assert.deepEqual(clientOf(req('192.0.2.10'), trusted), { key: '192.0.2.10', proxied: false });
});

test('H9 the /48 around an IPv6 client: one limit for all its /64s; an IPv4 client has none', async () => {
  const { wideKey } = await import('../lib/http.js');
  assert.equal(wideKey(clientKey('2001:db8:1:2::5')), '2001:db8:1::/48');
  assert.equal(wideKey(clientKey('2001:db8:1:ffff::5')), '2001:db8:1::/48');
  assert.notEqual(wideKey(clientKey('2001:db8:2:2::5')), '2001:db8:1::/48');
  for (const a of ['203.0.113.7', '::ffff:203.0.113.7', '', 'unknown']) assert.equal(wideKey(clientKey(a)), null, a);
});

test('H8 3 new deposit addresses per client in 10 minutes; another client is not held back; the window moves on', () => {
  const limit = new PerClient({ max: 3, windowMs: 600_000 });
  const t0 = 1_000_000;
  for (let i = 0; i < 3; i++) { assert.ok(limit.can('a', t0 + i)); limit.add('a', t0 + i); }
  assert.equal(limit.can('a', t0 + 10), false);
  assert.ok(limit.can('b', t0 + 10));
  assert.equal(limit.can('a', t0 + 599_999), false);
  assert.ok(limit.can('a', t0 + 600_001), 'the first one left the window');
  for (let i = 0; i < 10_005; i++) limit.add(`x${i}`, t0);
  limit.add('y', t0 + 700_000);
  assert.ok(limit.seen.size < 100, `old clients dropped (${limit.seen.size} kept)`);
});
