// Request bodies for the bridge's small HTTP servers (the coordinator's API, the signer services), read so that this process never
// holds more than `max` bytes of one: a body that declares more (Content-Length) is refused before a byte is read, one that sends more
// (chunked, or lying) is refused as soon as it passes `max`, and either way the answer closes the connection, so the rest of the
// upload is never read. Audit W1 (20 Dec 2026): the old reader kept appending every chunk after its limit, so one big POST could fill
// the coordinator's 512 MB and kill it.

export class TooLarge extends Error {
  constructor(max) { super(`The request body is larger than ${max} bytes.`); this.status = 413; }
}

// True when the request says it carries a body (a length above 0, or chunked).
export const hasBody = req => Number(req.headers['content-length'] ?? 0) > 0 || req.headers['transfer-encoding'] !== undefined;

// Throws TooLarge at once when the request declares more than `max` bytes.
export function checkDeclared(req, max) {
  const declared = req.headers['content-length'];
  if (declared !== undefined && !(/^\d+$/.test(declared) && Number(declared) <= max)) throw new TooLarge(max);
}

// The body as text, at most `max` bytes; rejects with TooLarge (and stops reading) past it.
export function readBody(req, max) {
  return new Promise((ok, bad) => {
    try { checkDeclared(req, max); } catch (error) { req.pause(); return bad(error); }
    const chunks = [];
    let size = 0;
    let done = false;
    const finish = (error, text) => {
      if (done) return;
      done = true;
      req.removeListener('data', onData);
      if (error) { req.pause(); bad(error); } else ok(text);
    };
    const onData = chunk => {
      size += chunk.length;
      if (size > max) return finish(new TooLarge(max));
      chunks.push(chunk);
    };
    req.on('data', onData);
    req.on('end', () => finish(null, Buffer.concat(chunks).toString('utf8')));
    req.on('error', error => finish(error));
    req.on('close', () => finish(new Error('The request was cut off.')));
  });
}

// Sends `text` with `headers`. `close`: the request carried a body this server didn't read to its end; once the answer is out,
// the rest of that body is dropped (see linger) and the connection closed: no more of it is ever kept.
export function answer(req, res, code, headers, text, { close = false } = {}) {
  if (res.headersSent) return;
  res.writeHead(code, headers);
  res.end(text, close ? () => linger(req) : undefined);
}

// After such an answer: what is still coming of the body is read and dropped, never kept, for at most 2 s and 8 MB, so a client
// still sending can read the answer (a clear 413, not a cut connection); then the socket is closed. (A "connection: close" header
// would make Node close the socket the moment the answer is out, before a client busy sending has read it.)
const LINGER_MS = 2000;
const LINGER_BYTES = 8 * 1_048_576;
function linger(req) {
  const sock = req.socket;
  if (!sock || sock.destroyed) return;
  if (req.complete) return void sock.destroy();
  const start = sock.bytesRead;
  const timer = setTimeout(() => sock.destroy(), LINGER_MS);
  const stop = () => { clearTimeout(timer); sock.destroy(); };
  req.on('data', () => { if (sock.bytesRead - start > LINGER_BYTES) stop(); });
  req.on('end', stop);
  req.resume();
}

// What Node itself may take for one request: its headers within 20 s and the whole request within 30 s (Node's default is 300 s).
export function limitServer(server) {
  server.headersTimeout = 20_000;
  server.requestTimeout = 30_000;
  return server;
}

// ---- Who is asking: per-client limits ----
// A client's key: an IPv4 address as it is (also when mapped into IPv6, ::ffff:a.b.c.d), an IPv6 address by its /64 (one home or
// server usually holds a whole /64 and could rotate through it), anything else as it is.
export function clientKey(address) {
  let a = String(address ?? '').trim().replace(/^\[|\]$/g, '');
  if (a.includes('%')) a = a.slice(0, a.indexOf('%'));
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(a);
  if (mapped) return mapped[1];
  if (!a.includes(':')) return a;
  const [head, tail, more] = a.split('::');
  if (more !== undefined) return a.toLowerCase();
  const h = head ? head.split(':') : [];
  const t = tail === undefined ? null : tail ? tail.split(':') : [];
  const groups = t === null ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  if (groups.length !== 8 || !groups.every(g => /^[0-9a-f]{1,4}$/i.test(g))) return a.toLowerCase();
  return groups.slice(0, 4).map(g => parseInt(g, 16).toString(16)).join(':') + '::/64';
}

// The /48 around a client that clientKey gave as an IPv6 /64, or null: many providers hand out a whole /48 (65,536 of those) to one customer.
export function wideKey(key) {
  const m = /^([0-9a-f]+:[0-9a-f]+:[0-9a-f]+):[0-9a-f]+::\/64$/.exec(key);
  return m ? `${m[1]}::/48` : null;
}

// The client of a request: its peer, or, when the peer is a trusted proxy (the web server's Caddy) that names one, the last
// X-Forwarded-For entry (the one that proxy added; entries a client sends itself come before it). { key, proxied }.
export function clientOf(req, trusted) {
  const peer = clientKey(req.socket?.remoteAddress);
  const forwarded = String(req.headers?.['x-forwarded-for'] ?? '').split(',').map(s => s.trim()).filter(Boolean);
  return trusted.has(peer) && forwarded.length ? { key: clientKey(forwarded.at(-1)), proxied: true } : { key: peer, proxied: false };
}

// At most `max` per key in `windowMs`: can(key) asks, add(key) counts one. Old entries are dropped once there are many keys.
export class PerClient {
  constructor({ max, windowMs }) { Object.assign(this, { max, windowMs }); this.seen = new Map(); }
  recent(key, now) { return (this.seen.get(key) ?? []).filter(x => now - x < this.windowMs); }
  can(key, now = Date.now()) { return this.recent(key, now).length < this.max; }
  add(key, now = Date.now()) {
    if (this.seen.size > 10_000) for (const [k, ts] of this.seen) if (!ts.some(x => now - x < this.windowMs)) this.seen.delete(k);
    this.seen.set(key, [...this.recent(key, now), now]);
  }
}
