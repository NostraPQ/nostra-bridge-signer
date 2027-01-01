// Sending a pause (or a payment) to a node: a node that answers without end, or too much, can't hold the sender.   node --test test/post-limit.test.js
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { nostraApi } from '../lib/nostra.js';
import { postItem } from '../lib/reserve.js';

const open = [];
after(() => { for (const s of open) { s.closeAllConnections(); s.close(); } });
const serve = async handler => { const s = createServer(handler); await new Promise(ok => s.listen(0, '127.0.0.1', ok)); open.push(s); return `http://127.0.0.1:${s.address().port}/api`; };
const within = (what, ms) => Promise.race([what, new Promise((ok, bad) => setTimeout(() => bad(new Error(`still waiting after ${ms} ms`)), ms).unref())]);

test('P1 a node that drips its answer is given up, and the next node gets the pause', async () => {
  const drip = await serve((req, res) => { res.writeHead(200); const t = setInterval(() => res.write(' '), 100); res.on('close', () => clearInterval(t)); });
  const good = await serve((req, res) => { req.resume(); res.writeHead(201); res.end('{"id":"ab"}'); });
  const sent = await within(postItem([drip, good].map(u => nostraApi(u, { timeoutMs: 500, totalMs: 1000 })), '00'), 5000);
  assert.equal(sent.ok, true); assert.equal(sent.id, 'ab'); assert.equal(sent.via, good);
  assert.match(sent.problems[0], /no whole answer in 1 s/);
});

test('P2 a node that never stops sending is given up at 1 MB; a normal refusal is still read', async () => {
  let written = 0;
  const flood = await serve((req, res) => { res.writeHead(200); const t = setInterval(() => { written += 65536; res.write('x'.repeat(65536)); }, 1); res.on('close', () => clearInterval(t)); });
  const sent = await within(postItem([nostraApi(flood, { timeoutMs: 5000, totalMs: 8000 })], '00'), 7000);
  assert.equal(sent.ok, false); assert.match(sent.problems[0], /answer is too big/);
  assert.ok(written < 20 * 1_048_576);
  const no = await serve((req, res) => { req.resume(); res.writeHead(400); res.end('{"error":"This bridge item was already sent."}'); });
  assert.match((await postItem([nostraApi(no)], '00')).problems[0], /already sent/);
});
