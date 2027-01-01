// 18 Dec, on the coordinator's server: payment POSTs failed with "fetch failed" while reads worked. One suspect, checked here and NOT the
// cause: a read, then seconds of signing that block the process, then the POST, after the node closed the idle
// kept-alive connection. fetch handles it (a fresh connection). Kept as a guard.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { nostraApi } from '../lib/nostra.js';

test('S1 a POST after the process was blocked longer than the node keeps a connection idle', async () => {
  let posts = 0;
  const node = createServer((req, res) => {
    let b = '';
    req.on('data', c => { b += c; });
    req.on('end', () => {
      if (req.method === 'POST') posts++;
      res.writeHead(200, { 'content-type': 'application/json' }).end(req.method === 'POST' ? '{"id":"p1"}' : '{"height":1,"network":"t","genesis":"00"}');
    });
  });
  node.keepAliveTimeout = 150; // the node drops idle connections quickly
  await new Promise(ok => node.listen(0, '127.0.0.1', ok));
  const api = nostraApi(`http://127.0.0.1:${node.address().port}/api`);
  await api.status(); // a read: the connection stays open, idle
  const until = Date.now() + 600; while (Date.now() < until) {} // signing blocks the process; the node closes the socket meanwhile
  const r = await api.pay('01'.repeat(13210));
  assert.equal(r.id, 'p1');
  assert.equal(posts, 1);
  node.close();
});
