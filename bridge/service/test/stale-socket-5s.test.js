// 18 Dec, faithful timing: the node keeps an idle connection 5 s (Node's default), and signing a payment under
// the service's 25 % CPU cap blocks the process ~7 s, right after the reads. The POST then goes out at once.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { nostraApi } from '../lib/nostra.js';

test('S2 a POST right after a 7 s block, to a node that drops idle connections after 5 s', { timeout: 40_000 }, async () => {
  let posts = 0;
  const node = createServer((req, res) => {
    let b = '';
    req.on('data', c => { b += c; });
    req.on('end', () => {
      if (req.method === 'POST') posts++;
      res.writeHead(200, { 'content-type': 'application/json' }).end(req.method === 'POST' ? '{"id":"p1"}' : '{"height":1,"network":"t","genesis":"00"}');
    });
  });
  // node.keepAliveTimeout stays Node's default, 5,000 ms, as on the live server
  await new Promise(ok => node.listen(0, '127.0.0.1', ok));
  try {
    const api = nostraApi(`http://127.0.0.1:${node.address().port}/api`, { timeoutMs: 15_000 });
    await api.status();
    await api.status();
    const until = Date.now() + 7000; while (Date.now() < until) {} // the signing, blocking
    const r = await api.pay('01'.repeat(13210)); // goes out in the same turn, before the loop sees the closed socket
    assert.equal(r.id, 'p1');
    assert.equal(posts, 1);
  } finally {
    node.closeAllConnections();
    node.close();
  }
});
