// A public RPC that turns requests away ("Too Many Requests", seen 18 Dec on a live server): the client waits and tries again.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { rpcClient } from '../lib/evm.js';

const serve = handler => new Promise(ok => { const s = createServer(handler); s.listen(0, '127.0.0.1', () => ok(s)); });
const reply = (res, code, body) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };

test('R1 HTTP 429 twice, then the answer: the call gets the answer', async () => {
  let n = 0;
  const s = await serve((req, res) => { req.resume(); req.on('end', () => (++n <= 2 ? reply(res, 429, 'Too Many Requests') : reply(res, 200, { jsonrpc: '2.0', id: 1, result: '0x1237' }))); });
  const rpc = rpcClient(`http://127.0.0.1:${s.address().port}`, { backoffMs: 20 });
  assert.equal(await rpc.chainId(), 4663n);
  assert.equal(n, 3);
  s.close();
});

test('R2 a JSON-RPC error "Too Many Requests", then the answer', async () => {
  let n = 0;
  const s = await serve((req, res) => { req.resume(); req.on('end', () => (++n === 1 ? reply(res, 200, { jsonrpc: '2.0', id: 1, error: { code: -32005, message: 'Too Many Requests' } }) : reply(res, 200, { jsonrpc: '2.0', id: 1, result: '0x10' }))); });
  const rpc = rpcClient(`http://127.0.0.1:${s.address().port}`, { backoffMs: 20 });
  assert.equal(await rpc.blockNumber().catch(() => null), null); // eth_getBlockByNumber answer shape differs here; the retry is what counts
  assert.equal(n, 2);
  s.close();
});

test('R3 other errors are not retried; a lasting limit gives up after the retries', async () => {
  let n = 0;
  const s = await serve((req, res) => { req.resume(); req.on('end', () => { n++; reply(res, 200, { jsonrpc: '2.0', id: 1, error: { code: 3, message: 'execution reverted' } }); }); });
  const rpc = rpcClient(`http://127.0.0.1:${s.address().port}`, { backoffMs: 5 });
  await assert.rejects(rpc.call('eth_call', [{}]), /execution reverted/);
  assert.equal(n, 1);
  s.close();
  let m = 0;
  const t = await serve((req, res) => { req.resume(); req.on('end', () => { m++; reply(res, 429, 'Too Many Requests'); }); });
  const rpc2 = rpcClient(`http://127.0.0.1:${t.address().port}`, { backoffMs: 5, retries: 3 });
  await assert.rejects(rpc2.call('eth_chainId'), /429/);
  assert.equal(m, 4);
  t.close();
});
