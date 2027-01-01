// A node that drops POSTs (as a live node's did on 18 Dec): the payment goes to the next API; the error says why.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { nostraApi } from '../lib/nostra.js';

const serve = handler => new Promise(ok => { const s = createServer(handler); s.listen(0, '127.0.0.1', () => ok(s)); });
const urlOf = s => `http://127.0.0.1:${s.address().port}/api`;

test('P1 the first node drops the connection: the second takes the payment', async () => {
  const dropper = await serve((req) => req.socket.destroy());
  let got = null;
  const good = await serve((req, res) => { let b = ''; req.on('data', c => { b += c; }); req.on('end', () => { got = JSON.parse(b).payment; res.writeHead(200, { 'content-type': 'application/json' }).end('{"id":"abc"}'); }); });
  const api = nostraApi(urlOf(dropper), { payTo: [urlOf(good)] });
  const r = await api.pay('01'.repeat(13210));
  assert.equal(r.id, 'abc');
  assert.equal(r.via, urlOf(good));
  assert.equal(got.length, 26420);
  dropper.close(); good.close();
});

test('P2 every node refuses: one error naming each and why', async () => {
  const dropper = await serve((req) => req.socket.destroy());
  const refuser = await serve((req, res) => { req.resume(); req.on('end', () => res.writeHead(400, { 'content-type': 'application/json' }).end('{"error":"A payment\'s counter is wrong"}')); });
  const api = nostraApi(urlOf(dropper), { payTo: [urlOf(refuser)] });
  await assert.rejects(api.pay('00'), e => e.message.includes(`${urlOf(dropper)} (try 2): ECONNRESET`) && e.message.includes("counter is wrong"));
  dropper.close(); refuser.close();
});
