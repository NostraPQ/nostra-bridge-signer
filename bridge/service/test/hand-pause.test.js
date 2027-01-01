// The pause by hand with one key from each of 2 servers (tools/reserve-pause.mjs), against a pretend node.   node --test test/hand-pause.test.js
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { loadSignerPqKeys } from '../lib/keys.js';
import { bridgeView, decodeBridgeItem, initialState, makeBridge } from '../lib/rule/bridge.js';
import { fromHex, toHex } from '../lib/rule/bytes.js';
import { makeSignerKey } from '../../release-service/src/keyfile.js';

const code = join(import.meta.dirname, '..');
const dir = mkdtempSync(join(tmpdir(), 'hand-pause-'));
const VAULT = '0x' + '5a'.repeat(20);
const files = Array.from({ length: 8 }, (_, i) => makeSignerKey({ dir, index: i, who: 'test', entropy: randomBytes(32) }).secretFile);
const signers = files.map((f, i) => { const k = loadSignerPqKeys(f, i); return { lattice: k.lattice.publicKey, hash: k.hash.publicKey }; });
const bridge = makeBridge({ from: 100, signers, source: { chainId: 4663n, vault: VAULT }, threshold: 6, pause: 2, resume: 6 });
const network = { name: 'nostra-test-1', genesis: 'cb'.repeat(32), reserve: 500_000_000n * 100_000_000n, bridge };
const view = JSON.parse(JSON.stringify(bridgeView(initialState(bridge), 500, network), (k, v) => (typeof v === 'bigint' ? String(v) : v)));
const node = { posted: [], answer: [201, { id: 'aa' }], paused: false };
const server = createServer(async (req, res) => {
  let body = ''; for await (const c of req) body += c;
  const send = (s, b) => { res.writeHead(s, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
  if (req.method === 'POST') { node.posted.push(JSON.parse(body).item); return send(...node.answer); }
  return send(200, req.url.endsWith('/status') ? { network: network.name, genesis: network.genesis } : { ...view, paused: node.paused });
});
await new Promise(ok => server.listen(0, '127.0.0.1', ok));
after(() => { server.closeAllConnections(); server.close(); rmSync(dir, { recursive: true, force: true }); });
const config = join(dir, 'signer.json');
writeFileSync(join(dir, 'pq-signers.json'), JSON.stringify(signers.map(s => ({ lattice: toHex(s.lattice), hash: toHex(s.hash) }))));
writeFileSync(join(dir, 'deployment.json'), JSON.stringify({ vault: VAULT }));
writeFileSync(config, JSON.stringify({ nostraApi: `http://127.0.0.1:${server.address().port}/api`, chainId: 4663, reserve: { pqSigners: 'pq-signers.json' } }));
const tool = (...args) => new Promise(ok => execFile('node', [join(code, 'tools', 'reserve-pause.mjs'), ...args], { encoding: 'utf8' }, (e, out, err) => ok({ ok: !e, out, err })));
const part = async i => { const r = await tool('part', code, config, `${i}=${files[i]}`); assert.equal(r.ok, true, r.err); const f = join(dir, `part-${i}.json`); writeFileSync(f, r.out); return f; };

test('H-1 a part from each of 2 servers makes one pause the rule accepts; one part alone, or the same key twice, sends nothing', async () => {
  const a = await part(0), b = await part(1);
  const one = await tool('send', code, config, a), twice = await tool('send', code, config, a, a);
  assert.equal(one.ok || twice.ok, false); assert.equal(node.posted.length, 0);
  const both = await tool('send', code, config, a, b);
  assert.equal(both.ok, true, both.err); assert.match(both.out, /PAUSE SENT with keys 0 \+ 1/);
  assert.deepEqual(decodeBridgeItem(fromHex(node.posted[0]), network).signatures.map(s => s.index), [0, 1]);
});

test('H-2 the automatic pause is already waiting in the node: that is a success, and says so; a real refusal is not', async () => {
  const a = await part(0), b = await part(1);
  node.answer = [400, { error: 'This bridge item was already sent.' }];
  const waiting = await tool('send', code, config, a, b);
  assert.equal(waiting.ok, true, waiting.err); assert.match(waiting.out, /ALREADY WAITING/);
  node.answer = [400, { error: 'Too many bridge items are waiting. Try again after the next block.' }];
  const refused = await tool('send', code, config, a, b);
  assert.equal(refused.ok, false); assert.match(refused.err, /NOT SENT: no node took it/);
  node.paused = true;
  const paused = await tool('look', code, config);
  assert.equal(paused.ok, false); assert.match(paused.err, /already paused/);
});
