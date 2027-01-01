// The reserve's pieces (lib/reserve.js) without a network.   node --test test/reserve.test.js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { loadPqSigners, lockProblem, ruleFromNode } from '../lib/reserve.js';
import { bridgeView, initialState, makeBridge } from '../lib/rule/bridge.js';

const here = import.meta.dirname;
const sha = f => createHash('sha256').update(readFileSync(f)).digest('hex');
// The node release whose rule this copy must be (the 1.2.0 tree once the chain session hands it over).
const RULE_FROM = process.env.RULE_FROM ?? join(here, '..', '..', '..', 'chain-1.2.0');
const V2 = '0x3f44b762c7aabcfbc766149102e111d9b61ca1fb';

test('U1 lib/rule holds the node release\'s own files, unchanged', () => {
  for (const f of ['bridge.js', 'address.js', 'bytes.js', 'refused.js']) assert.equal(sha(join(here, '..', 'lib', 'rule', f)), sha(join(RULE_FROM, f)), f);
});

test('U2 the 8 mainnet public keys give the live set id; a node on 1.1.0 (vault v1) is refused', () => {
  const pq = loadPqSigners(join(here, '..', '..', 'mainnet', 'pq-signers.json'));
  const rule = makeBridge({ from: 7000, signers: pq, source: { chainId: 4663n, vault: V2 }, threshold: 6, pause: 2, resume: 6 });
  assert.equal(rule.setId, '2894789e1c648e96e9520b5a2e4e76a6988ac129c9edc9f04814c7c674bf71e7');
  const network = { name: 'nostra-mainnet-1', genesis: 'cb'.repeat(32), reserve: 500_000_000n * 100_000_000n, bridge: rule };
  const view = JSON.parse(JSON.stringify(bridgeView(initialState(), 6999, network), (k, v) => (typeof v === 'bigint' ? String(v) : v)));
  assert.equal(ruleFromNode(view, pq, { vault: V2, chainId: 4663 }).setId, rule.setId);
  const v1 = { ...view, source: { chainId: '4663', vault: '0xd1e40e2fc8fdf4e27fc11591e80c24927125efc0' } };
  assert.throws(() => ruleFromNode(v1, pq, { vault: V2, chainId: 4663 }), /is it node 1\.2\.0/);
  const otherKeys = { ...view, setId: '00'.repeat(32) };
  assert.throws(() => ruleFromNode(otherKeys, pq, { vault: V2, chainId: 4663 }), /not these 8 keys/);
});

test('U3 a lock the vault could not have made is never signed', () => {
  const ok = { number: 5, amount: 600n * 10n ** 18n, nUnits: 300n * 10n ** 8n, nostraAddress: '0x' + 'ab'.repeat(32), assetId: 0 };
  assert.equal(lockProblem(ok), null);
  assert.match(lockProblem({ ...ok, assetId: 1 }), /asset 1/);
  assert.match(lockProblem({ ...ok, amount: 99n * 10n ** 18n, nUnits: 4_950_000_000n }), /outside/);
  assert.match(lockProblem({ ...ok, nUnits: ok.nUnits + 1n }), /2 \$NOSTRA per coin unit/);
  assert.match(lockProblem({ ...ok, nostraAddress: '0x' + '00'.repeat(12) + 'ab'.repeat(20) }), /refuses/);
});
