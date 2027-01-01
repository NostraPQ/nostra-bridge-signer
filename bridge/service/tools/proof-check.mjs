#!/usr/bin/env node
// READ-ONLY. Does the coordinator publish a right proof (lib/depositproof.js) for every deposit address it lists? The signer services
// count no new address without one, so the deploy runs this before it updates any of them, with their own code and settings.
//   node tools/proof-check.mjs <signer settings.json> <coordinator URL> [<coordinator URL> ...]
// Sends nothing but questions, signs nothing, holds no key. Prints PROOFS OK, or REFUSED and exits 1.
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { proofValid } from '../lib/depositproof.js';
import { getJson } from '../lib/getjson.js';
import { nostraApi } from '../lib/nostra.js';
import { MAX_LIST_BYTES, PROOFS_AT_ONCE } from '../lib/remote.js';

const [file, ...urls] = process.argv.slice(2);
if (!file || !urls.length || !urls.every(u => /^https?:\/\//.test(u))) { console.error('node tools/proof-check.mjs <signer settings.json> <coordinator URL> [...]'); process.exit(2); }
process.on('uncaughtException', error => { console.log(`REFUSED: ${error.message}`); process.exit(1); });
const config = JSON.parse(readFileSync(resolve(file), 'utf8'));
const deployment = JSON.parse(readFileSync(resolve(dirname(resolve(file)), config.dir ?? '.', config.deploymentFile ?? 'deployment.json'), 'utf8'));
const bridge = { chainId: config.chainId, vault: deployment.vault, genesis: '0x' + (await nostraApi(config.nostraApi).status()).genesis };
for (const url of urls.map(u => u.replace(/\/$/, ''))) {
  const { deposits } = await getJson(`${url}/deposits`, { timeoutMs: 15_000, maxBytes: MAX_LIST_BYTES }).answer;
  if (!Array.isArray(deposits) || !deposits.length) throw new Error(`${url} lists no deposit address`);
  const bad = [];
  for (let i = 0; i < deposits.length; i += PROOFS_AT_ONCE) {
    const some = deposits.slice(i, i + PROOFS_AT_ONCE);
    const { proofs } = await getJson(`${url}/deposits/proofs?of=${some.map(d => d.deposit).join(',')}`, { timeoutMs: 15_000, maxBytes: 200_000 }).answer;
    for (const d of some) if (!proofValid(proofs.find(p => p?.deposit === d.deposit), bridge, { deposit: d.deposit, robinhood: d.robinhood.toLowerCase() })) bad.push(d.deposit);
  }
  if (bad.length) { console.log(`REFUSED: ${url}: ${bad.length} of ${deposits.length} deposit addresses have no right proof: ${bad.slice(0, 3).join(', ')}${bad.length > 3 ? ' ...' : ''}`); process.exit(1); }
  console.log(`  ${url}: ${deposits.length} deposit addresses, every one proven`);
}
console.log('PROOFS OK');
