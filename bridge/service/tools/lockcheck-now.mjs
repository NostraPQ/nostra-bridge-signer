#!/usr/bin/env node
// READ-ONLY. The lock check a signer service runs before it signs a release (lib/lockcheck.js), run once now on the
// newest final locks, so a deploy knows the new code will sign before it updates anything (20 Dec 2026).
//   node tools/lockcheck-now.mjs <signer settings.json> <the coordinator's /locks URL> [how many, default 3]
// The check is built exactly as the signer service builds it (lib/remote.js lockCheckFor: its RPC, the extra sources in its
// credential file if this process can read it, the vault's pinned code, minSources). The locks come from the coordinator's list;
// the check itself asks the chain. Sends nothing, signs nothing, holds no key. Prints LOCKCHECK OK, or REFUSED and exits 1.
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { rpcClient } from '../lib/evm.js';
import { lockCheckFor } from '../lib/remote.js';

const [file, url, many = '3'] = process.argv.slice(2);
if (!file || !/^https?:\/\//.test(url ?? '') || !/^[1-9]\d?$/.test(many)) { console.error('node tools/lockcheck-now.mjs <signer settings.json> <coordinator /locks URL> [1-99]'); process.exit(2); }
process.on('uncaughtException', error => { console.log(`REFUSED: ${error.message}`); process.exit(1); });
const config = JSON.parse(readFileSync(resolve(file), 'utf8'));
config.dir = resolve(dirname(resolve(file)), config.dir ?? '.');
const d = JSON.parse(readFileSync(resolve(config.dir, config.deploymentFile ?? 'deployment.json'), 'utf8'));
const rpc = rpcClient(config.rhRpc);
if (Number(await rpc.chainId()) !== config.chainId) { console.error(`REFUSED: the RPC is not chain ${config.chainId}`); process.exit(1); }
const { lockCheck, sources } = await lockCheckFor(config, rpc, d);
const r = await fetch(url, { signal: AbortSignal.timeout(20_000) });
const locks = ((await r.json()).locks ?? []).filter(l => l.blocksToFinal === 0 && l.state !== 'confirming').sort((a, b) => b.number - a.number).slice(0, Number(many));
if (!locks.length) { console.error('REFUSED: the coordinator lists no final lock to check'); process.exit(1); }
const bad = [];
for (const l of locks) {
  try {
    await lockCheck.confirm({ number: l.number, holder: l.holder.toLowerCase(), nostraAddress: l.nostraAddress.toLowerCase(), amount: BigInt(l.amount), nUnits: BigInt(l.nUnits), tx: l.tx, block: l.block });
    console.log(`  lock ${l.number} (block ${l.block}): confirmed`);
  } catch (error) { bad.push(error.message); console.log(`  lock ${l.number} (block ${l.block}): REFUSED: ${error.message}`); }
}
const what = `${locks.length} newest final lock(s), on ${sources.length} Robinhood Chain source(s) (${lockCheck.minSources} needed)`;
if (bad.length) { console.log(`REFUSED: ${bad.length} of ${what}`); process.exit(1); }
console.log(`LOCKCHECK OK: ${what}, every one confirmed`);
