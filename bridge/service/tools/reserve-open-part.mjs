#!/usr/bin/env node
// The OPENING of the reserve (node 1.2.0), one server's part: run by its operator by hand on that
// server, never by the service itself. Signs the 6-key resume that opens the reserve at lock `start`, after this
// server checks on ITS OWN Nostra node and Robinhood RPC that:
//   - the rule is active (at or past its switch block), paused, with no control yet (this is the opening);
//   - `start` is not below the rule's lower bound (its `next`);
//   - the payer has paid exactly the locks below `start` and has nothing on its way (so no lock is paid twice or skipped);
//   - the vault has at least `start` locks;
//   - the coordinator's payer has stopped (its /status says payerStopped), so it can never pay a lock the reserve pays.
// Prints the parts as JSON (public: signatures only). Nothing secret is printed.
//   node tools/reserve-open-part.mjs <signer config.json> <start> <index>=<key file> [<index>=<key file>]
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { callData, rpcClient, wordsOf } from '../lib/evm.js';
import { loadSignerPqKeys } from '../lib/keys.js';
import { nostraApi } from '../lib/nostra.js';
import { loadPqSigners, reserveReader } from '../lib/reserve.js';
import { RESUME, controlMessage, signPart } from '../lib/rule/bridge.js';
import { toHex } from '../lib/rule/bytes.js';

export async function openingCheck({ config, deployment, start }) {
  const nostra = nostraApi(config.nostraApi);
  const pqSigners = loadPqSigners(resolve(config.dir, config.reserve?.pqSigners ?? config.reserveRule?.pqSigners ?? 'pq-signers.json'));
  const rule = await reserveReader({ nostra, pqSigners, vault: deployment.vault, chainId: config.chainId })();
  const { view } = rule;
  if (!view.active) throw new Error(`the rule starts at block ${view.from}; the tip is ${view.height}`);
  if (!view.paused || view.controls !== 0) throw new Error(`this is not the opening: paused ${view.paused}, controls ${view.controls}`);
  if (start < BigInt(view.next)) throw new Error(`start ${start} is below the rule's lower bound ${view.next}`);
  const acct = await nostra.account(deployment.payer);
  const base = BigInt(deployment.payerNonceBase);
  if (BigInt(acct.nextNonce) !== BigInt(acct.nonce)) throw new Error(`the payer still has ${BigInt(acct.nextNonce) - BigInt(acct.nonce)} payment(s) on their way: wait`);
  if (BigInt(acct.nonce) - base !== start) throw new Error(`the payer paid the locks below ${BigInt(acct.nonce) - base}, not below ${start}`);
  const rpc = rpcClient(config.rhRpc);
  if (Number(await rpc.chainId()) !== config.chainId) throw new Error('the Robinhood RPC is on another chain');
  const count = wordsOf(await rpc.ethCall(deployment.vault, callData('lockCount()')))[0];
  if (count < start) throw new Error(`the vault has ${count} locks, fewer than ${start}`);
  const statusUrl = config.coordinatorUrl ? `${config.coordinatorUrl.replace(/\/$/, '')}/status` : config.port ? `http://127.0.0.1:${config.port}/status` : null;
  if (!statusUrl) throw new Error('no coordinatorUrl or port in the settings: can\'t check that the payer stopped');
  const coordinator = await (await fetch(statusUrl, { signal: AbortSignal.timeout(20_000) })).json();
  if (coordinator.in?.payerStopped !== true) throw new Error(`the coordinator's payer has not stopped (${coordinator.in?.note ?? 'no answer'}): is the reserve pack running?`);
  if (coordinator.in.paidThrough !== Number(start)) throw new Error(`the coordinator says the payer paid the locks below ${coordinator.in.paidThrough}, not below ${start}`);
  return rule;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [file, startText, ...keyArgs] = process.argv.slice(2);
  if (!file || !/^\d{1,9}$/.test(startText ?? '') || !keyArgs.length) { console.error('node tools/reserve-open-part.mjs <signer config.json> <start> <index>=<key file> ...'); process.exit(2); }
  const config = JSON.parse(readFileSync(resolve(file), 'utf8'));
  config.dir = resolve(dirname(resolve(file)), config.dir ?? '.');
  const deployment = JSON.parse(readFileSync(resolve(config.dir, config.deploymentFile ?? 'deployment.json'), 'utf8'));
  const start = BigInt(startText);
  try {
    const { network, bridge } = await openingCheck({ config, deployment, start });
    const message = controlMessage(network, bridge, { action: RESUME, sequence: 0, voidFrom: start });
    const parts = keyArgs.map(arg => {
      const [, i, path] = arg.match(/^(\d)=(.+)$/) ?? [];
      if (i === undefined) throw new Error(`key argument ${arg}: <index>=<key file>`);
      const keys = loadSignerPqKeys(resolve(path), Number(i));
      if (toHex(keys.lattice.publicKey) !== toHex(bridge.signers[Number(i)].lattice) || toHex(keys.hash.publicKey) !== toHex(bridge.signers[Number(i)].hash)) throw new Error(`key file ${i} is not the rule's signer ${i}`);
      const part = signPart(keys, Number(i), message);
      return { index: part.index, lattice: toHex(part.lattice), hash: toHex(part.hash) };
    });
    console.log(JSON.stringify({ opening: { start: String(start), sequence: 0 }, parts }));
  } catch (error) { console.error(`NOT SIGNED: ${error.message}`); process.exit(1); }
}
