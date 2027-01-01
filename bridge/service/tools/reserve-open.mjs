#!/usr/bin/env node
// The OPENING of the reserve (node 1.2.0), sending it: on the coordinator's server, from the parts the servers printed
// (tools/reserve-open-part.mjs). Checks the same things again on the coordinator's own node and RPC, checks every part, takes
// exactly 6 (the rule's resume count) in signer order, and sends the resume to the nodes. Prints its id.
//   node tools/reserve-open.mjs <coordinator config.json> <parts file> [<parts file> ...]
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { nostraApi } from '../lib/nostra.js';
import { partFromJson, postItem } from '../lib/reserve.js';
import { RESUME, controlMessage, decodeBridgeItem, encodeControl, signaturesValid } from '../lib/rule/bridge.js';
import { toHex } from '../lib/rule/bytes.js';
import { openingCheck } from './reserve-open-part.mjs';

const [file, ...partFiles] = process.argv.slice(2);
if (!file || !partFiles.length) { console.error('node tools/reserve-open.mjs <coordinator config.json> <parts file> ...'); process.exit(2); }
const config = JSON.parse(readFileSync(resolve(file), 'utf8'));
config.dir = resolve(dirname(resolve(file)), config.dir ?? '.');
const deployment = JSON.parse(readFileSync(resolve(config.dir, config.deploymentFile ?? 'deployment.json'), 'utf8'));
try {
  const answers = partFiles.map(f => JSON.parse(readFileSync(resolve(f), 'utf8')));
  const starts = new Set(answers.map(a => a.opening?.start));
  if (starts.size !== 1) throw new Error(`the parts are for different starts: ${[...starts].join(', ')}`);
  const start = BigInt([...starts][0]);
  const { network, bridge } = await openingCheck({ config, deployment, start });
  const message = controlMessage(network, bridge, { action: RESUME, sequence: 0, voidFrom: start });
  const parts = new Map();
  for (const p of answers.flatMap(a => a.parts).map(partFromJson)) {
    if (!signaturesValid({ message, signatures: [p] }, bridge)) throw new Error(`the part of signer ${p.index} is not valid for this opening`);
    parts.set(p.index, p);
  }
  if (parts.size < bridge.resume) throw new Error(`${parts.size} valid parts, ${bridge.resume} needed`);
  const chosen = [...parts.values()].sort((a, b) => a.index - b.index).slice(0, bridge.resume);
  const bytes = encodeControl({ action: RESUME, sequence: 0, voidFrom: start }, chosen);
  decodeBridgeItem(bytes, { ...network, bridge });
  const sent = await postItem([nostraApi(config.nostraApi), ...(config.nostraPayAlso ?? []).map(u => nostraApi(u))], toHex(bytes));
  if (!sent.ok) throw new Error(`no node took it: ${sent.problems.join(' | ')}`);
  console.log(`OPENING SENT: the reserve opens at lock ${start}, signed by ${chosen.map(p => p.index).join(', ')}, item ${sent.id} via ${sent.via}`);
} catch (error) { console.error(`NOT SENT: ${error.message}`); process.exit(1); }
