#!/usr/bin/env node
// EMERGENCY: pause the reserve's way in by hand (node 1.2.0's rule), with 2 signer keys. Run by its operator by hand
// (at once if something is wrong). Nothing pays while paused; a 6-key resume opens it
// again (and can void what was waiting). The signer services also pause by themselves on a release that doesn't match the vault.
// Both keys on one server:
//   node tools/reserve-pause.mjs <code dir> <signer config.json> <index>=<key file> <index>=<key file>
// One key per server: make a part on each of 2 servers (it is a signature, not a secret), then send the two from any of them:
//   node tools/reserve-pause.mjs part <code dir> <signer config.json> <index>=<key file> > part-<index>.json
//   node tools/reserve-pause.mjs send <code dir> <signer config.json> part-0.json part-1.json
// `send` also takes what a signer service that raised the alarm shows: curl -s http://127.0.0.1:4791/brake > part-<index>.json
// A part is only good until the next pause or resume.
// Is everything in place, without signing anything:   node tools/reserve-pause.mjs look <code dir> <signer config.json>
// <code dir>: the installed bridge code (its lib/ is used), so this file can live outside it.
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const argv = process.argv.slice(2);
const mode = ['look', 'part', 'send'].includes(argv[0]) ? argv.shift() : 'both';
const [codeDir, file, ...rest] = argv;
if (!codeDir || !file || rest.length < { look: 0, part: 1, send: 1, both: 2 }[mode]) { console.error('node tools/reserve-pause.mjs [look | part | send] <code dir> <signer config.json> <index>=<key file> ... (send: the part files)'); process.exit(2); }
const lib = name => import(resolve(codeDir, 'lib', name));
const { partToJson, pausePartsFrom } = await lib('brake.js');
const { loadSignerPqKeys } = await lib('keys.js');
const { nostraApi } = await lib('nostra.js');
const { loadPqSigners, postItem, reserveReader } = await lib('reserve.js');
const { PAUSE, controlMessage, decodeBridgeItem, encodeControl, signPart } = await lib('rule/bridge.js');
const { toHex } = await lib('rule/bytes.js');

const config = JSON.parse(readFileSync(resolve(file), 'utf8'));
config.dir = resolve(dirname(resolve(file)), config.dir ?? '.');
const deployment = JSON.parse(readFileSync(resolve(config.dir, config.deploymentFile ?? 'deployment.json'), 'utf8'));
// The pause part(s) in a file: from `part`, or a signer service's GET /brake.
const readParts = (path, sequence) => {
  const shown = JSON.parse(readFileSync(resolve(path), 'utf8')).pause;
  if (!shown) throw new Error(`${path} shows no pause part`);
  if (shown.for !== sequence) throw new Error(`${path} is for control ${shown.for}, the reserve is at ${sequence}: make the part again`);
  return shown.parts;
};
try {
  const nostra = nostraApi(config.nostraApi);
  const pqSigners = loadPqSigners(resolve(config.dir, config.reserve?.pqSigners ?? config.reserveRule?.pqSigners ?? 'pq-signers.json'));
  const { view, network, bridge } = await reserveReader({ nostra, pqSigners, vault: deployment.vault, chainId: config.chainId })();
  if (!view.active) throw new Error(`the rule starts at block ${view.from}: nothing to pause yet`);
  if (view.paused) throw new Error('the reserve is already paused');
  if (mode === 'look') { console.log(`READY: the reserve is open at control ${view.controls}; a pause needs ${bridge.pause} of its ${bridge.signers.length} keys`); process.exit(0); }
  const message = controlMessage(network, bridge, { action: PAUSE, sequence: view.controls, voidFrom: 0n });
  const sign = arg => {
    const [, i, path] = arg.match(/^(\d)=(.+)$/) ?? [];
    if (i === undefined) throw new Error(`key argument ${arg}: <index>=<key file>`);
    const keys = loadSignerPqKeys(resolve(path), Number(i));
    if (toHex(keys.lattice.publicKey) !== toHex(bridge.signers[Number(i)].lattice) || toHex(keys.hash.publicKey) !== toHex(bridge.signers[Number(i)].hash)) throw new Error(`key file ${i} is not the rule's signer ${i}`);
    return signPart(keys, Number(i), message);
  };
  if (mode === 'part') {
    console.log(JSON.stringify({ pause: { for: view.controls, parts: rest.map(sign).map(partToJson) } }));
    process.exit(0);
  }
  const offered = mode === 'send' ? rest.flatMap(path => readParts(path, view.controls)) : rest.slice(0, bridge.pause).map(sign).map(partToJson);
  const parts = pausePartsFrom([], offered, { message, bridge, need: bridge.pause });
  if (parts.length < bridge.pause) throw new Error(`${parts.length} of the ${bridge.pause} parts a pause needs are good, from different signers`);
  const bytes = encodeControl({ action: PAUSE, sequence: view.controls, voidFrom: 0n }, parts);
  decodeBridgeItem(bytes, { ...network, bridge });
  const sent = await postItem([nostra, ...(config.nostraPayAlso ?? []).map(u => nostraApi(u))], toHex(bytes));
  // A pause's id is its message, whoever signed it: "already sent" = a pause for this control already waits in that node.
  if (!sent.ok && sent.problems.some(p => /already sent/.test(p))) {
    console.log(`PAUSE ALREADY WAITING (control ${view.controls}): a node already has one, from the signer services or an earlier try. Nothing pays from the reserve once it is in a block.`);
    process.exit(0);
  }
  if (!sent.ok) throw new Error(`no node took it: ${sent.problems.join(' | ')}`);
  console.log(`PAUSE SENT with keys ${parts.map(p => p.index).join(' + ')} (control ${view.controls}), item ${sent.id} via ${sent.via}. Nothing pays from the reserve once it is in a block.`);
} catch (error) { console.error(`NOT SENT: ${error.message}`); process.exit(1); }
