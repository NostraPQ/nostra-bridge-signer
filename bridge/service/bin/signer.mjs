#!/usr/bin/env node
// Runs one server's bridge signer service: node bin/signer.mjs <config.json>
// The config names this server's key file(s), its own Nostra node, the Robinhood RPC, the coordinator's deposit list,
// and the private port the coordinator asks on. deployment.json names the vault. Nothing here prints a secret.
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { startSignerService } from '../lib/remote.js';

const file = resolve(process.argv[2] ?? 'signer.json');
const config = JSON.parse(readFileSync(file, 'utf8'));
config.dir = resolve(dirname(file), config.dir ?? '.');
config.deployment = JSON.parse(readFileSync(resolve(config.dir, config.deploymentFile ?? 'deployment.json'), 'utf8'));
const stamp = () => new Date().toISOString().slice(0, 19).replace('T', ' ');
const service = await startSignerService(config, { log: text => console.log(`${stamp()} ${text}`) });
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, async () => { await service.stop(); process.exit(0); });
