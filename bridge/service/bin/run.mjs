#!/usr/bin/env node
// Runs the bridge coordinator: node bin/run.mjs [config.json]
// The config names the networks; deployment.json names the contracts; privateDir holds the coordinator's own keys
// (operator, payer, deposit seed). Nothing here ever prints a secret.
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { startService } from '../lib/service.js';

const file = resolve(process.argv[2] ?? join(import.meta.dirname, '..', 'config.json'));
const config = JSON.parse(readFileSync(file, 'utf8'));
config.dir = resolve(dirname(file), config.dir ?? '.');
config.deployment = JSON.parse(readFileSync(resolve(config.dir, config.deploymentFile ?? 'deployment.json'), 'utf8'));
const stamp = () => new Date().toISOString().slice(0, 19).replace('T', ' ');
const service = await startService(config, { log: text => console.log(`${stamp()} ${text}`) });
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, async () => { await service.stop(); process.exit(0); });
