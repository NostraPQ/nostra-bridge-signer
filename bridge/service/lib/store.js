// A small JSON file store: each name is one file in the state folder, written whole and renamed into place, so a
// crash never leaves half a file.
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export class Store {
  constructor(dir) {
    this.dir = dir;
    mkdirSync(dir, { recursive: true });
  }
  get(name, fallback) {
    const file = join(this.dir, `${name}.json`);
    if (!existsSync(file)) return fallback;
    return JSON.parse(readFileSync(file, 'utf8'));
  }
  set(name, value) {
    const file = join(this.dir, `${name}.json`);
    writeFileSync(file + '.tmp', JSON.stringify(value, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 1));
    renameSync(file + '.tmp', file);
  }
}

export function readSecret(dir, name) {
  const value = readFileSync(join(dir, name), 'utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(value)) throw new Error(`${name} is not 32 bytes of hex`);
  return Uint8Array.from(Buffer.from(value, 'hex'));
}
