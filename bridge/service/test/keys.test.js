// The service reads a mainnet signer's key file and must make EXACTLY the Ethereum key the kit makes (release-service
// evm-key.js), or the vault would refuse its signatures. Throwaway words only.
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { evmAddress } from '../lib/evm.js';
import { evmSecretFromEntropy, loadSignerSecret } from '../lib/keys.js';
import { makeSignerKey, signerAddresses } from '../../release-service/src/keyfile.js';

test('K1 the same test vector as the kit (Python HKDF + Foundry cast)', () => {
  const e = Uint8Array.from({ length: 32 }, (_, i) => i);
  assert.equal(Buffer.from(evmSecretFromEntropy(e)).toString('hex'), '57cd14e2b2ed23958318113621a4be3b6df1539f90707f31e0887ca8c1801ef0');
});

test('K2 a mainnet-style key file: the service and the kit give the same Ethereum address', () => {
  const dir = mkdtempSync(join(tmpdir(), 'k2-'));
  const { secretFile } = makeSignerKey({ dir, index: 3, who: 'throwaway', entropy: new Uint8Array(32).fill(5) });
  const fromKit = signerAddresses(secretFile).evmAddress;
  assert.equal(evmAddress(loadSignerSecret(secretFile, 3)), fromKit);
  assert.throws(() => loadSignerSecret(secretFile, 4), /signer 3's, not signer 4's/);
  chmodSync(secretFile, 0o644);
  assert.throws(() => loadSignerSecret(secretFile, 3), /read by others/);
});

test('K3 a testnet raw key file still works', () => {
  const dir = mkdtempSync(join(tmpdir(), 'k3-'));
  const f = join(dir, 'signer-0.key');
  writeFileSync(f, '11'.repeat(32) + '\n', { mode: 0o600 });
  assert.equal(Buffer.from(loadSignerSecret(f, 0)).toString('hex'), '11'.repeat(32));
});

test('K4 under systemd LoadCredential: group-readable in the unit\'s private folder is fine; readable by others is not', async () => {
  const { mkdtempSync, mkdirSync, chmodSync } = await import('node:fs');
  const base = mkdtempSync(join(tmpdir(), 'k4-'));
  const creds = join(base, 'credentials');
  mkdirSync(creds);
  const { secretFile } = makeSignerKey({ dir: join(base, 'src'), index: 2, who: 'throwaway', entropy: new Uint8Array(32).fill(9) });
  const copy = join(creds, 'signer-2.secret.json');
  writeFileSync(copy, (await import('node:fs')).readFileSync(secretFile));
  const before = process.env.CREDENTIALS_DIRECTORY;
  process.env.CREDENTIALS_DIRECTORY = creds;
  try {
    chmodSync(copy, 0o440); chmodSync(creds, 0o550); // group-readable, as systemd's copy was on a live server (18 Dec)
    assert.equal(evmAddress(loadSignerSecret(copy, 2)), signerAddresses(secretFile).evmAddress);
    chmodSync(creds, 0o555);
    assert.throws(() => loadSignerSecret(copy, 2), /outside its unit/);
    chmodSync(creds, 0o550); chmodSync(copy, 0o444);
    assert.throws(() => loadSignerSecret(copy, 2), /outside its unit/);
    chmodSync(copy, 0o440);
    process.env.CREDENTIALS_DIRECTORY = join(base, 'elsewhere');
    assert.throws(() => loadSignerSecret(copy, 2), /can be read by others/); // outside the credentials folder: owner only
  } finally {
    if (before === undefined) delete process.env.CREDENTIALS_DIRECTORY; else process.env.CREDENTIALS_DIRECTORY = before;
  }
});
