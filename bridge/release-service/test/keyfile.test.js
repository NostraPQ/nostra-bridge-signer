// S13: a signer's key made on its own machine (make-signer-key). Whoever runs it sees only the public keys.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { addressFor, keysFor, phraseToEntropy } from '../../../chain-next/phrase.js';
import { makeBridge, releaseMessage, signPart, signaturesValid } from '../../nostra-rule/rule.js';
import { VAULT, publicKeysOf, signerKeys, stopSigning } from '../../nostra-rule/test/kit.js';
import { openSignerKey } from '../src/keyfile.js';

const validPart = (part, message, bridge) => Number.isInteger(part?.index) && Boolean(bridge.signers[part.index]) && signaturesValid({ message, signatures: [part] }, bridge);

after(stopSigning);
const root = mkdtempSync(join(import.meta.dirname, '.tmp-'));
after(() => rmSync(root, { recursive: true, force: true }));
const tool = join(import.meta.dirname, '..', 'bin', 'bridge.js');
const run = (...args) => spawnSync(process.execPath, [tool, ...args], { encoding: 'utf8' });
const hex = bytes => Buffer.from(bytes).toString('hex');

test('S13 make-signer-key prints only public keys; the 24 words go only into an owner-only file; never overwritten', () => {
  const dir = join(root, 'keys');
  const made = run('make-signer-key', '--dir', dir, '--index', '3', '--who', 'test machine');
  assert.equal(made.status, 0, made.stderr);
  const printed = `${made.stdout}\n${made.stderr}`;
  const hand = JSON.parse(made.stdout);
  assert.deepEqual(Object.keys(hand).sort(), ['address', 'hash', 'index', 'lattice', 'who']);

  const secretFile = join(dir, 'signer-3.secret.json');
  const backupFile = join(dir, 'BACKUP-signer-3.txt');
  const { words } = JSON.parse(readFileSync(secretFile, 'utf8'));
  const list = words.split(' ');
  assert.equal(list.length, 24);
  // Nothing secret was shown: no two backup words in a row, no piece of either secret key.
  const pairs = list.slice(1).map((word, i) => `${list[i]} ${word}`);
  for (const text of [printed, readFileSync(backupFile, 'utf8')]) for (const pair of pairs) assert.ok(!text.includes(pair), `"${pair}" was shown`);
  const keys = keysFor(phraseToEntropy(words));
  // The secret parts only: an ML-DSA secret key starts with ρ, 32 bytes that are also in the public key, then K (32
  // secret bytes); an SLH-DSA secret key starts with SK.seed and SK.prf (32 secret bytes).
  const secretParts = [keys.lattice.secretKey.subarray(32, 64), keys.hash.secretKey.subarray(0, 32)];
  for (const secret of secretParts) assert.ok(!printed.includes(hex(secret).slice(0, 32)), 'a piece of a secret key was printed');
  assert.ok(!printed.includes(hex(keys.lattice.secretKey.subarray(0, 32))) || hand.lattice.startsWith(hex(keys.lattice.secretKey.subarray(0, 32))), 'ρ only as part of the public key');

  // Owner-only, and the folder too.
  assert.equal(statSync(dir).mode & 0o777, 0o700);
  assert.equal(statSync(secretFile).mode & 0o777, 0o600);
  assert.equal(statSync(backupFile).mode & 0o777, 0o600);

  // The printed public keys and address are the words' own, as the wallet would restore them.
  assert.equal(hand.lattice, hex(keys.lattice.publicKey));
  assert.equal(hand.hash, hex(keys.hash.publicKey));
  assert.equal(hand.address, addressFor(phraseToEntropy(words)));
  assert.equal(hand.index, 3);

  // Never twice: a second run changes nothing.
  const again = run('make-signer-key', '--dir', dir, '--index', '3');
  assert.notEqual(again.status, 0);
  assert.match(again.stderr, /exists already/);
  assert.equal(JSON.parse(readFileSync(secretFile, 'utf8')).words, words);

  // The signer opens it, and its signatures count for signer 3 of a set with this key.
  const opened = openSignerKey(secretFile);
  assert.equal(opened.index, 3);
  const signers = Array.from({ length: 7 }, (_, i) => (i === 3 ? { lattice: opened.keys.lattice.publicKey, hash: opened.keys.hash.publicKey } : publicKeysOf(signerKeys(i))));
  const bridge = makeBridge({ from: 1, signers, source: { chainId: 46630n, vault: VAULT } });
  const network = { name: 'nostra-instant', genesis: '00'.repeat(32), bridge };
  const message = releaseMessage(network, bridge, { first: 0n, epoch: 0, entries: [{ to: `0x${'ab'.repeat(32)}`, amount: 5_000_000_000n }] });
  assert.ok(validPart(signPart(opened.keys, 3, message), message, bridge));

  // A file others can read is refused.
  chmodSync(secretFile, 0o644);
  assert.throws(() => openSignerKey(secretFile), /can be read by others/);
});
