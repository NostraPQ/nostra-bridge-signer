// Signer keys typed in from paper (18 Dec) and the Ethereum key from the same words. Throwaway words only.
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { entropyToPhrase } from '../../../chain-next/phrase.js';
import { evmAddressFromEntropy, evmSecretFromEntropy } from '../src/evm-key.js';
import { importSignerWords, makeSignerKey, readHiddenLine, signerAddresses } from '../src/keyfile.js';

const entropyOf = byte => new Uint8Array(32).fill(byte);
// A public hand-in for throwaway words, made the way make-signer-key makes them.
function handIn(index, byte) {
  const dir = mkdtempSync(join(tmpdir(), 'hand-'));
  const { secretFile, backupFile, ...hand } = makeSignerKey({ dir, index, who: 'test', entropy: entropyOf(byte) });
  rmSync(dir, { recursive: true, force: true });
  return hand;
}

test('I01 the Ethereum key: HKDF-SHA256 of the entropy, checked against Python HKDF and Foundry cast', () => {
  const e = Uint8Array.from({ length: 32 }, (_, i) => i); // a public test vector, not a real key
  assert.equal(Buffer.from(evmSecretFromEntropy(e)).toString('hex'), '57cd14e2b2ed23958318113621a4be3b6df1539f90707f31e0887ca8c1801ef0');
  assert.equal(evmAddressFromEntropy(e), '0x5e8f6B7f11f721223411782cD726b27EA8F22F4C');
});

test('I02 the right words: one secret file (600, folder 700), same address, Ethereum address from the same words', () => {
  const expected = handIn(5, 7);
  const dir = join(mkdtempSync(join(tmpdir(), 'imp-')), 'nostra-signer');
  const words = entropyToPhrase(entropyOf(7));
  const made = importSignerWords({ dir, index: 5, who: 'test server, key 5', words: `  ${words.toUpperCase()}  `, expected });
  assert.equal(made.address, expected.address);
  assert.equal(made.evmAddress, evmAddressFromEntropy(entropyOf(7)));
  assert.equal(statSync(made.secretFile).mode & 0o777, 0o600);
  assert.equal(statSync(dir).mode & 0o777, 0o700);
  const saved = JSON.parse(readFileSync(made.secretFile, 'utf8'));
  assert.equal(saved.words, words, 'stored in the one written form');
  assert.equal(saved.index, 5);
  assert.deepEqual(signerAddresses(made.secretFile), { index: 5, who: 'test server, key 5', address: expected.address, evmAddress: made.evmAddress });
  assert.ok(!JSON.stringify(made).includes(words.split(' ')[0] + ' '), 'no words in what is returned');
});

test('I03 short words (first four letters) work too', () => {
  const expected = handIn(6, 9);
  const dir = mkdtempSync(join(tmpdir(), 'imp-'));
  const short = entropyToPhrase(entropyOf(9)).split(' ').map(w => w.slice(0, 4)).join(' ');
  assert.equal(importSignerWords({ dir, index: 6, words: short, expected }).address, expected.address);
});

test('I04 other words, a typo, a wrong signer number, an existing file: refused, nothing written', () => {
  const expected = handIn(7, 11);
  const dir = mkdtempSync(join(tmpdir(), 'imp-'));
  const file = join(dir, 'signer-7.secret.json');
  assert.throws(() => importSignerWords({ dir, index: 7, words: entropyToPhrase(entropyOf(12)), expected }), /not signer 7's/);
  assert.ok(!existsSync(file));
  const words = entropyToPhrase(entropyOf(11)).split(' ');
  const swapped = [...words]; [swapped[0], swapped[1]] = [swapped[1], swapped[0]];
  assert.throws(() => importSignerWords({ dir, index: 7, words: swapped.join(' '), expected }));
  assert.throws(() => importSignerWords({ dir, index: 7, words: words.slice(0, 23).join(' '), expected }), /24 words/);
  assert.throws(() => importSignerWords({ dir, index: 6, words: words.join(' '), expected }), /hand-in for signer 6/);
  assert.ok(!existsSync(file));
  importSignerWords({ dir, index: 7, words: words.join(' '), expected });
  assert.throws(() => importSignerWords({ dir, index: 7, words: words.join(' '), expected }), /exists already/);
});

test('I05 signer-addresses refuses a file others can read', async () => {
  const expected = handIn(4, 13);
  const dir = mkdtempSync(join(tmpdir(), 'imp-'));
  const { secretFile } = importSignerWords({ dir, index: 4, words: entropyToPhrase(entropyOf(13)), expected });
  const { chmodSync } = await import('node:fs');
  chmodSync(secretFile, 0o644);
  assert.throws(() => signerAddresses(secretFile), /can be read by others/);
});

// A stand-in terminal for readHiddenLine.
function fakeTty({ isTTY = true } = {}) {
  const input = new EventEmitter();
  Object.assign(input, { isTTY, raw: false, setRawMode(on) { this.raw = on; }, resume() {}, pause() {}, setEncoding() {} });
  const output = { text: '', rawAtFirstWrite: null, write(t) { if (this.rawAtFirstWrite === null) this.rawAtFirstWrite = input.raw; this.text += t; } };
  return { input, output };
}

test('I06 the hidden prompt: nothing echoed, backspace works, raw mode restored; Ctrl-C stops; a pipe is refused', async () => {
  let { input, output } = fakeTty();
  let line = readHiddenLine('words: ', { input, output });
  assert.equal(input.raw, true);
  input.emit('data', 'abandox');
  input.emit('data', '\u007f');
  input.emit('data', 'n ability\r');
  assert.equal(await line, 'abandon ability');
  assert.equal(output.text, 'words: \n', 'only the prompt and a new line are written');
  assert.equal(output.rawAtFirstWrite, true, 'echo is off before the prompt shows');
  assert.equal(input.raw, false);
  ({ input, output } = fakeTty());
  line = readHiddenLine('words: ', { input, output });
  input.emit('data', 'secret\u0003');
  await assert.rejects(line, /Stopped/);
  assert.equal(input.raw, false);
  ({ input, output } = fakeTty({ isTTY: false }));
  await assert.rejects(readHiddenLine('words: ', { input, output }), /real terminal/);
});
