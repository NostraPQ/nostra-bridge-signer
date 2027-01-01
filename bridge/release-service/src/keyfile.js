// A signer's key made ON the signer's own machine, for a machine the signer service runs on unattended.
// Whoever runs the command, also over ssh, sees only the public keys: the secret
// (the 24 words) goes only into a file that only its owner can read.
//
//   <dir>/                          mode 700
//   <dir>/signer-<i>.secret.json    mode 600: the 24 words, and nothing else secret. The signer service reads it
//   <dir>/BACKUP-signer-<i>.txt     mode 600: what to back up, and how. No secret in it
//
// The words are the node's own 24-word backup (chain-next/phrase.js): the same words make the same keys in the
// terminal wallet and the wallet app, so a lost machine is restored from paper with the usual tools.
import { chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, statSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { keysAddress } from '../../../chain-next/payment.js';
import { entropyToPhrase, keysFor, newEntropy, phraseToEntropy, wipeKeys } from '../../../chain-next/phrase.js';
import { signerJson } from './config.js';
import { evmAddressFromEntropy } from './evm-key.js';

const KIND = 'nostra-bridge-signer-secret';

function writeNew(file, text) {
  const fd = openSync(file, 'wx', 0o600); // 'wx': never overwrite
  try {
    writeSync(fd, text);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  chmodSync(file, 0o600);
}

// Makes signer `index`'s key in `dir`. Returns only public things: the public hand-in and the file names.
export function makeSignerKey({ dir, index, who = '', entropy = newEntropy() }) {
  if (!Number.isInteger(index) || index < 0 || index > 7) throw new Error('--index is the signer number, 0 to 7.');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  const secretFile = join(dir, `signer-${index}.secret.json`);
  const backupFile = join(dir, `BACKUP-signer-${index}.txt`);
  if (existsSync(secretFile)) throw new Error(`${secretFile} exists already. A signer's key is made once; nothing was changed.`);
  const words = entropyToPhrase(entropy);
  entropy.fill(0);
  writeNew(secretFile, `${JSON.stringify({
    kind: KIND, version: 1, index, who, made: new Date().toISOString(),
    warning: 'SECRET. Never copy, print, photograph or send this file or these words. Back the words up on paper only.',
    words,
  }, null, 2)}\n`);
  const keys = keysFor(phraseToEntropy(words));
  const hand = { index, who, ...signerJson(keys), address: keysAddress(keys) };
  wipeKeys(keys);
  writeNew(backupFile, `Nostra bridge signer ${index} (${who}): what to back up

The secret is the 24 words in ${secretFile}.
Only the root user can read that file. The signer service reads it when it starts.

Do this once, yourself, at this machine's own console or in your own terminal (not through anyone else):
  1. sudo cat ${secretFile}
  2. Write the 24 "words" on paper, in order, numbered 1 to 24. Check every word twice.
  3. Keep the paper in two separate safe places. Never a photo, a cloud note, an email or a chat.
  4. Clear the screen (clear) and close the terminal.

The same words restore the same key on a new machine (signer ${index}'s address: ${hand.address}).
Keep the file on this machine: the signer needs it to run.
If the words or the file may have been seen by anyone, tell the bridge team at once. The key is then replaced at the next
node upgrade; until then 6 of the 8 signers are still needed for any payout.
`);
  return { ...hand, secretFile, backupFile };
}

// The keys in a secret file, refusing a file that anyone but its owner can read.
export function openSignerKey(file) {
  const mode = statSync(file).mode & 0o777;
  if (mode & 0o077) throw new Error(`${file} can be read by others (mode ${mode.toString(8)}). Run: chmod 600 ${file}`);
  const json = JSON.parse(readFileSync(file, 'utf8'));
  if (json.kind !== KIND || typeof json.words !== 'string') throw new Error(`${file} is not a bridge signer's secret file.`);
  return { index: json.index, keys: keysFor(phraseToEntropy(json.words)) };
}

// ---- Signer keys typed in once from paper, on the server that will hold them ----
// importSignerWords checks the words give EXACTLY the public keys of that signer in the release (`expected`, its public
// hand-in: lattice, hash, address) before it writes anything. On a match it writes the same secret file as
// makeSignerKey, so the signer service reads it the same way. It returns public things only.
export function importSignerWords({ dir, index, who = '', words, expected }) {
  if (!Number.isInteger(index) || index < 0 || index > 7) throw new Error('--index is the signer number, 0 to 7.');
  if (!expected || expected.index !== index) throw new Error(`the public hand-in for signer ${index} is missing.`);
  const secretFile = join(dir, `signer-${index}.secret.json`);
  if (existsSync(secretFile)) throw new Error(`${secretFile} exists already. Nothing was changed.`);
  const entropy = phraseToEntropy(words); // checks the 24 words and their checksum
  const keys = keysFor(entropy);
  const hand = { ...signerJson(keys), address: keysAddress(keys) };
  wipeKeys(keys);
  if (hand.lattice !== expected.lattice || hand.hash !== expected.hash || hand.address !== expected.address) {
    entropy.fill(0);
    throw new Error(`These words are not signer ${index}'s: they give the address ${hand.address}, the release has ${expected.address}. Nothing was written. Check the paper (the right signer? every word?).`);
  }
  const evmAddress = evmAddressFromEntropy(entropy);
  const canonical = entropyToPhrase(entropy); // the words in their one written form
  entropy.fill(0);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  writeNew(secretFile, `${JSON.stringify({
    kind: KIND, version: 1, index, who, made: new Date().toISOString(), imported: 'typed in from paper',
    warning: 'SECRET. Never copy, print, photograph or send this file or these words. Back the words up on paper only.',
    words: canonical,
  }, null, 2)}\n`);
  return { index, who, address: hand.address, evmAddress, secretFile };
}

// The public parts of a secret file: its signer number, Nostra signer address and Ethereum address. Nothing secret.
export function signerAddresses(file) {
  const mode = statSync(file).mode & 0o777;
  if (mode & 0o077) throw new Error(`${file} can be read by others (mode ${mode.toString(8)}). Run: chmod 600 ${file}`);
  const json = JSON.parse(readFileSync(file, 'utf8'));
  if (json.kind !== KIND || typeof json.words !== 'string') throw new Error(`${file} is not a bridge signer's secret file.`);
  const entropy = phraseToEntropy(json.words);
  const keys = keysFor(entropy);
  const address = keysAddress(keys);
  wipeKeys(keys);
  const evmAddress = evmAddressFromEntropy(entropy);
  entropy.fill(0);
  return { index: json.index, who: json.who, address, evmAddress };
}

// Reads one line from the terminal WITHOUT showing it (for the 24 words). Refuses anything but a real terminal, so the
// words can't come from a file, a pipe or a log. Backspace works; Ctrl-C stops.
export function readHiddenLine(prompt, { input = process.stdin, output = process.stderr } = {}) {
  if (!input.isTTY) return Promise.reject(new Error('Type the words in a real terminal (not a pipe or a file). Nothing was changed.'));
  return new Promise((resolve, reject) => {
    let line = '';
    input.setRawMode(true); // echo off FIRST: the prompt appears only once nothing typed can show
    output.write(prompt);
    input.resume();
    input.setEncoding('utf8');
    const done = (error) => { input.setRawMode(false); input.pause(); input.removeListener('data', onData); output.write('\n'); error ? reject(error) : resolve(line); };
    const onData = chunk => {
      for (const c of chunk) {
        if (c === '\r' || c === '\n') return done();
        if (c === '\u0003') { line = ''; return done(new Error('Stopped. Nothing was changed.')); }
        if (c === '\u007f' || c === '\b') line = line.slice(0, -1);
        else if (c >= ' ') line += c;
      }
    };
    input.on('data', onData);
  });
}
