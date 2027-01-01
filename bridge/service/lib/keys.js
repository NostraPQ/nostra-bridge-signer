// A signer's Ethereum key, read from its key file. Two kinds of file:
//   testnet: 64 hex characters (a raw test key);
//   mainnet: the signer's secret file (bridge/release-service/src/keyfile.js, kind "nostra-bridge-signer-secret"), with its
//            24 words; the Ethereum key is HKDF-SHA256(the words' 32 bytes, info "Nostra bridge evm key v1"), exactly as
//            the kit's evm-key.js (checked in test/keys.test.js against the same vector).
// The words and keys never leave this process; nothing here prints a secret.
import { readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { nostraKeys } from './nostra.js';
import { WORDS } from './words.js';

const INDEX = new Map(WORDS.map((word, i) => [word, i]));
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const EVM_LABEL = 'Nostra bridge evm key v1';

// The same rules as the wallet's phrase.js: any case, extra spaces, or the first four letters of each word.
export function phraseToEntropy(input) {
  const words = String(input ?? '').toLowerCase().trim().split(/\s+/).filter(Boolean).map(word => {
    if (INDEX.has(word)) return word;
    if (word.length >= 4) {
      const found = WORDS.filter(known => known.startsWith(word.slice(0, 4)));
      if (found.length === 1 && found[0].startsWith(word)) return found[0];
    }
    return word;
  });
  if (words.length !== 24) throw new Error(`a signer's backup has 24 words, this has ${words.length}`);
  if (words.some(w => !INDEX.has(w))) throw new Error('a word is not on the list of backup words');
  const bits = words.map(w => INDEX.get(w).toString(2).padStart(11, '0')).join('');
  const bytes = Uint8Array.from(bits.match(/.{8}/g), chunk => parseInt(chunk, 2));
  const entropy = Uint8Array.from(bytes.subarray(0, 32));
  if (sha256(entropy)[0] !== bytes[32]) throw new Error('the words do not check out');
  return entropy;
}

export function evmSecretFromEntropy(entropy) {
  const secret = hkdf(sha256, entropy, new Uint8Array(0), new TextEncoder().encode(EVM_LABEL), 32);
  const k = BigInt('0x' + Buffer.from(secret).toString('hex'));
  if (k === 0n || k >= N) throw new Error('no valid Ethereum key from these words');
  return secret;
}

// The Ethereum secret of signer `index` from its key file. A mainnet file must say it is signer `index`'s and be
// readable by its owner only.
export function loadSignerSecret(file, index) {
  const text = readFileSync(file, 'utf8').trim();
  if (/^[0-9a-f]{64}$/.test(text)) return Uint8Array.from(Buffer.from(text, 'hex'));
  const entropy = readSignerEntropy(file, index, text);
  try { return evmSecretFromEntropy(entropy); } finally { entropy.fill(0); }
}

// The signer's post-quantum keys (ML-DSA-65 + SLH-DSA, the wallet's derivation: lib/nostra.js nostraKeys), from the same
// 24 words as its Ethereum key. They sign the reserve's releases under node 1.2.0's bridge rule (lib/reserve.js).
export function loadSignerPqKeys(file, index) {
  const entropy = readSignerEntropy(file, index, readFileSync(file, 'utf8').trim());
  try { return nostraKeys(entropy); } finally { entropy.fill(0); }
}

// The 24 words of a signer's key file, as entropy, after the same privacy checks for both kinds of key.
function readSignerEntropy(file, index, text) {
  // A key file must be private. Under systemd's LoadCredential the copy lives in the unit's own credentials folder, which
  // systemd gives the unit's user and group (seen 18 Dec: group-readable). There nobody else may reach it: no access for
  // others, on the file and on the folder. Anywhere else: owner only.
  const credDir = process.env.CREDENTIALS_DIRECTORY;
  if (credDir && resolve(file).startsWith(resolve(credDir) + '/')) {
    if ((statSync(file).mode & 0o007) || (statSync(credDir).mode & 0o007)) throw new Error(`${file} can be read by others (outside its unit)`);
  } else if (statSync(file).mode & 0o077) throw new Error(`${file} can be read by others`);
  const json = JSON.parse(text);
  if (json.kind !== 'nostra-bridge-signer-secret' || typeof json.words !== 'string') throw new Error(`${file} is not a signer key file`);
  if (index !== undefined && json.index !== index) throw new Error(`${file} is signer ${json.index}'s, not signer ${index}'s`);
  return phraseToEntropy(json.words);
}
