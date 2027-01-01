// A signer's Ethereum key for vault v2, made from the same 24 words as its post-quantum Nostra key, so one paper backup
// covers both.
//
//   entropy  = the 32 bytes the 24 words encode (chain-next/phrase.js phraseToEntropy)
//   secret   = HKDF-SHA256(ikm = entropy, salt = none (empty), info = "Nostra bridge evm key v1", length 32)
//   address  = the usual Ethereum address of that secp256k1 key (EIP-55 checksum)
//
// A secret outside 1 .. n-1 (chance about 1 in 2^128) is refused, never adjusted. Checked against an outside tool in
// test/evm-key.test.js.
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

export const EVM_LABEL = 'Nostra bridge evm key v1';
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex = bytes => Buffer.from(bytes).toString('hex');

export function evmSecretFromEntropy(entropy) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== 32) throw new Error('entropy must be 32 bytes');
  const secret = hkdf(sha256, entropy, new Uint8Array(0), new TextEncoder().encode(EVM_LABEL), 32);
  const k = BigInt('0x' + hex(secret));
  if (k === 0n || k >= N) { secret.fill(0); throw new Error('this entropy gives no valid Ethereum key'); }
  return secret;
}

export function checksumAddress(lowerHex40) {
  const lower = lowerHex40.toLowerCase().replace(/^0x/, '');
  const h = hex(keccak_256(new TextEncoder().encode(lower)));
  return '0x' + [...lower].map((c, i) => (parseInt(h[i], 16) >= 8 ? c.toUpperCase() : c)).join('');
}

export function evmAddressOfSecret(secret) {
  const pub = secp256k1.getPublicKey(secret, false);
  return checksumAddress(hex(keccak_256(pub.subarray(1)).subarray(12)));
}

// The address only; the secret is wiped before returning.
export function evmAddressFromEntropy(entropy) {
  const secret = evmSecretFromEntropy(entropy);
  try { return evmAddressOfSecret(secret); } finally { secret.fill(0); }
}
