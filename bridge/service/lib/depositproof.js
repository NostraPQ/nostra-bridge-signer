// The proof that whoever lists a deposit address holds its keys (21 Dec 2026, from an independent review).
//
// Before this, a signer server took any address the coordinator listed, as long as it looked unused. So whoever controlled the coordinator's server could wait
// for a large payment to a stranger's fresh address, list that address as "a deposit address of mine" and be paid for it. Now each new
// address needs its two public keys, which must hash to the address by the chain's own rule (generation 0), and a signature by them over
// this bridge, this address and the Robinhood address it pays. Nobody can make that for an address whose keys they don't hold.
//
// Why ONE signature (ML-DSA-65) and not both, as a payment has. A fresh address is a hash: without its public keys nothing can be shown
// for it at all, whatever happens to a signature scheme. The keys are only known once the address has paid something, and an address used
// before the block a signer has numbered is refused anyway (lib/remote.js usedUpTo). So the signature stands alone only for an address that
// made its first payment within the last hour, and to forge it there ML-DSA-65 itself must be broken. The second one (SLH-DSA, 7,856 bytes)
// would take the coordinator 10 seconds or more for every address it gives out, and more than double the size, for that hour alone.
//
// What it doesn't show: that the BRIDGE holds the address. A thief on the coordinator's server can still list an address of their own.
import { sha256 } from '../vendor/hashes/sha2.js';
import { ml_dsa65 } from '../vendor/post-quantum/ml-dsa.js';

// No other Nostra message starts with this label, so this signature can never be taken for a payment, a key change or a release, or back.
const LABEL = 'Nostra bridge deposit address v1\n';
const ADDRESS = 'Nostra address v1\n'; // chain address rule (payment.js addressOf)
const SIZES = { lattice: 1952, hash: 32, sig: 3309 };

const hexBytes = (value, size) => {
  if (typeof value !== 'string' || !new RegExp(`^0x[0-9a-f]{${size * 2}}$`, 'i').test(value)) throw new Error(`not ${size} bytes of hex`);
  return Buffer.from(value.slice(2), 'hex');
};
// Every part has a fixed length, so two different meanings never give the same bytes.
export function proofMessage({ chainId, vault, genesis }, { deposit, robinhood }) {
  const chain = Buffer.alloc(8);
  chain.writeBigUInt64BE(BigInt(chainId));
  return Uint8Array.from(Buffer.concat([Buffer.from(LABEL), chain, hexBytes(vault, 20), hexBytes(genesis, 32), hexBytes(deposit, 32), hexBytes(robinhood, 20)]));
}
export const addressOfKeys = (lattice, hash) => '0x' + Buffer.from(sha256(Uint8Array.from(Buffer.concat([Buffer.from(ADDRESS), lattice, hash])))).toString('hex');

// { deposit, lattice, hash, sig }: about 7 KB as JSON. `keys` as lib/nostra.js nostraKeys gives them.
export function makeProof(keys, bridge, { deposit, robinhood }) {
  const b64 = b => Buffer.from(b).toString('base64');
  return { deposit, lattice: b64(keys.lattice.publicKey), hash: b64(keys.hash.publicKey), sig: b64(ml_dsa65.sign(proofMessage(bridge, { deposit, robinhood }), keys.lattice.secretKey)) };
}

// True only for a whole and right proof; anything else, also junk of any kind, is false.
export function proofValid(proof, bridge, { deposit, robinhood }) {
  try {
    if (proof.deposit !== deposit) return false;
    const [lattice, hash, sig] = ['lattice', 'hash', 'sig'].map(k => {
      if (typeof proof[k] !== 'string' || proof[k].length !== 4 * Math.ceil(SIZES[k] / 3)) throw new Error(`${k}: wrong size`);
      const b = Buffer.from(proof[k], 'base64');
      if (b.length !== SIZES[k]) throw new Error(`${k}: wrong size`);
      return Uint8Array.from(b);
    });
    if (addressOfKeys(lattice, hash) !== deposit) return false; // cheap, and first
    return ml_dsa65.verify(sig, proofMessage(bridge, { deposit, robinhood }), lattice) === true;
  } catch { return false; }
}
