// What the chain's bridge rule (bridge.js, copied here unchanged from the node release, sum-checked by test/rule.test.js)
// takes from the node's code, for the signer services and the coordinator. address.js, bytes.js and refused.js are the
// node's own files, copied unchanged too. The node's rules.js is not needed: a signer only builds and checks signed items,
// and its network is { name, genesis, reserve, bridge } read from its own node (lib/pq.js).
export { sha256 } from '../../vendor/hashes/sha2.js';
export { ml_dsa65 } from '../../vendor/post-quantum/ml-dsa.js';
export { slh_dsa_sha2_128s } from '../../vendor/post-quantum/slh-dsa.js';
export { decodeAddress, encodeAddress } from './address.js';
export { concat, fromHex, fromNumber, text, toHex, toNumber } from './bytes.js';
export { Refused } from './refused.js';
export const COIN = 100_000_000n;
export const genesisOf = network => {
  if (!/^[0-9a-f]{64}$/.test(network.genesis ?? '')) throw new Error('the network has no genesis id');
  return network.genesis;
};
export const reserveOf = network => network.reserve ?? 0n;
