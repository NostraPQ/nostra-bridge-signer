// The bridge settings every part reads: the Nostra network, the signer set and the source vault. The same JSON is
// given to the node build (bridge/e2e), the signers, the coordinator and the public check, so they all sign and
// check the same domain.
//
// {
//   "network": "rehearsal",                    a network of chain-next/rules.js (the real one: mainnet)
//   "reserve": "50000000000000000",            only for a test network that has no reserve of its own
//   "bridge": {
//     "from": 123456, "threshold": 5, "pause": 2, "resume": 5, "wait": 30, "window": 1440, "limit": "5000000000000000",
//     "source": { "chainId": "4663", "vault": "0x…" },
//     "signers": [ { "lattice": "<1952 bytes hex>", "hash": "<32 bytes hex>" }, … 7 ]
//   },
//   "vaultCodeHash": "0x…",                    keccak-256 of the reviewed vault's runtime code (not a rule: the signers check it)
//   "vaultFromBlock": 123456789                 a Robinhood Chain block from before the vault was deployed: reading starts there
// }
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../../../chain-next/bytes.js';
import { NETWORKS } from '../../../chain-next/rules.js';
import { makeBridge } from '../../nostra-rule/rule.js';

const WHOLE = ['from', 'threshold', 'pause', 'resume', 'wait', 'window', 'maxBatch', 'perBlock', 'closeHeight'];
const BIG = ['limit', 'minAmount', 'maxAmount'];

export function bridgeNetwork(json, networks = NETWORKS) {
  const base = networks[json.network];
  if (!base) throw new Error(`There is no network called ${json.network}.`);
  const given = json.bridge ?? {};
  const options = {
    signers: (given.signers ?? []).map(signer => ({ lattice: fromHex(signer.lattice, 1952), hash: fromHex(signer.hash, 32) })),
    source: { chainId: BigInt(given.source?.chainId ?? -1), vault: String(given.source?.vault ?? '').toLowerCase() },
  };
  for (const key of WHOLE) if (given[key] !== undefined) options[key] = given[key];
  for (const key of BIG) if (given[key] !== undefined) options[key] = BigInt(given[key]);
  return { ...base, ...(json.reserve !== undefined && { reserve: BigInt(json.reserve) }), bridge: makeBridge(options) };
}

export const readConfig = file => JSON.parse(readFileSync(file, 'utf8'));

// A signer's public keys as they go in the settings.
export const signerJson = keys => ({ lattice: toHex(keys.lattice.publicKey), hash: toHex(keys.hash.publicKey) });
