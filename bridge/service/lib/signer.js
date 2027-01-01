// One bridge signer. It signs only what its own readers show: a lock it sees confirmed (way in), a batch whose
// entries are exactly the next numbered bridge-outs (way back). On the testnet the 8 signers run in one process and
// share the readers; on mainnet each runs on its own machine with its own node and RPCs.
import { addrWord, b32Word, batchDigest, evmAddress, haltDigest, keccak, keccakHex, resumeDigest, signDigest, word } from './evm.js';
import { UNIT } from './vault.js';

const IN_TYPE = keccakHex('NostraTestnetBridgeIn(uint256 chainId,address vault,bytes32 genesis,uint256 number,bytes32 nostraAddress,uint256 nUnits)');
export const inDigest = ({ chainId, vault, genesis, number, nostraAddress, nUnits }) =>
  keccak(Buffer.from(IN_TYPE.slice(2) + word(chainId) + addrWord(vault) + b32Word(genesis) + word(number) + b32Word(nostraAddress) + word(nUnits), 'hex'));

export class Signer {
  constructor({ index, secret, chainId, vault, genesis, vaultReader, scanner }) {
    Object.assign(this, { index, chainId, vault, genesis, vaultReader, scanner });
    this.address = evmAddress(secret);
    Object.defineProperty(this, 'secret', { value: Uint8Array.from(secret), enumerable: false });
    this.lastSigned = null;
  }
  _sign(digest, what) {
    this.lastSigned = { what, at: Math.floor(Date.now() / 1000) };
    return signDigest(digest, this.secret);
  }

  // Way in: lock `number`, as the coordinator claims it. Refuses unless this signer's reader shows the same lock,
  // confirmed, for the right asset and a whole number of coin units.
  signIn(number, claim) {
    const lock = this.vaultReader.locks()[number];
    if (!lock || !lock.confirmed) throw new Error(`signer ${this.index}: lock ${number} is not confirmed here`);
    if (lock.nostraAddress !== claim.nostraAddress || lock.nUnits !== BigInt(claim.nUnits)) throw new Error(`signer ${this.index}: lock ${number} differs`);
    if (lock.assetId !== 0 || lock.amount !== lock.nUnits * UNIT) throw new Error(`signer ${this.index}: lock ${number} is malformed`);
    return this._sign(inDigest({ chainId: this.chainId, vault: this.vault, genesis: this.genesis, number, nostraAddress: lock.nostraAddress, nUnits: lock.nUnits }), `in ${number}`);
  }

  // Way back: the batch `first`, `entries` in `epoch`. Every entry must be the numbered bridge-out of the same
  // number, deep enough, with the same Robinhood address and payout.
  signOut({ epoch, first, entries }) {
    const { numbered } = this.scanner.outs();
    entries.forEach((e, i) => {
      const out = numbered[first + i];
      if (!out) throw new Error(`signer ${this.index}: bridge-out ${first + i} is not final here`);
      if (out.robinhood !== e.to.toLowerCase() || out.nUnits !== BigInt(e.nUnits)) throw new Error(`signer ${this.index}: bridge-out ${first + i} differs`);
    });
    return this._sign(batchDigest({ chainId: this.chainId, vault: this.vault, genesis: this.genesis, epoch, first, entries }), `out ${first}+${entries.length}`);
  }

  signHalt(epoch) { return this._sign(haltDigest({ chainId: this.chainId, vault: this.vault, epoch }), `halt ${epoch}`); }
  signResume(epoch, voidFromBatch) { return this._sign(resumeDigest({ chainId: this.chainId, vault: this.vault, epoch, voidFromBatch }), `resume ${epoch} ${voidFromBatch}`); }
}
