// How a signer server judges the vault's unpaid batches (the way back). 21 Dec 2026.
//
// Before this, a batch that named a bridge-out this server hadn't numbered YET was halted at once, also when this server's own node was just
// behind: the vault then stood still until 6 keys resumed it. Now:
//   right    its bridge-outs are exactly the next ones on this node                                     -> nothing
//   false    one it names differs from what this node has, deep enough                                  -> HALT at once
//   near     they are all in this node's blocks, only not deep enough yet                               -> nothing
//   missing  this node doesn't have them. For 10 minutes: wait. Then, if this node is up to date, they don't exist -> HALT. If this node is
//            behind, or it couldn't read the deposit list for an hour (lib/scan.js `held`), it can't tell: it raises the alarm and waits
//            for 45 minutes of the vault's hour (time to repair it). If only the list is missing it then halts: the coordinator's server decides what that
//            says, so nothing may pass for it. If the node is still behind, it lets batches pass up to BLIND_COINS in all, and halts anything
//            beyond: a thief with 6 stolen keys who also found this node stuck gets at most that.
import { entriesHash, hexOf } from './evm.js';
import { UNIT } from './vault.js';

export const BLIND_COINS = 10_000; // coins (20,000 $NOSTRA), all batches together, while this server's node is behind
export const CURRENT_S = 20 * 60; // this node is up to date when its newest block is at most this old

const entryOf = o => ({ to: o.robinhood, nUnits: o.nUnits });
const same = (list, batch) => list.length === batch.count && hexOf(entriesHash(list)) === batch.entriesHash;

// `numbered`: the bridge-outs deep enough on this node; `near`: the same plus those in newer blocks, as they would be numbered.
// `entries`: what the batch names (the vault's OutQueued events, checked against its hash), or null when not read yet.
export function judge({ batch, entries = null, numbered, near }) {
  const have = numbered.slice(batch.first, batch.first + batch.count).map(entryOf);
  if (have.length === batch.count) return same(have, batch) ? 'right' : 'false';
  if (entries && have.some((h, i) => h.to.toLowerCase() !== entries[i].to.toLowerCase() || BigInt(h.nUnits) !== BigInt(entries[i].nUnits))) return 'false';
  return same(near.slice(batch.first, batch.first + batch.count).map(entryOf), batch) ? 'near' : 'missing';
}

// What a node that is behind has let pass, by batch: together never more than `maxCoins`.
export class Blind {
  // Kept in `store` over a restart : else every restart would give a fresh allowance.
  constructor({ maxCoins = BLIND_COINS, store = null, name = 'let-pass' } = {}) {
    Object.assign(this, { max: BigInt(maxCoins) * 100_000_000n, store, name });
    this.let = new Map((store?.get(name, []) ?? []).map(([id, units]) => [id, BigInt(units)]));
  }
  _save() { this.store?.set(this.name, [...this.let].map(([id, units]) => [id, String(units)])); }
  total() { return [...this.let.values()].reduce((a, b) => a + b, 0n); }
  take(id, units) {
    const had = this.let.get(id) ?? 0n;
    if (had === units) return true;
    if (this.total() - had + units > this.max) return false; // (another sum under the same number: the first was voided by a resume)
    this.let.set(id, units);
    this._save();
    return true;
  }
  done(id) { if (this.let.delete(id)) this._save(); }
}

// { act: 'ok' | 'wait' | 'let' | 'halt', why }. `now` in seconds; `current`: this server can tell: its node is up to date and it has the whole
// deposit list (lib/scan.js `held`); `behind`: what to say when it can't. `settling`: it has been unable to tell for a few minutes only, as
// after a restart: one failed question must not halt a true batch, so it asks on until 2 minutes before the batch pays.
export function decide({ verdict, batch, hold, now, current, blind, behind = 'THIS SERVER\'S NODE IS BEHIND', repair = 'the node', settling = false }) {
  if (verdict === 'right' || verdict === 'near') return { act: 'ok', why: verdict };
  if (verdict === 'false') return { act: 'halt', why: 'it differs from the bridge-outs on this node' };
  const left = batch.paysAt - now;
  if (hold - left < Math.min(600, hold / 6)) return { act: 'wait', why: 'its bridge-outs are not on this node yet' };
  if (current) return { act: 'halt', why: 'its bridge-outs are not on this node, which is up to date' };
  if (left > hold / 4) return { act: 'wait', why: `ALARM: ${behind} and can't check it: repair ${repair} within ${Math.round((left - hold / 4) / 60)} minutes` };
  if (settling && left > hold / 30) return { act: 'wait', why: `ALARM: ${behind} and can't check it yet: asking again` };
  if (blind.take(batch.id, BigInt(batch.total) / UNIT)) return { act: 'let', why: `ALARM: ${behind.replace(' IS ', ' IS STILL ')}: let pass unchecked (up to ${blind.max / 100_000_000n} coins in all)` };
  return { act: 'halt', why: 'this server can\'t check it, and it is more than may pass unchecked' };
}
