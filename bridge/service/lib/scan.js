// The way back on the Nostra testnet: deposit addresses, and the scan that turns payments into them into numbered
// bridge-outs.
//
// A Nostra payment has no memo, so each Robinhood address gets its own deposit address (keys from the deposit seed and
// that address, lib/nostra.js depositEntropy). A payment into it is a bridge-out to that Robinhood address. Only the
// holders of the deposit seed can make or check the mapping, and nobody else can spend from a deposit address, so a
// coin can't be moved between deposit addresses to be counted twice.
// But whoever holds the seed CAN: send the same coins round, and every pass is a new bridge-out that every signer sees as real (found and
// proven on local chains 21 Dec 2026, the coordinator's server alone could empty the vault). So with params.watch the scanner also
// notes every coin that leaves a deposit address for anything but the bridge's own sweep, or leaves the payout account at all, in
// `reused`: the signer services then sign no way back and halt what waits (lib/remote.js). Only the holder of those keys can cause it.
//
// Numbering: every payment into a registered deposit address, at least `depth` blocks deep, in chain order (height,
// then place in the block), that is within the limits, gets the next number 0, 1, 2 ... The payout is the amount
// minus the fee, in coin units; the vault pays 2 $NOSTRA per coin.
import { makeProof, proofValid } from './depositproof.js';
import { COIN, depositEntropy, isNostraAddress, nostraKeys } from './nostra.js';

export class Deposits {
  // bridge: { chainId, vault, genesis } and proofs: a store of its own (one small file an address): then every address gets a proof that this
  // process holds its keys (lib/depositproof.js), for the signer servers. Without them (tests of other things) there are none.
  constructor({ seed, store, name = 'deposits', bridge = null, proofs = null }) {
    Object.assign(this, { bridge, proofs });
    this.proved = new Set(); // addresses whose proof is stored and was checked by this process
    this.cant = new Set(); // addresses these keys can't prove
    this.seed = seed;
    this.store = store;
    this.name = name;
    this.list = store?.get(name, []) ?? []; // [{ robinhood, deposit, at }], append only
    this.byDeposit = new Map(this.list.map(d => [d.deposit, d.robinhood]));
    this.byRobinhood = new Map(this.list.map(d => [d.robinhood, d.deposit]));
  }
  derive(robinhood) {
    return this.keysFor(robinhood).address;
  }
  // The deposit address's keys (the coordinator signs the sweep with them: lib/coordinator.js roundSweep).
  keysFor(robinhood) {
    return nostraKeys(depositEntropy(this.seed, robinhood.toLowerCase()));
  }
  // The deposit address for a Robinhood address, registered on first ask.
  forRobinhood(robinhood) {
    const rh = robinhood.toLowerCase();
    if (this.byRobinhood.has(rh)) return this.byRobinhood.get(rh);
    const keys = this.keysFor(rh), deposit = keys.address;
    if (this.bridge) this._prove(keys, rh); // stored before the address is listed: a signer never sees a new one without it
    this.list.push({ robinhood: rh, deposit, at: Math.floor(Date.now() / 1000) });
    this.byDeposit.set(deposit, rh);
    this.byRobinhood.set(rh, deposit);
    this.store?.set(this.name, this.list);
    return deposit;
  }
  _prove(keys, robinhood) {
    this.proofs.set(keys.address, makeProof(keys, this.bridge, { deposit: keys.address, robinhood }));
    this.proved.add(keys.address);
  }
  // The proof of a listed address, or undefined when there is none (yet). A stored one is checked once by each process.
  proofOf(deposit) {
    const robinhood = this.byDeposit.get(deposit);
    if (!this.bridge || robinhood === undefined) return undefined;
    let proof;
    try { proof = this.proofs.get(deposit); } catch { proof = undefined; } // a damaged file
    if (!proof) { this.proved.delete(deposit); return undefined; } // proveMissing makes it again
    if (!this.proved.has(deposit)) { if (!proofValid(proof, this.bridge, { deposit, robinhood })) return undefined; this.proved.add(deposit); }
    return proof;
  }
  // Addresses from before deposit proofs, or whose proof file is gone or damaged, the newest first: at most `make` new proofs a call (each takes
  // this process a second or more on the server: making the keys again), and `check` stored ones looked at. Returns { made, left, cant }.
  proveMissing({ make = 2, check = 40 } = {}) {
    let made = 0, checked = 0;
    if (this.bridge) for (let i = this.list.length - 1; i >= 0 && made < make && checked < check; i--) {
      const { deposit, robinhood } = this.list[i];
      if (this.proved.has(deposit) || this.cant.has(deposit)) continue;
      checked++;
      if (this.proofOf(deposit)) continue;
      const keys = this.keysFor(robinhood);
      made++;
      if (keys.address === deposit) this._prove(keys, robinhood); else this.cant.add(deposit);
    }
    return { made, left: this.bridge ? Math.max(0, this.list.length - this.proved.size - this.cant.size) : 0, cant: this.cant.size };
  }
  // Checks every entry of another party's list against the seed (a signer checks the coordinator's list this way).
  adopt(list) {
    for (const d of list) {
      if (this.byRobinhood.get(d.robinhood) === d.deposit) continue;
      if (this.derive(d.robinhood) !== d.deposit) throw new Error(`deposit ${d.deposit} is not ${d.robinhood}'s`);
      this.list.push(d);
      this.byDeposit.set(d.deposit, d.robinhood);
      this.byRobinhood.set(d.robinhood, d.deposit);
    }
    this.store?.set(this.name, this.list);
  }
  robinhoodOf(deposit) { return this.byDeposit.get(deposit); }
}

// A sweep moves 1 coin or more and pays about 0.013 coins: with a fee above 0.03, or many of next to nothing, the coins would leave as fees.
const isSweep = (p, payer) => p.kind === 'payment' && p.to === payer && BigInt(p.amount) >= COIN && BigInt(p.fee) <= 3n * COIN / 100n;

export class NostraScanner {
  // params: { depth, fromHeight, feeCoins, minCoins, maxCoins, watch: { payer, payerUntil, known } or nothing }
  // watch: the payout account, the last block in which it may pay (the reserve pays the way in since), and the ids of payments the team
  // made itself and checked, which don't count.
  // needsList (the signer services): the deposit list comes from another server. A block is only kept for good once the whole list was read
  // AFTER the block was there (`listedTo`, set by lib/remote.js): an address this server hasn't heard of yet could be paid in it, and its
  // payment would be missing for good, with every later number wrong. Until then the kept line waits; the coins are
  // watched all the same, and each waiting block is read once more only.
  constructor({ api, deposits, params, store, name = 'nostra-scan', needsList = false }) {
    Object.assign(this, { api, deposits, params, store, name });
    const saved = store?.get(name);
    this.height = saved?.height ?? params.fromHeight - 1; // last height kept for good
    this.kept = saved?.kept ?? []; // deposit payments at most `height`, at least `depth` deep when kept
    this.recent = [];
    this.tip = this.height;
    this.cache = new Map(); // height -> { id, payments } for blocks still above the kept line
    this.known = new Set(params.watch?.known ?? []);
    this.reused = (saved?.reused ?? []).filter(r => !this.known.has(r.id)); // [{ id, height, from, to, amount, fee, why }]: kept for good
    this.tipTime = null; // the newest block's time
    this.listedTo = needsList ? this.height : Infinity;
    this.passed = []; // deposit payments in blocks that are deep enough but wait for the list
    this.passedTo = this.height;
    this.toLook = new Set(); // addresses accepted while blocks wait, still to be looked for in them (lookAgain)
  }
  // Blocks that are deep enough wait for the deposit list: this server can't tell what the next bridge-outs are.
  get held() { return this.tip - this.params.depth + 1 > this.height; }
  // A block this near the top when the list was read could still be replaced by one that pays a newer address.
  _keepTo(tip) { return Math.min(tip - this.params.depth + 1, this.listedTo - Math.floor(this.params.depth / 6)); // a block at this height has `depth` confirmations
  }
  _save() { this.store?.set(this.name, { height: this.height, kept: this.kept, ...(this.reused.length && { reused: this.reused }) }); }
  // A signed payment out of an address nobody but the bridge can sign for: it counts in a block of any depth, and stays noted.
  _watch(block) {
    const w = this.params.watch;
    if (!w) return;
    for (const p of block.payments) {
      if (p.from === undefined || p.from === null) continue;
      let why = null;
      if (p.from === w.payer) { if (block.height > w.payerUntil) why = 'left the payout account, which pays nothing any more'; }
      else if (this.deposits.robinhoodOf(p.from) !== undefined && !isSweep(p, w.payer)) why = 'left a deposit address for something else than the bridge\'s own sweep';
      if (why === null || this.known.has(p.id) || this.reused.some(r => r.id === p.id)) continue;
      this.reused.push({ id: p.id, height: block.height, from: p.from, to: p.to, amount: p.amount, fee: p.fee, why });
      this._save();
    }
  }
  // An address accepted while the kept line waits (for another one): its payments in the blocks that wait were read before it was known. Only
  // the blocks the node names for it are read again (its newest 50 payments), not all that wait.
  async lookAgain(address) {
    if (this.passedTo <= this.height) return;
    const { payments } = await this.api.account(address);
    for (const h of new Set(payments.map(p => p.height).filter(h => h !== null && h > this.height && h <= this.passedTo))) {
      const block = await this.api.block(h);
      this._watch(block);
      this.passed = [...this.passed.filter(p => p.height !== h), ...this._deposits(block)];
    }
    this.passed.sort((a, b) => a.height - b.height || a.place - b.place);
  }
  _deposits(block) {
    const out = [];
    block.payments.forEach((p, place) => {
      if (p.kind !== 'payment' || !isNostraAddress(p.to)) return;
      const robinhood = this.deposits.robinhoodOf(p.to);
      if (robinhood) out.push({ id: p.id, from: p.from, deposit: p.to, robinhood, amount: p.amount, height: block.height, place, blockId: block.id });
    });
    return out;
  }
  async sync() {
    const { height: tip } = await this.api.status();
    const finalTo = this._keepTo(tip);
    for (let h = this.height + 1; h <= finalTo; h++) {
      const block = await this.api.block(h);
      this._watch(block);
      this.kept.push(...this._deposits(block));
      this.height = h;
      if ((h & 63) === 0 || h === finalTo) this._save();
    }
    this.passed = this.passed.filter(p => p.height > this.height);
    this.passedTo = Math.max(this.passedTo, this.height);
    for (let h = this.passedTo + 1; h < tip - this.params.depth - 5; h++) {
      const block = await this.api.block(h);
      this._watch(block);
      this.passed.push(...this._deposits(block));
      this.passedTo = h;
    }
    // Newer blocks are read again each round (cached by id), for the page only: they're never numbered.
    const recent = [];
    // Every block above the kept line (there are depth - 1 of them), so a bridge-out shows the whole way to its number (18 Dec:
    // with a fixed 30 here, a mainnet bridge-out (depth 60) vanished from the page between 31 and 60 blocks).
    for (let h = Math.max(this.passedTo + 1, tip - this.params.depth - 5); h <= tip; h++) {
      const block = await this.api.block(h);
      this._watch(block);
      recent.push(...this._deposits(block));
      if (h === tip) this.tipTime = Number(block.time);
    }
    this.recent = recent;
    this.tip = tip;
    this.syncedAt = Date.now();
  }
  // The numbered bridge-outs (deep enough, within the limits) and the refused ones, in chain order. `near`: the numbered ones plus those
  // in newer blocks, as they would be numbered.
  outs() {
    const { numbered, refused } = this._number(this.kept);
    return { numbered, refused, near: this._number([...this.kept, ...this.passed, ...this.recent]).numbered, waiting: [...this.passed, ...this.recent].map(p => ({ ...p, confirmations: this.tip - p.height + 1 })) };
  }
  _number(payments) {
    const { feeCoins, minCoins, maxCoins } = this.params;
    const numbered = [];
    const refused = [];
    for (const p of payments) {
      const amount = BigInt(p.amount);
      const payout = amount - BigInt(feeCoins) * COIN;
      if (amount < BigInt(minCoins + feeCoins) * COIN) refused.push({ ...p, reason: `below ${minCoins + feeCoins} coins (${minCoins} + the ${feeCoins}-coin fee)` });
      else if (payout > BigInt(maxCoins) * COIN) refused.push({ ...p, reason: `above ${maxCoins} coins after the fee` });
      else numbered.push({ ...p, number: numbered.length, nUnits: payout });
    }
    return { numbered, refused };
  }
}
