// The coordinator: carries what 6 of 8 signers signed to the other chain, and the watcher that halts the vault.
//   Way in:  a confirmed lock n -> 6 signatures -> an ordinary payment from the payer, with counter base + n. The chain
//            takes each counter once, so lock n can never be paid twice, and locks are paid strictly in order.
//   Way back: the next numbered bridge-outs -> 6 EIP-712 signatures -> propose -> after the hold, execute.
//   Watcher: every unpaid batch in the vault must equal the bridge-outs on Nostra; if not, 2 signers halt it.
import { batchDigest, entriesHash, haltDigest, hexOf, recoverAddress, sendTx } from './evm.js';
import { COIN, signPayment } from './nostra.js';
import { inDigest } from './signer.js';
import { encode, getBatch, vaultState } from './vault.js';
import { sendNextRelease } from './reserve.js';
import { syncCredits } from './credits.js';

const FORM1_SIZE = 13_210;
const FORM2_SIZE = 11_258;
export const RELEASE = 6;
const MAX_WAITING_IN = 6; // payer payments waiting for a block at once

export class Coordinator {
  constructor({ rpc, operator, chainId, vault, token, genesis, nostra, network, payer, signers, vaultReader, scanner, store, params, watchers = [6, 7], remote = false, deposits = null, sweep = null, reserve = null, reserveRule = null, payAlso = [], log = () => {} }) {
    Object.assign(this, { rpc, chainId, vault, token, genesis, nostra, network, payer, signers, vaultReader, scanner, store, params, watchers, remote, deposits, sweep, reserve, reserveRule, payAlso, log });
    if (reserve && !(Number.isInteger(reserve.lock) && reserve.lock >= 0 && Number.isInteger(reserve.block) && reserve.block > 0)) throw new Error('reserveFrom is { lock: the first lock the reserve pays, block: the height its rule starts }');
    Object.defineProperty(this, 'operator', { value: operator, enumerable: false });
    this.state = store.get('coordinator', { inSent: {}, halts: [] });
    this.status = { in: {}, out: {}, watch: {} };
    this.signerAddresses = new Set(signers.map(s => s.address.toLowerCase()));
  }
  save() { this.store.set('coordinator', this.state); }

  // Signatures from the signers, keeping only valid ones by distinct signers, sorted by address (the vault's order).
  // Local signers answer at once; remote ones (lib/remote.js) over the network, all asked together.
  async gather(digest, ask) {
    const got = new Map();
    const refusals = [];
    await Promise.all(this.signers.map(async s => {
      try {
        const sig = await ask(s);
        const who = recoverAddress(digest, sig).toLowerCase();
        if (this.signerAddresses.has(who)) got.set(who, sig);
      } catch (error) { refusals.push(error.message); }
    }));
    const sorted = [...got.entries()].sort(([a], [b]) => (BigInt(a) < BigInt(b) ? -1 : 1)).map(([, sig]) => sig);
    return { sigs: sorted, refusals };
  }

  // ---- way in ----
  async roundIn() {
    const locks = this.vaultReader.locks();
    const acct = await this.nostra.account(this.payer.address);
    const base = this.params.payerNonceBase; // fixed at deploy (deployment.json): never re-read, so a lost state can't pay a lock twice
    if (!Number.isInteger(base)) throw new Error('deployment.json has no payerNonceBase');
    const paidThrough = Number(acct.nonce) - base; // locks below this are paid, in blocks
    let next = Number(acct.nextNonce) - base; // locks below this are sent
    const status = { locks: locks.length, confirmed: locks.filter(l => l.confirmed).length, paidThrough, sentThrough: next, payerBalance: acct.spendable, note: '' };
    // The cut-off (config.reserveFrom, 18 Dec): lock `cutoff` and every later one is paid from the 500M reserve by the
    // chain's bridge rule from block `reserveBlock` on, never by this payer. Fixed and public; the signers' release path uses it.
    const cutoff = this.reserve?.lock;
    if (cutoff !== undefined) {
      const waiting = locks.filter(l => l.number >= cutoff);
      Object.assign(status, { cutoff, reserveBlock: this.reserve.block, reserveLocks: waiting.length, reserveCoins: waiting.reduce((t, l) => t + BigInt(l.nUnits), 0n).toString() });
      if (next > cutoff) { status.note = `the payer has sent lock ${next - 1}, above the cut-off ${cutoff}: STOPPED, check the settings`; this.log(`in: ${status.note}`); this.status.in = status; return; }
    }
    const { height: tip } = await this.nostra.status();
    // Node 1.2.0 (config.reserveRule): from its switch block on the 500M reserve pays the way in, so the payer sends nothing
    // more. Its last paid lock + 1 is where the opening resume starts the reserve (lib/reserve.js, tools/reserve-open*.mjs).
    if (this.reserveRule && tip + 1 >= this.reserveRule.from) {
      status.note = `the payer stopped at block ${this.reserveRule.from}: the reserve pays the way in from lock ${paidThrough}${next > paidThrough ? ` (once the ${next - paidThrough} payment(s) on their way are in blocks)` : ''}`;
      status.payerStopped = true;
      this.status.in = status;
      return;
    }
    while (next < locks.length && (cutoff === undefined || next < cutoff) && locks[next].confirmed && next - paidThrough < MAX_WAITING_IN) {
      if (!acct.keysStored && next > paidThrough) break; // the first payment carries the keys: wait for it
      const lock = locks[next];
      const digest = inDigest({ chainId: this.chainId, vault: this.vault, genesis: this.genesis, number: next, nostraAddress: lock.nostraAddress, nUnits: lock.nUnits });
      const { sigs, refusals } = await this.gather(digest, s => s.signIn(next, lock));
      if (sigs.length < RELEASE) { status.note = `lock ${next}: ${sigs.length} of 8 signed (${refusals[0] ?? ''})`; break; }
      const form1 = !acct.keysStored;
      const fee = (BigInt(form1 ? FORM1_SIZE : FORM2_SIZE) * BigInt(this.network.feePerKB) + 999n) / 1000n;
      const hex = signPayment(this.payer, {
        to: lock.nostraAddress, amount: lock.nUnits, fee, nonce: base + next, expires: tip + 60,
        ...(form1 ? {} : { from: this.payer.address }),
      }, this.network);
      try {
        const { id, via, problems } = await this.nostra.pay(hex);
        if (problems.length) this.log(`in: lock ${next}: before ${via} took it: ${problems.join(' | ')}`);
        this.state.inSent[next] = { id, signers: sigs.length, at: Math.floor(Date.now() / 1000) };
        this.save();
        this.log(`in: lock ${next} -> ${Number(lock.nUnits) / 1e8} coins to ${lock.nostraAddress.slice(0, 12)}…, payment ${id.slice(0, 12)}… via ${via}`);
        next++;
      } catch (error) {
        status.note = `lock ${next}: no node took the payment: ${error.message}`;
        this.log(`in: lock ${next}: ${status.note}`);
        break;
      }
    }
    status.sentThrough = next;
    this.status.in = status;
  }

  // ---- way back ----
  async roundOut() {
    const st = await vaultState(this.rpc, this.vault, this.token);
    const status = { vault: st, readAt: Date.now(), note: '', batches: this.status.out?.batches ?? {} };
    this.status.out = status;
    if (st.paused) { status.note = 'the vault gate is closed'; return; }
    if (st.halted) { status.note = 'the vault is halted: waiting for a 6-key resume'; return; }

    // Pay what is due, in order.
    const now = Math.floor(Date.now() / 1000);
    status.batches = {};
    for (let id = st.batchesPaid; id < st.batchCount; id++) status.batches[id] = await getBatch(this.rpc, this.vault, id);
    for (let id = st.batchesPaid; id < st.batchCount; id++) {
      const batch = status.batches[id];
      if (now < batch.paysAt + 2) { status.note = `batch ${id} pays at ${batch.paysAt}`; break; }
      const entries = this.entriesOf(id, batch);
      if (!entries) { status.note = `batch ${id}: waiting for its entries in the logs`; break; }
      try {
        const r = await sendTx(this.rpc, this.operator, { to: this.vault, data: encode.execute(id, entries) });
        this.log(`out: batch ${id} paid (${entries.length} bridge-outs), tx ${r.transactionHash}`);
      } catch (error) { status.note = `execute ${id}: ${error.message}`; break; }
    }

    // Propose the next bridge-outs.
    const { numbered } = this.scanner.outs();
    const first = st.nextOut;
    if (first >= numbered.length) return;
    // Batches already proposed but not yet in the reader: don't propose twice.
    if (st.batchCount > 0) {
      const last = await getBatch(this.rpc, this.vault, st.batchCount - 1);
      if (last.first + last.count !== first) return;
    }
    const room = st.availableOut; // coin units
    const entries = [];
    let total = 0n;
    for (const out of numbered.slice(first, first + this.params.batchMax)) {
      if (total + out.nUnits > room) break;
      total += out.nUnits;
      entries.push({ to: out.robinhood, nUnits: out.nUnits });
    }
    if (!entries.length) { status.note = `bridge-out ${first} waits: the vault holds ${Number(room) / 1e8} coins' worth`; return; }
    const digest = batchDigest({ chainId: this.chainId, vault: this.vault, genesis: this.genesis, epoch: st.epoch, first, entries });
    const { sigs, refusals } = await this.gather(digest, s => s.signOut({ epoch: st.epoch, first, entries }));
    if (sigs.length < RELEASE) { status.note = `batch from ${first}: ${sigs.length} of 8 signed (${refusals[0] ?? ''})`; return; }
    try {
      const r = await sendTx(this.rpc, this.operator, { to: this.vault, data: encode.propose(first, entries, sigs.slice(0, 8)) });
      this.log(`out: proposed bridge-outs ${first}..${first + entries.length - 1} (${Number(total) / 1e8} coins), tx ${r.transactionHash}`);
    } catch (error) { status.note = `propose ${first}: ${error.message}`; }
  }

  // The entries of batch `id`, from the vault's OutQueued events, checked against its stored hash.
  entriesOf(id, batch) {
    const entries = [];
    for (let n = batch.first; n < batch.first + batch.count; n++) {
      const q = this.vaultReader.outs().get(n);
      if (!q || q.batchId !== id) return null;
      entries.push({ to: q.to, nUnits: q.nUnits });
    }
    return hexOf(entriesHash(entries)) === batch.entriesHash ? entries : null;
  }

  // ---- watcher ----
  // Every unpaid batch must hold exactly the next bridge-outs from Nostra. A batch that names a bridge-out this
  // reader doesn't have (deep enough), or a different address or amount, is halted with 2 signers' keys.
  async roundWatch() {
    // The state roundOut read seconds ago, in the same round, unless it is missing or older than 10 s: one read fewer.
    const recent = this.status.out?.vault && Date.now() - (this.status.out.readAt ?? 0) < 10_000;
    const st = recent ? this.status.out.vault : await vaultState(this.rpc, this.vault, this.token);
    const status = { checked: 0, ok: true, note: '' };
    this.status.watch = status;
    if (st.halted) { status.note = 'halted'; return; }
    const { numbered } = this.scanner.outs();
    const fresh = Date.now() - (this.scanner.syncedAt ?? 0) < 5 * 60_000;
    for (let id = st.batchesPaid; id < st.batchCount; id++) {
      const batch = await getBatch(this.rpc, this.vault, id);
      const expected = numbered.slice(batch.first, batch.first + batch.count).map(o => ({ to: o.robinhood, nUnits: o.nUnits }));
      status.checked++;
      if (expected.length === batch.count && hexOf(entriesHash(expected)) === batch.entriesHash) continue;
      if (expected.length < batch.count && !fresh) { status.note = `batch ${id}: Nostra reader not fresh, not judged`; continue; }
      status.ok = false;
      if (this.remote) { status.note = `batch ${id} does not match the bridge-outs on Nostra: the signer services halt it`; this.log(`watch: ${status.note}`); return; }
      status.note = `batch ${id} does not match the bridge-outs on Nostra: halting`;
      const digest = haltDigest({ chainId: this.chainId, vault: this.vault, epoch: st.epoch });
      const sigs = (await this.gather(digest, s => (this.watchers.includes(s.index) ? s.signHalt(st.epoch) : (() => { throw new Error('not a watcher'); })()))).sigs;
      try {
        const r = await sendTx(this.rpc, this.operator, { to: this.vault, data: encode.halt(sigs) });
        this.state.halts.push({ batch: id, epoch: st.epoch, tx: r.transactionHash, at: Math.floor(Date.now() / 1000) });
        this.save();
        this.log(`watch: HALTED the vault over batch ${id}, tx ${r.transactionHash}`);
      } catch (error) { this.log(`watch: halt failed: ${error.message}`); }
      return;
    }
  }

  // ---- the reserve (node 1.2.0, config.reserveRule): the next final locks, 6 post-quantum parts, sent to the nodes ----
  async roundReserve() {
    if (!this.reserveRule?.read) return;
    this.state.reserve ??= {};
    try {
      this.status.reserve = await sendNextRelease({ read: this.reserveRule.read, vaultReader: this.vaultReader, signers: this.signers, nodes: [this.nostra, ...this.payAlso], state: this.state.reserve, maxBatch: this.reserveRule.maxBatch ?? 64, log: this.log });
    } catch (error) {
      if (!/is it node 1\.2\.0/.test(error.message)) throw error;
      this.status.reserve = { active: false, from: this.reserveRule.from, note: 'this node still runs 1.1.0: the reserve starts with node 1.2.0' };
      return;
    }
    this.save();
  }

  // ---- credits: what each Nostra address got from the bridge, payer and reserve (lib/credits.js), for GET /credits ----
  async roundCredits() {
    this.state.credits ??= {};
    const changed = await syncCredits({ nostra: this.nostra, credits: this.state.credits, reserve: this.status.reserve, inSent: this.state.inSent, paidThrough: this.status.in?.paidThrough, log: this.log });
    if (changed) this.save();
  }

  // ---- the refill: coins of PAID bridge-outs back into the payer (config.sweep; off when it is missing) ----
  // A bridge-out's coins stay in its deposit address. Once the vault's payout for it is FINAL on Robinhood Chain (and names
  // the same address and amount), those coins are free, and the sweep moves them to the payer: the way in can then pay
  // 2 $NOSTRA for each. Coins of refused bridge-outs, of ones not 60 deep yet and of ones not paid yet never move.
  // How much may leave a deposit address: the SMALLER of two counts, both read from the chains, none from this process's
  // memory (so a lost state folder can't sweep twice):
  //   by what is paid:  its paid bridge-outs − everything it ever sent (amounts, plus the form-1 fee for each payment)
  //   by its balance:   its balance − every payment into it that isn't paid (refused, waiting, not paid yet)
  // The payer never goes above `cap` coins (sweeps still on their way counted): above it the coins stay where they are.
  // One payment at a time per deposit address; at most `perRound` sweeps a round (each costs a few seconds of signing).
  async roundSweep() {
    const cfg = this.sweep;
    if (!cfg || !this.deposits) return;
    const cap = BigInt(cfg.cap) * COIN;
    const least = BigInt(cfg.min ?? 1) * COIN;
    const perRound = cfg.perRound ?? 1;
    const sweeps = (this.state.sweeps ??= []);
    const fee = size => (BigInt(size) * BigInt(this.network.feePerKB) + 999n) / 1000n;
    const [fee1, fee2] = [fee(FORM1_SIZE), fee(FORM2_SIZE)];
    const status = { cap: cfg.cap, min: cfg.min ?? 1, perRound, inFlight: '0', swept: '0', count: 0, aboveCap: '0', later: '0', note: '', last: null };
    this.status.sweep = status;
    const { height: tip } = await this.nostra.status();

    // Sweeps on their way: in a block once the deposit address's counter passed theirs; dropped once expired unmined.
    for (const s of sweeps.filter(x => !x.done)) {
      const a = await this.nostra.account(s.deposit);
      if (BigInt(a.nonce) > BigInt(s.nonce)) s.done = 'in a block';
      else if (tip > s.expires && BigInt(a.nextNonce) <= BigInt(s.nonce)) { s.done = 'expired'; this.log(`sweep: payment ${s.id.slice(0, 12)}… from ${s.deposit.slice(0, 12)}… expired unmined`); }
    }
    this.save();
    const live = sweeps.filter(s => s.done !== 'expired');
    const inFlight = sweeps.filter(s => !s.done).reduce((t, s) => t + BigInt(s.amount), 0n);
    status.inFlight = inFlight.toString();
    status.swept = live.filter(s => s.done).reduce((t, s) => t + BigInt(s.amount), 0n).toString();
    status.count = live.filter(s => s.done).length;
    status.last = sweeps.at(-1) ?? null;

    // Per deposit address: the coins of paid bridge-outs and of everything else that came in.
    const queued = this.vaultReader.outs();
    const final = this.vaultReader.confirmed;
    const { numbered, refused, waiting } = this.scanner.outs();
    const per = new Map();
    const of = p => { if (!per.has(p.deposit)) per.set(p.deposit, { deposit: p.deposit, robinhood: p.robinhood, paid: 0n, unpaid: 0n, numbers: [] }); return per.get(p.deposit); };
    for (const p of numbered) {
      const q = queued.get(p.number);
      const e = of(p);
      if (q?.paidTx && q.paidBlock <= final && q.to.toLowerCase() === p.robinhood && BigInt(q.nUnits) === BigInt(p.nUnits)) { e.paid += BigInt(p.amount); e.numbers.push(p.number); }
      else e.unpaid += BigInt(p.amount);
    }
    for (const p of [...refused, ...waiting]) of(p).unpaid += BigInt(p.amount);
    const sweptFrom = d => live.filter(s => s.deposit === d).reduce((t, s) => t + BigInt(s.amount) + BigInt(s.fee), 0n);
    const candidates = [...per.values()]
      .filter(e => e.paid - sweptFrom(e.deposit) >= least + fee1 && !sweeps.some(s => !s.done && s.deposit === e.deposit))
      .sort((a, b) => (b.paid - sweptFrom(b.deposit) > a.paid - sweptFrom(a.deposit) ? 1 : -1));
    if (!candidates.length) return;

    const payerAcct = await this.nostra.account(this.payer.address);
    let projected = BigInt(payerAcct.spendable) + inFlight;
    let sent = 0;
    let aboveCap = 0n;
    let later = 0n;
    for (const e of candidates) {
      const a = await this.nostra.account(e.deposit);
      if (a.nextNonce !== a.nonce) continue; // a payment from it is still waiting for a block
      const form1 = !a.keysStored;
      const byPaid = e.paid - BigInt(a.sent) - BigInt(a.nonce) * fee1;
      const byBalance = BigInt(a.spendable) - e.unpaid;
      const free = (byPaid < byBalance ? byPaid : byBalance) - (form1 ? fee1 : fee2);
      if (free < least) continue;
      if (sent >= perRound) { later += free; continue; }
      const room = cap - projected;
      if (room < least) { aboveCap += free; continue; }
      const amount = free < room ? free : room;
      aboveCap += free - amount;
      const keys = this.deposits.keysFor(e.robinhood);
      if (keys.address !== e.deposit) throw new Error(`sweep: the deposit seed doesn't give ${e.deposit}`);
      const payFee = form1 ? fee1 : fee2;
      const hex = signPayment(keys, {
        to: this.payer.address, amount, fee: payFee, nonce: Number(a.nonce), expires: tip + 60,
        ...(form1 ? {} : { from: e.deposit }),
      }, this.network);
      let paid;
      try { paid = await this.nostra.pay(hex); } catch (error) { status.note = `sweep from ${e.deposit.slice(0, 12)}…: no node took it: ${error.message}`; this.log(status.note); break; }
      const record = {
        deposit: e.deposit, robinhood: e.robinhood, bridgeOuts: e.numbers, amount: amount.toString(), fee: payFee.toString(), nonce: Number(a.nonce),
        expires: tip + 60, id: paid.id, at: Math.floor(Date.now() / 1000), height: tip, payerBefore: payerAcct.spendable, cap: cfg.cap,
      };
      sweeps.push(record);
      this.save();
      projected += amount;
      sent++;
      status.last = record;
      this.log(`sweep: ${coins(amount)} coins from deposit ${e.deposit.slice(0, 12)}… (the address's paid bridge-outs: ${e.numbers.join(', ')}) to the payer, fee ${coins(payFee)}, payment ${paid.id.slice(0, 12)}… via ${paid.via}; payer ${coins(payerAcct.spendable)} + on the way ${coins(projected - BigInt(payerAcct.spendable))}, cap ${cfg.cap}${paid.problems.length ? ` (before: ${paid.problems.join(' | ')})` : ''}`);
    }
    status.inFlight = (projected - BigInt(payerAcct.spendable)).toString();
    status.aboveCap = aboveCap.toString();
    status.later = later.toString();
    if (aboveCap > 0n && !status.note) status.note = `the payer is at its cap of ${cfg.cap} coins: ${coins(aboveCap)} coins stay in deposit addresses`;
  }
}

export const coins = units => (Number(BigInt(units)) / Number(COIN)).toString();
