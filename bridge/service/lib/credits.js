// What the bridge paid to each Nostra address, for "Received from the bridge" rows (GET /credits, GET /credits/<address>).
// From node 1.2.0 on, the 500M reserve pays the way in by the chain's own rule: a credit, not a payment. It has no payment id
// and is in no address's payment list; only the balance rises. So the bridge service keeps its own record, in its state:
//   reserve: every lock the node's public bridge log (/api/bridge/releases) marks paid, with the batch that paid it, in the
//            block the rule paid it (paidBlock: the rule's own pauses and resumes replayed).
//   payer:   every lock the payer paid before the switch: its payment, as the node reports it (block and time).
// A record is written once and never changes: a paid lock stays paid (no reorg reaches 30 blocks deep).

// The block a batch released at height `at` was paid in, or null while it still waits, replaying the rule (chain bridge.js):
// startBlock pays a batch at the start of block at + wait unless the rule is paused then; a pause or resume in a block counts after
// that block's payments; a resume restarts the wait of every batch it keeps (at = the resume's block). A batch is released only
// while the rule is open. `controls`: [{ height, action: 'pause' | 'resume' }], oldest first, as the node lists them.
export function paidBlock(at, wait, controls) {
  let paused = false;
  for (const c of controls) {
    if (c.height < at) continue;
    if (!paused && at + wait <= c.height) return at + wait;
    if (c.action === 'pause') paused = true;
    else { paused = false; at = c.height; }
  }
  return paused ? null : at + wait;
}

const MAX_PAYER_READS = 10; // payments looked up a round (only the locks before the switch: a few, once)

// Brings `credits` (kept in the coordinator's state) up to date. `reserve`: the coordinator's reserve status (credited);
// `inSent`: the payer's payment ids by lock; `paidThrough`: locks below it are paid by the payer (status.in). Returns true when
// something new was written.
export async function syncCredits({ nostra, credits, reserve, inSent, paidThrough, log = () => {} }) {
  credits.payer ??= {};
  credits.reserve ??= {};
  let changed = false;

  // The payer's payments (locks paid before the switch), by their payment ids.
  let reads = 0;
  for (let n = 0; n < (Number.isInteger(paidThrough) ? paidThrough : 0) && reads < MAX_PAYER_READS; n++) {
    const id = inSent?.[n]?.id;
    if (!id || credits.payer[n]) continue;
    reads++;
    const p = await nostra.payment(id);
    if (!(Number.isInteger(p?.height) && p.height > 0)) continue; // not in a block (yet)
    credits.payer[n] = { lock: n, to: p.to, nUnits: String(p.amount), paidBy: 'payer', paidAtBlock: p.height, paidAtTime: p.time ?? null, paymentId: id };
    changed = true;
  }

  // The reserve: read the node's bridge log only when it credited locks this record doesn't have yet.
  const credited = Number(reserve?.credited);
  const through = credits.reserveThrough ?? 0;
  if (reserve?.active && Number.isInteger(credited) && credited > through) {
    const [rel, view] = await Promise.all([nostra.releases(BigInt(through)), nostra.bridge()]);
    const wait = Number(view.wait);
    if (!(wait > 0)) throw new Error('credits: the node gave no wait');
    const controls = (rel.controls ?? []).map(c => ({ height: Number(c.height), action: c.action }));
    const times = new Map();
    const timeOf = async h => { if (!times.has(h)) times.set(h, (await nostra.block(h))?.time ?? null); return times.get(h); };
    const upTo = Number(rel.credited);
    let complete = true;
    for (const batch of rel.batches ?? []) {
      for (const e of batch.entries ?? []) {
        const lock = Number(e.lock);
        if (e.status !== 'paid' || lock < through || credits.reserve[lock]) continue;
        const at = paidBlock(Number(batch.height), wait, controls);
        if (at === null) { complete = false; continue; }
        credits.reserve[lock] = {
          lock, to: e.to, nUnits: String(e.amount), paidBy: 'reserve', paidAtBlock: at, paidAtTime: await timeOf(at),
          releaseId: batch.id, releasedAtBlock: Number(batch.height),
        };
        changed = true;
      }
    }
    // Every lock below the node's `credited` has a record now, but those below the reserve's first lock: the payer paid them.
    // The reserve starts where the opening (the first resume) set it: its voidFrom, never below the rule's firstLock.
    const opening = (rel.controls ?? []).find(c => c.action === 'resume');
    const first = Math.max(Number(view.firstLock ?? 0), opening ? Number(opening.voidFrom) : 0);
    for (let n = Math.max(through, first); n < upTo; n++) if (!credits.reserve[n]) complete = false;
    if (complete && upTo > through) { credits.reserveThrough = upTo; changed = true; }
    else if (!complete) log(`credits: the node's log has no paid batch for every lock below ${upTo} yet: read again next round`);
  }
  return changed;
}

// Every record, newest lock first (a lock is in one list only: the payer's before the switch, the reserve's after).
export const creditList = credits => [...Object.values(credits?.reserve ?? {}), ...Object.values(credits?.payer ?? {})].sort((a, b) => b.lock - a.lock);
