// The two brakes across servers: the reserve's pause and the vault's halt each take 2 signers. A server holding 2 keys
// brakes alone; with one key per server nobody can, so the signer services put their parts together.
//
//   - A server signs a pause or halt part ONLY when its own watcher sees a mismatch on its own nodes. No request makes it sign:
//     GET /brake shows the part it already made, for as long as its mismatch stands, and takes nothing in.
//   - A server that sees a mismatch itself asks its peers' /brake, and sends the pause or halt once it has 2 good parts. So one
//     stolen key brakes nothing by itself, and a server that sees nothing wrong never passes on what others show.
//   - The peers ask each other directly, not through the coordinator, which could just not pass a part on.
//   - What a peer shows is checked like anything from outside: each part against its signer's public key, for this very control or
//     epoch. A peer that lies, hangs or never stops sending costs at most `timeoutMs`, and can't hide an honest one.
//   - In quiet times every service asks its peers now and then (checkPeers) and /health says which answer: a closed port shows up
//     before the day the brake is needed.
import { recoverAddress } from './evm.js';
import { getJson } from './getjson.js';
import { signaturesValid } from './rule/bridge.js';
import { fromHex, toHex } from './rule/bytes.js';

const MAX_ANSWER = 250_000; // bytes: 8 pause parts are about 180,000
const MAX_PARTS = 8;
const CHECK_MS = 10 * 60_000; // how often the peers are asked in quiet times; after one didn't answer:
const RECHECK_MS = 60_000;
const HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n; // the vault takes no signature above it

export class Brake {
  // `keys`: this server's key numbers. `peers`: the other signer services, ["http://10.0.0.2:4791", ...]; none: each server brakes alone.
  constructor({ keys = [], peers = [], timeoutMs = 8_000, log = () => {} } = {}) {
    if (!Array.isArray(peers) || !peers.every(p => typeof p === 'string' && /^https?:\/\/[^/]+\/?$/.test(p))) throw new Error('peers: a list of the other signer services, like "http://10.0.0.2:4791"');
    Object.assign(this, { keys, peers: peers.map(p => p.replace(/\/$/, '')), timeoutMs, log });
    this.shown = { pause: null, halt: null };
    this.health = { up: null, of: peers.length, checkedAt: null, peers: [] };
    this.askedAt = null;
    this.asking = false;
    this.loggedDown = '';
  }

  // What GET /brake answers: signatures and key numbers only, nothing secret.
  view() { return { keys: this.keys, ...this.shown }; }
  // `number`: the rule's control count (pause) or the vault's epoch (halt) the parts are for.
  show(kind, number, parts) { this.shown[kind] = { for: number, parts }; }
  clear(kind) { this.shown[kind] = null; }

  _get(peer) { return getJson(`${peer}/brake`, { timeoutMs: this.timeoutMs, maxBytes: MAX_ANSWER }); }

  // `own` parts plus the peers' for `kind` and this very `number`, as `add(parts so far, offered)` takes them (pausePartsFrom,
  // haltSigsFrom: they check every one). All peers are asked at once; done as soon as there are `need`, else when all have answered.
  gather(kind, number, own, need, add) {
    return new Promise(done => {
      let got = add(own, []);
      let waiting = this.peers.length;
      if (got.length >= need || !waiting) return done(got);
      const over = () => got.length >= need;
      const asked = this.peers.map(peer => ({ peer, ...this._get(peer) }));
      for (const { peer, answer } of asked) {
        answer.then(a => {
          if (!over() && a[kind]?.for === number && Array.isArray(a[kind].parts)) got = add(got, a[kind].parts.slice(0, MAX_PARTS));
        }).catch(error => { if (!over()) this.log(`brake: ${peer} gave no part: ${error.message}`); }).finally(() => {
          if (--waiting === 0 || over()) { done(got); for (const { cut } of asked) cut(); }
        });
      }
    });
  }

  checkDue(now = Date.now()) { return this.peers.length > 0 && !this.asking && (this.askedAt === null || now - this.askedAt >= (this.health.up === this.health.of ? CHECK_MS : RECHECK_MS)); }
  async checkPeers(now = Date.now()) {
    this.askedAt = now;
    this.asking = true;
    const peers = await Promise.all(this.peers.map(async url => {
      try { const a = await this._get(url).answer; return { url, ok: true, keys: Array.isArray(a.keys) ? a.keys.filter(Number.isInteger).slice(0, MAX_PARTS) : [] }; } catch (error) { return { url, ok: false, keys: [], why: error.message }; }
    }));
    this.asking = false;
    this.health = { up: peers.filter(p => p.ok).length, of: peers.length, checkedAt: Math.floor(Date.now() / 1000), peers };
    const down = peers.filter(p => !p.ok).map(p => p.url).join(', ');
    if (down !== this.loggedDown) this.log(`brake: ${this.health.up} of ${peers.length} other signer servers answer${down ? `; not: ${down}` : ' again'}`);
    this.loggedDown = down;
  }
}

export const partToJson = part => ({ index: part.index, lattice: toHex(part.lattice), hash: toHex(part.hash) });
export const partFromJson = p => ({ index: Number(p.index), lattice: fromHex(p.lattice, 3309), hash: fromHex(p.hash, 7856) });

// `need` pause parts: `own` first, then those offered that are one of the 8 signers' over this very message, each signer once.
export function pausePartsFrom(own, offered, { message, bridge, need }) {
  const parts = own.slice(0, need);
  for (const offer of offered) {
    if (parts.length >= need) break;
    let part;
    try { part = partFromJson(offer); } catch { continue; }
    if (parts.some(p => p.index === part.index) || !bridge.signers[part.index]) continue;
    if (signaturesValid({ message, signatures: [part] }, bridge)) parts.push(part);
  }
  return parts;
}

// `need` halt signatures as the vault takes them (65 bytes, the lower s, by signer address): `own` first, then those offered that
// are one of the vault's signers' over this digest, each signer once.
export function haltSigsFrom(own, offered, { digest, signers, need }) {
  const bySigner = new Map();
  for (const offer of [...own, ...offered]) {
    if (bySigner.size >= need) break;
    try {
      const sig = typeof offer === 'string' ? Buffer.from(/^0x[0-9a-f]{130}$/i.exec(offer)[0].slice(2), 'hex') : offer;
      if (BigInt('0x' + Buffer.from(sig.subarray(32, 64)).toString('hex')) > HALF_N) continue;
      const who = recoverAddress(digest, sig).toLowerCase();
      if (signers.includes(who) && !bySigner.has(who)) bySigner.set(who, sig);
    } catch { /* not a signature */ }
  }
  return [...bySigner].sort(([a], [b]) => (BigInt(a) < BigInt(b) ? -1 : 1)).map(([, sig]) => sig);
}
