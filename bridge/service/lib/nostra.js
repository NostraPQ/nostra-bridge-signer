// Nostra-side helpers: keys from 32 bytes of entropy (as a wallet phrase holds them, chain phrase.js), addresses,
// ordinary signed payments (forms 1 and 2, chain payment.js) and a small client for a node's /api.
// The byte layout is checked against the chain's own payment.js in test/nostra.test.js.
import { sha256, sha512 } from '../vendor/hashes/sha2.js';
import { hmac } from '../vendor/hashes/hmac.js';
import http from 'node:http';
import https from 'node:https';
import { ml_dsa65 } from '../vendor/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '../vendor/post-quantum/slh-dsa.js';

export const COIN = 100_000_000n;
const enc = s => new TextEncoder().encode(s);
const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let at = 0; for (const p of parts) { out.set(p, at); at += p.length; } return out; };
const toHex = b => Buffer.from(b).toString('hex');
const fromHex = h => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const num = (v, len) => { const n = BigInt(v); if (n < 0n || n >= 1n << BigInt(8 * len)) throw new RangeError('number out of range'); return fromHex(n.toString(16).padStart(len * 2, '0')); };
export const isNostraAddress = a => typeof a === 'string' && /^0x[0-9a-f]{64}$/.test(a);

// The same derivation as the wallet (chain phrase.js seedsFor, generation 0, account 0).
export function nostraKeys(entropy) {
  const g = num(0, 4);
  const full = sha512(concat(enc('Nostra keys v1\nML-DSA-65\n'), g, entropy));
  const half = sha512(concat(enc('Nostra keys v1\nSLH-DSA-128s\n'), g, entropy));
  const keys = { lattice: ml_dsa65.keygen(full.slice(0, 32)), hash: slh_dsa_sha2_128s.keygen(half.slice(0, 48)) };
  full.fill(0); half.fill(0);
  keys.address = '0x' + toHex(sha256(concat(enc('Nostra address v1\n'), keys.lattice.publicKey, keys.hash.publicKey)));
  return keys;
}

// The deposit address for one Robinhood address: keys from HMAC(deposit seed, label | address). Only holders of the
// deposit seed (the test signers and the coordinator) can make it, and anyone of them can check it.
export function depositEntropy(seed, rhAddress) {
  return hmac(sha256, seed, enc(`Nostra testnet bridge deposit v1\n${rhAddress.toLowerCase()}`));
}

const FORM1 = 'Nostra payment v1';
const FORM2 = 'Nostra payment v2';
// network: { name, genesis } from the node's /api/status. `from` set: form 2 (keys already on chain).
export function signPayment(keys, { to, amount, fee, nonce, from, expires = 0 }, network) {
  if (!isNostraAddress(to)) throw new Error('bad Nostra address');
  if (BigInt(amount) <= 0n) throw new Error('amount must be more than zero');
  const common = concat(fromHex(to), num(amount, 8), num(fee, 8), num(nonce, 8), num(expires, 4));
  const [label, signed] = from === undefined
    ? [FORM1, concat(Uint8Array.of(1), keys.lattice.publicKey, keys.hash.publicKey, common)]
    : [FORM2, concat(Uint8Array.of(2), fromHex(from), common)];
  const message = concat(enc(`${label}\n${network.name}\n`), fromHex(network.genesis), signed);
  return toHex(concat(signed, ml_dsa65.sign(message, keys.lattice.secretKey), slh_dsa_sha2_128s.sign(message, keys.hash.secretKey)));
}
// The id a node gives a payment: sha256 of the signed message (chain payment.js decodePayment).
export function paymentId(hex, network) {
  const bytes = fromHex(hex);
  const signedSize = bytes[0] === 1 ? 1 + 1952 + 32 + 32 + 28 : 1 + 32 + 32 + 28;
  const label = bytes[0] === 1 ? FORM1 : FORM2;
  return toHex(sha256(concat(enc(`${label}\n${network.name}\n`), fromHex(network.genesis), bytes.subarray(0, signedSize))));
}

// An error with its cause, so a dropped connection says why (fetch's own message is only "fetch failed").
const why = error => [error.message, error.cause?.code, error.cause?.message].filter(Boolean).join(': ');

// A JSON POST on a NEW connection, closed after the answer. Why (18 Dec, seen live): signing a payment blocks the process
// for seconds; a kept-alive connection from the reads before it is closed by the node meanwhile, and fetch then sends the
// POST on that dead connection (ECONNRESET) and never retries a POST. A fresh connection can't be stale.
// `timeoutMs` of silence, or `totalMs` in all, or more than MAX_ANSWER bytes: given up, so a node that drips or never stops can't
// hold the sender of a pause (found in review, 21 Dec).
const MAX_ANSWER = 1_048_576;
function postFresh(url, body, timeoutMs, totalMs) {
  return new Promise((ok, bad) => {
    let timer = null;
    const resolve = value => { clearTimeout(timer); ok(value); };
    const reject = error => { clearTimeout(timer); bad(error); };
    const u = new URL(url);
    const data = Buffer.from(JSON.stringify(body));
    const request = (u.protocol === 'https:' ? https : http).request(u, {
      method: 'POST', agent: false, timeout: timeoutMs,
      headers: { 'content-type': 'application/json', 'content-length': data.length, connection: 'close' },
    }, response => {
      let text = '';
      response.setEncoding('utf8');
      response.on('data', chunk => { text += chunk; if (text.length > MAX_ANSWER) request.destroy(new Error('its answer is too big')); });
      response.on('end', () => { let json = {}; try { json = JSON.parse(text); } catch {} resolve({ status: response.statusCode, body: json }); });
      response.on('error', reject);
    });
    request.on('timeout', () => request.destroy(Object.assign(new Error('no answer in time'), { code: 'TIMEOUT' })));
    request.on('error', reject);
    timer = setTimeout(() => request.destroy(Object.assign(new Error(`no whole answer in ${totalMs / 1000} s`), { code: 'TIMEOUT' })), totalMs);
    request.end(data);
  });
}

// `payTo`: more node APIs a payment is also sent to when the first refuses it or can't be reached (the first that takes
// it wins; a payment is the same bytes everywhere, and the chain takes each counter once).
export function nostraApi(base, { timeoutMs = 20000, totalMs = timeoutMs + 10000, payTo = [] } = {}) {
  const url = path => `${base.replace(/\/$/, '')}/${path}`;
  const get = async path => {
    // A dropped kept-alive connection gets one more try on a new one (a read is always safe to repeat).
    const once = () => fetch(url(path), { signal: AbortSignal.timeout(timeoutMs) });
    const response = await once().catch(error => (error?.name === 'TimeoutError' ? Promise.reject(error) : once()))
      .catch(error => { throw new Error(`${path}: ${why(error)}`); });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) { const e = new Error(body.error ?? `${response.status} on ${path}`); e.status = response.status; throw e; }
    return body;
  };
  return {
    base,
    status: () => get('status'),
    // The bridge rule (node 1.1.0+): its settings and state, the releases from lock `from` on, and sending a signed item.
    bridge: () => get('bridge'),
    releases: (from = 0n) => get(`bridge/releases?from=${from}&limit=1000`),
    async postBridge(hex) {
      const { status, body } = await postFresh(url('bridge'), { item: hex }, timeoutMs, totalMs);
      if (status >= 200 && status < 300) return body;
      throw new Error(body.error ?? `${status} on bridge`);
    },
    block: height => get(`blocks/${height}`),
    account: address => get(`accounts/${address}`),
    payment: id => get(`payments/${id}`),
    // Returns { id, via, problems }: `problems` lists every node that didn't take it before `via` did (logged by the caller).
    async pay(hex) {
      const problems = [];
      for (const target of [base, ...payTo]) {
        for (let attempt = 1; attempt <= 2; attempt++) { // a dropped connection gets one more try on a new one
          try {
            const { status, body } = await postFresh(`${target.replace(/\/$/, '')}/payments`, { payment: hex }, timeoutMs, totalMs);
            if (status >= 200 && status < 300) return { ...body, via: target, problems };
            problems.push(`${target}: ${body.error ?? status}`);
            break; // the node answered: no point asking it again
          } catch (error) {
            problems.push(`${target} (try ${attempt}): ${[error.code, error.message].filter(Boolean).join(' ')}`);
          }
        }
      }
      throw new Error(problems.join(' | '));
    },
  };
}
