// Ethereum-side helpers for the bridge services: keccak, addresses, ECDSA signatures, EIP-712 hashes, ABI words,
// signed EIP-1559 transactions and a small JSON-RPC client. No outside packages beyond @noble.
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

export const hexOf = bytes => '0x' + Buffer.from(bytes).toString('hex');
export const bytesOf = hex => Uint8Array.from(Buffer.from(String(hex).replace(/^0x/, ''), 'hex'));
export const keccak = data => keccak_256(typeof data === 'string' ? (data.startsWith('0x') ? bytesOf(data) : new TextEncoder().encode(data)) : data);
export const keccakHex = data => hexOf(keccak(data));
export const selector = signature => keccakHex(signature).slice(2, 10);

export function checksum(address) {
  const lower = address.toLowerCase().replace(/^0x/, '');
  const hash = Buffer.from(keccak(lower)).toString('hex');
  return '0x' + [...lower].map((c, i) => (parseInt(hash[i], 16) >= 8 ? c.toUpperCase() : c)).join('');
}
export const isAddress = a => typeof a === 'string' && /^0x[0-9a-fA-F]{40}$/.test(a) && (a === a.toLowerCase() || a.slice(2) === a.slice(2).toUpperCase() || checksum(a) === a);

const addressFromPublic = pub => checksum(hexOf(keccak(pub.subarray(1)).subarray(12)));
export const evmAddress = secret => addressFromPublic(secp256k1.getPublicKey(Uint8Array.from(secret), false));

// A 65-byte Ethereum signature (r | s | v, v = 27 or 28) over a 32-byte digest.
export function signDigest(digest, secret) {
  const sig = secp256k1.sign(Uint8Array.from(digest), Uint8Array.from(secret), { prehash: false, format: 'recovered' });
  // noble: recovery byte first, then r and s.
  const out = new Uint8Array(65);
  out.set(sig.subarray(1, 65), 0);
  out[64] = 27 + sig[0];
  return out;
}
export function recoverAddress(digest, signature) {
  const sig = Uint8Array.from(signature);
  if (sig.length !== 65 || (sig[64] !== 27 && sig[64] !== 28)) throw new Error('bad signature');
  const noble = new Uint8Array(65);
  noble[0] = sig[64] - 27;
  noble.set(sig.subarray(0, 64), 1);
  const pub = secp256k1.recoverPublicKey(noble, Uint8Array.from(digest), { prehash: false });
  const point = secp256k1.Point.fromBytes(pub);
  return addressFromPublic(point.toBytes(false));
}

// ---- ABI words ----
export const word = v => BigInt(v).toString(16).padStart(64, '0');
export const addrWord = a => a.toLowerCase().replace(/^0x/, '').padStart(64, '0');
export const b32Word = h => h.toLowerCase().replace(/^0x/, '').padStart(64, '0');
export const callData = (signature, ...words) => '0x' + selector(signature) + words.join('');
export const wordsOf = hex => (hex.replace(/^0x/, '').match(/.{64}/g) ?? []).map(w => BigInt('0x' + w));
// Dynamic `bytes` and arrays, for ABI tails.
export const bytesTail = hex => { const b = hex.replace(/^0x/, ''); return word(b.length / 2) + b.padEnd(Math.ceil(b.length / 64) * 64, '0'); };

// ---- EIP-712: the vault's typed data (NostraBridgeVault2.sol) ----
export const ENTRY_TYPE = 'Entry(address to,uint256 nUnits)';
export const BATCH_TYPE = `OutBatch(bytes32 nostraGenesis,uint32 assetId,uint32 epoch,uint64 first,Entry[] entries)${ENTRY_TYPE}`;
export const HALT_TYPE = 'Halt(uint32 epoch)';
export const RESUME_TYPE = 'Resume(uint32 epoch,uint64 voidFromBatch)';
const DOMAIN_TYPE = 'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)';
export const domainSeparator = (chainId, vault) =>
  keccak(bytesOf(keccakHex(DOMAIN_TYPE) + keccakHex('Nostra bridge vault').slice(2) + keccakHex('2').slice(2) + word(chainId) + addrWord(vault)));
const typed = (domain, structHash) => keccak(Uint8Array.from([0x19, 0x01, ...domain, ...structHash]));
export const entriesHash = entries => keccak(bytesOf('0x' + entries.map(e => keccakHex(bytesOf(keccakHex(ENTRY_TYPE) + addrWord(e.to) + word(e.nUnits))).slice(2)).join('')));
export function batchDigest({ chainId, vault, genesis, assetId = 0, epoch, first, entries }) {
  const struct = keccak(bytesOf(keccakHex(BATCH_TYPE) + b32Word(genesis) + word(assetId) + word(epoch) + word(first) + hexOf(entriesHash(entries)).slice(2)));
  return typed(domainSeparator(chainId, vault), struct);
}
export const haltDigest = ({ chainId, vault, epoch }) => typed(domainSeparator(chainId, vault), keccak(bytesOf(keccakHex(HALT_TYPE) + word(epoch))));
export const resumeDigest = ({ chainId, vault, epoch, voidFromBatch }) => typed(domainSeparator(chainId, vault), keccak(bytesOf(keccakHex(RESUME_TYPE) + word(epoch) + word(voidFromBatch))));

// ---- RLP + EIP-1559 transactions ----
const rlpLength = (len, offset) => (len < 56 ? [offset + len] : (() => { const b = bytesOf(len.toString(16).padStart(len.toString(16).length + (len.toString(16).length % 2), '0')); return [offset + 55 + b.length, ...b]; })());
function rlp(item) {
  if (Array.isArray(item)) { const body = item.flatMap(i => [...rlp(i)]); return Uint8Array.from([...rlpLength(body.length, 0xc0), ...body]); }
  const b = item instanceof Uint8Array ? item : bytesOf(item);
  if (b.length === 1 && b[0] < 0x80) return b;
  return Uint8Array.from([...rlpLength(b.length, 0x80), ...b]);
}
const intBytes = v => { const n = BigInt(v); if (n === 0n) return new Uint8Array(0); let h = n.toString(16); if (h.length % 2) h = '0' + h; return bytesOf(h); };
export function signTx({ chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value = 0n, data = '0x' }, secret) {
  const fields = [intBytes(chainId), intBytes(nonce), intBytes(maxPriorityFeePerGas), intBytes(maxFeePerGas), intBytes(gas), to ? bytesOf(to) : new Uint8Array(0), intBytes(value), bytesOf(data), []];
  const digest = keccak(Uint8Array.from([2, ...rlp(fields)]));
  const sig = signDigest(digest, secret);
  const r = sig.subarray(0, 32), s = sig.subarray(32, 64);
  const strip = b => { let i = 0; while (i < b.length && b[i] === 0) i++; return b.subarray(i); };
  return hexOf(Uint8Array.from([2, ...rlp([...fields, intBytes(sig[64] - 27), strip(r), strip(s)])]));
}

// ---- JSON-RPC ----
// A public RPC limits requests per address (18 Dec, seen live: "Too Many Requests"). A call that is turned away waits and
// tries again: 0.5, 1, 2, 4, 8 s (plus a little randomness, so the services on one server don't retry in step).
const RATE_LIMITED = /too many requests|rate limit|exceeded|429/i;
const pause = ms => new Promise(r => setTimeout(r, ms));
export function rpcClient(url, { timeoutMs = 20000, retries = 5, backoffMs = 500 } = {}) {
  let id = 0;
  const call = async (method, params = []) => {
    const send = () => fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }), signal: AbortSignal.timeout(timeoutMs) });
    for (let attempt = 0; ; attempt++) {
      // A dropped kept-alive connection (ECONNRESET, "fetch failed") gets one more try: fetch never retries a POST itself.
      // Every call here is safe to repeat; a raw transaction sent twice is the same transaction (sendTx handles "known").
      const response = await send().catch(error => { if (error?.name === 'TimeoutError') throw error; return send(); });
      const text = await response.text();
      let body = null;
      try { body = JSON.parse(text); } catch {}
      const limited = response.status === 429 || (!body && RATE_LIMITED.test(text)) || (body?.error && RATE_LIMITED.test(body.error.message ?? ''));
      if (limited && attempt < retries) { await pause(backoffMs * 2 ** attempt * (1 + Math.random() * 0.25)); continue; }
      if (!body) throw new Error(`${response.status}: ${text.slice(0, 120)}`);
      if (body.error) { const e = new Error(body.error.message); e.data = body.error.data; throw e; }
      return body.result;
    }
  };
  return {
    call,
    chainId: async () => BigInt(await call('eth_chainId')),
    blockNumber: async (tag = 'latest') => BigInt((await call('eth_getBlockByNumber', [tag, false])).number),
    ethCall: (to, data, block = 'latest') => call('eth_call', [{ to, data }, block]),
    logs: (filter) => call('eth_getLogs', [filter]),
    receipt: hash => call('eth_getTransactionReceipt', [hash]),
  };
}

// Sends one transaction from `secret`, waits for its receipt. Throws on a revert.
export async function sendTx(rpc, secret, { to, data, value = 0n, gas }, { log = () => {} } = {}) {
  const from = evmAddress(secret);
  const chainId = await rpc.chainId();
  const nonce = BigInt(await rpc.call('eth_getTransactionCount', [from, 'pending']));
  const base = BigInt((await rpc.call('eth_getBlockByNumber', ['latest', false])).baseFeePerGas ?? '0x0');
  let tip = 0n;
  try { tip = BigInt(await rpc.call('eth_maxPriorityFeePerGas')); } catch {}
  const maxFeePerGas = base * 2n + tip + 1n;
  const estimate = gas ?? (BigInt(await rpc.call('eth_estimateGas', [{ from, ...(to && { to }), data, value: '0x' + value.toString(16) }])) * 13n) / 10n + 20000n;
  const raw = signTx({ chainId, nonce, maxPriorityFeePerGas: tip, maxFeePerGas, gas: estimate, to, value, data }, secret);
  let hash;
  try {
    hash = await rpc.call('eth_sendRawTransaction', [raw]);
  } catch (error) {
    if (!/already known|known transaction/i.test(error.message)) throw error;
    hash = keccakHex(raw); // sent before (a retried call): follow the same transaction
  }
  log(`sent ${hash}`);
  for (let i = 0; i < 600; i++) {
    const receipt = await rpc.receipt(hash);
    if (receipt) {
      if (receipt.status !== '0x1') { const e = new Error(`reverted: ${hash}`); e.receipt = receipt; throw e; }
      return receipt;
    }
    await new Promise(r => setTimeout(r, 500));
  }
  throw new Error(`no receipt for ${hash}`);
}
