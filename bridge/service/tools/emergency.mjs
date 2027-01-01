// EMERGENCY tools for vault v2 (mainnet or testnet), run by the team by hand. No admin key exists: every one of these is a
// batch, a halt or a resume signed by the real signer keys, on the servers where those keys already are.
//
//   plan-withdraw --vault V --to ADDR (--amount COINS | --all) [--rpc R] --out plan.json   READ-ONLY: what will be signed
//   plan-resume   --vault V [--void-from BATCH] [--rpc R] --out plan.json                  READ-ONLY
//   plan-halt     --vault V [--rpc R] --out plan.json                                      READ-ONLY (2 keys on 2 servers: sign, submit)
//   sign          --plan plan.json --key FILE [--key FILE] [--rpc R]   on a server: shows the plan, checks it is still current,
//                 prints {index, address, sig} per key (signatures are public). Never prints a key.
//   submit        --plan plan.json --sigs a.json,b.json,... --from-key FILE [--rpc R]   sends propose / resume / halt (gas from FILE)
//   execute       --plan plan.json --from-key FILE [--rpc R]           after the hold: pays the withdraw batch
//   halt-now      --vault V --key FILE --key FILE [--rpc R]            on a 2-key server: halts at once (gas from the first key)
//   show          --vault V [--rpc R]                                  READ-ONLY: gate, halt, epoch, balance, batches
//
// A withdraw is an ordinary batch: it takes the next bridge-out number(s) and waits the vault's hold (1 hour on mainnet).
// The vault must be OPEN (gate open, not halted) to propose and to pay. Stop the bridge services first: their watchers
// would halt a batch that isn't a Nostra bridge-out.
import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { batchDigest, callData, checksum, evmAddress, haltDigest, isAddress, recoverAddress, resumeDigest, rpcClient, sendTx, signDigest, wordsOf } from '../lib/evm.js';
import { loadSignerSecret } from '../lib/keys.js';
import { encode, getBatch, UNIT, vaultState } from '../lib/vault.js';

const COIN = 100_000_000n;
const MAX_ENTRY = 500_000n * COIN; // the vault's largest entry (MAX_LOCK / UNIT)
const RPCS = { 4663: 'https://rpc.mainnet.chain.robinhood.com', 46630: 'https://rpc.testnet.chain.robinhood.com' };

const { values, positionals } = parseArgs({ allowPositionals: true, options: {
  vault: { type: 'string' }, to: { type: 'string' }, amount: { type: 'string' }, all: { type: 'boolean' }, rpc: { type: 'string' },
  out: { type: 'string' }, 'void-from': { type: 'string' }, plan: { type: 'string' }, key: { type: 'string', multiple: true },
  sigs: { type: 'string' }, 'from-key': { type: 'string' },
} });
const cmd = positionals[0];
const fail = text => { console.error(text); process.exit(1); };
const big = (k, v) => (typeof v === 'bigint' ? v.toString() : v);
const readPlan = () => { const p = JSON.parse(readFileSync(values.plan, 'utf8')); if (p.entries) p.entries = p.entries.map(e => ({ to: e.to, nUnits: BigInt(e.nUnits) })); return p; };
const rpcFor = async vaultOrPlan => rpcClient(values.rpc ?? RPCS[vaultOrPlan.chainId] ?? fail('give --rpc'));
const coins = units => (Number(units) / 1e8).toLocaleString('en-US');

async function vaultInfo(rpc, vault) {
  const chainId = Number(await rpc.chainId());
  const token = '0x' + wordsOf(await rpc.ethCall(vault, callData('token()')))[0].toString(16).padStart(40, '0');
  const genesis = '0x' + wordsOf(await rpc.ethCall(vault, callData('nostraGenesis()')))[0].toString(16).padStart(64, '0');
  const st = await vaultState(rpc, vault, token);
  return { chainId, token, genesis, st };
}

function describe(p) {
  if (p.kind === 'withdraw') return `WITHDRAW ${coins(p.entries.reduce((s, e) => s + e.nUnits, 0n))} coins' worth = ${(p.entries.reduce((s, e) => s + e.nUnits, 0n) * UNIT / 10n ** 18n).toLocaleString('en-US')} $NOSTRA to ${p.entries[0].to}, as batch from bridge-out ${p.first} (${p.entries.length} entries), epoch ${p.epoch}, vault ${p.vault}, chain ${p.chainId}`;
  if (p.kind === 'resume') return `RESUME the vault ${p.vault} (epoch ${p.epoch} -> ${p.epoch + 1}), voiding unpaid batches from ${p.voidFromBatch}, chain ${p.chainId}`;
  if (p.kind === 'halt') return `HALT the vault ${p.vault} (epoch ${p.epoch}), chain ${p.chainId}`;
  throw new Error('unknown plan');
}
const digestOf = p => (p.kind === 'withdraw' ? batchDigest({ chainId: p.chainId, vault: p.vault, genesis: p.genesis, epoch: p.epoch, first: p.first, entries: p.entries })
  : p.kind === 'resume' ? resumeDigest({ chainId: p.chainId, vault: p.vault, epoch: p.epoch, voidFromBatch: p.voidFromBatch })
    : haltDigest({ chainId: p.chainId, vault: p.vault, epoch: p.epoch }));

// The plan must still match the vault: same epoch and (for a withdraw) the same next number, enough tokens.
async function stillCurrent(rpc, p) {
  const { st, chainId, genesis } = await vaultInfo(rpc, p.vault);
  if (chainId !== p.chainId || genesis !== p.genesis) throw new Error('another chain or vault than the plan');
  if (st.epoch !== p.epoch) throw new Error(`the vault is in epoch ${st.epoch}, the plan says ${p.epoch}: make a new plan`);
  if (p.kind === 'withdraw') {
    if (st.nextOut !== p.first) throw new Error(`the vault's next bridge-out is ${st.nextOut}, the plan says ${p.first}: make a new plan`);
    const total = p.entries.reduce((s, e) => s + e.nUnits, 0n);
    if (total > st.availableOut) throw new Error(`the plan takes ${coins(total)} coins' worth, the vault has ${coins(st.availableOut)} free`);
  }
  if (p.kind === 'resume' && !st.halted) throw new Error('the vault is not halted: nothing to resume');
  if (p.kind === 'halt' && st.halted) throw new Error('the vault is already halted');
  return st;
}

if (cmd === 'show') {
  const rpc = await rpcFor({ chainId: 4663 });
  const { chainId, st } = await vaultInfo(rpc, values.vault);
  console.log(JSON.stringify({ chainId, vault: values.vault, gate: st.paused ? 'closed' : 'open', halted: st.halted, epoch: st.epoch, balanceNostra: String(st.balance / 10n ** 18n), freeCoins: coins(st.availableOut), seeded: String(st.seeded / 10n ** 18n), paidOut: String(st.paidOut / 10n ** 18n), nextOut: st.nextOut, batches: `${st.batchesPaid} paid of ${st.batchCount}`, hold: st.hold }, null, 1));
} else if (cmd === 'plan-withdraw') {
  if (!isAddress(values.vault ?? '') || !isAddress(values.to ?? '')) fail('give --vault and --to (0x + 40 hex)');
  const rpc = await rpcFor({ chainId: 4663 });
  const { chainId, genesis, st } = await vaultInfo(rpc, values.vault);
  const want = values.all ? st.availableOut : BigInt(Math.round(Number(values.amount ?? fail('give --amount COINS or --all')) * 1e8));
  if (want <= 0n || want > st.availableOut) fail(`ask for 1 unit to ${coins(st.availableOut)} coins`);
  const entries = [];
  for (let left = want; left > 0n; left -= left > MAX_ENTRY ? MAX_ENTRY : left) entries.push({ to: checksum(values.to), nUnits: left > MAX_ENTRY ? MAX_ENTRY : left });
  if (entries.length > 64) fail('more than 64 entries: withdraw in two plans');
  const plan = { kind: 'withdraw', chainId, vault: checksum(values.vault), genesis, epoch: st.epoch, first: st.nextOut, entries, made: new Date().toISOString() };
  writeFileSync(values.out ?? 'plan.json', JSON.stringify(plan, big, 1) + '\n');
  console.log(describe(plan));
  if (st.paused || st.halted) console.log(`NOTE: the vault is ${st.paused ? 'CLOSED (the Safe must open it)' : ''}${st.halted ? ' HALTED (6 keys must resume it first: plan-resume, then make this plan again)' : ''}. Propose and pay need it open.`);
} else if (cmd === 'plan-resume') {
  const rpc = await rpcFor({ chainId: 4663 });
  const { chainId, genesis, st } = await vaultInfo(rpc, values.vault);
  if (!st.halted) fail('the vault is not halted');
  const voidFromBatch = values['void-from'] === undefined ? st.batchCount : Number(values['void-from']);
  const plan = { kind: 'resume', chainId, vault: checksum(values.vault), genesis, epoch: st.epoch, voidFromBatch, made: new Date().toISOString() };
  writeFileSync(values.out ?? 'plan.json', JSON.stringify(plan, null, 1) + '\n');
  console.log(describe(plan));
} else if (cmd === 'plan-halt') {
  const rpc = await rpcFor({ chainId: 4663 });
  const { chainId, genesis, st } = await vaultInfo(rpc, values.vault);
  if (st.halted) fail('already halted');
  const plan = { kind: 'halt', chainId, vault: checksum(values.vault), genesis, epoch: st.epoch, made: new Date().toISOString() };
  writeFileSync(values.out ?? 'plan.json', JSON.stringify(plan, null, 1) + '\n');
  console.log(describe(plan));
} else if (cmd === 'sign') {
  const p = readPlan();
  const rpc = await rpcFor(p);
  await stillCurrent(rpc, p);
  console.error(`signing: ${describe(p)}`);
  const digest = digestOf(p);
  const out = (values.key ?? fail('give --key FILE (once per key)')).map(file => {
    const index = Number((file.match(/signer-([0-7])\./) ?? [])[1]);
    const secret = loadSignerSecret(file, Number.isNaN(index) ? undefined : index);
    const sig = signDigest(digest, secret);
    secret.fill(0);
    return { index: Number.isNaN(index) ? null : index, address: recoverAddress(digest, sig), sig: '0x' + Buffer.from(sig).toString('hex') };
  });
  console.log(JSON.stringify(out));
} else if (cmd === 'submit' || cmd === 'execute' || cmd === 'halt-now') {
  let p;
  let sigs = [];
  if (cmd === 'halt-now') {
    const rpc0 = await rpcFor({ chainId: 4663 });
    const { chainId, genesis, st } = await vaultInfo(rpc0, values.vault);
    if (st.halted) fail('already halted');
    p = { kind: 'halt', chainId, vault: checksum(values.vault), genesis, epoch: st.epoch };
    const digest = digestOf(p);
    const keys = values.key ?? fail('give --key twice');
    if (keys.length < 2) fail('a halt needs 2 keys');
    sigs = keys.map((file, i) => { const m = file.match(/signer-([0-7])\./); const s = loadSignerSecret(file, m ? Number(m[1]) : undefined); const sig = signDigest(digest, s); if (i > 0) s.fill(0); else values._gas = s; return sig; });
  } else p = readPlan();
  const rpc = await rpcFor(p);
  const gas = cmd === 'halt-now' ? values._gas : loadSignerSecret(values['from-key'] ?? fail('give --from-key FILE (pays the gas)'));
  const vaultSigners = wordsOf(await rpc.ethCall(p.vault, callData('signers()'))).map(w => '0x' + w.toString(16).padStart(40, '0'));
  if (cmd === 'submit') {
    await stillCurrent(rpc, p);
    const digest = digestOf(p);
    const seen = new Map();
    for (const f of (values.sigs ?? fail('give --sigs a.json,b.json')).split(',')) {
      for (const s of JSON.parse(readFileSync(f, 'utf8'))) {
        const sig = Buffer.from(s.sig.replace(/^0x/, ''), 'hex');
        const who = recoverAddress(digest, sig).toLowerCase();
        if (!vaultSigners.includes(who)) fail(`a signature in ${f} is not from one of the vault's signers (${who})`);
        seen.set(who, sig);
      }
    }
    sigs = [...seen.entries()].sort(([a], [b]) => (BigInt(a) < BigInt(b) ? -1 : 1)).map(([, s]) => s);
    const need = p.kind === 'halt' ? 2 : 6;
    if (sigs.length < need) fail(`${sigs.length} distinct signer signature(s): ${need} are needed`);
    console.log(describe(p));
    const data = p.kind === 'withdraw' ? encode.propose(p.first, p.entries, sigs.slice(0, 8)) : p.kind === 'halt' ? encode.halt(sigs.slice(0, 8)) : encode.resume(p.voidFromBatch, sigs.slice(0, 8));
    const r = await sendTx(rpc, gas, { to: p.vault, data });
    console.log(`sent: ${r.transactionHash} (${sigs.length} signatures)${p.kind === 'withdraw' ? `; it can be paid after the hold: node tools/emergency.mjs execute --plan ${values.plan} --from-key ...` : ''}`);
  } else if (cmd === 'execute') {
    const st = await vaultState(rpc, p.vault, wordsOf(await rpc.ethCall(p.vault, callData('token()')))[0].toString(16).padStart(40, '0').replace(/^/, '0x'));
    let id = -1;
    for (let i = st.batchesPaid; i < st.batchCount; i++) if ((await getBatch(rpc, p.vault, i)).first === p.first) id = i;
    if (id < 0) fail('no unpaid batch starting at the plan\'s bridge-out number');
    const b = await getBatch(rpc, p.vault, id);
    const now = Number(BigInt((await rpc.call('eth_getBlockByNumber', ['latest', false])).timestamp));
    if (now < b.paysAt) fail(`batch ${id} pays from ${new Date(b.paysAt * 1000).toISOString()} (in ${b.paysAt - now} s)`);
    if (id !== st.batchesPaid) fail(`batch ${st.batchesPaid} must be paid first (batches pay in order)`);
    const r = await sendTx(rpc, gas, { to: p.vault, data: encode.execute(id, p.entries) });
    console.log(`paid: ${r.transactionHash}`);
  } else {
    const r = await sendTx(rpc, gas, { to: p.vault, data: encode.halt(sigs.sort((a, b) => (BigInt(recoverAddress(digestOf(p), a)) < BigInt(recoverAddress(digestOf(p), b)) ? -1 : 1))) });
    console.log(`HALTED: ${r.transactionHash} (gas paid by ${evmAddress(gas)})`);
    gas.fill(0);
  }
} else {
  console.log('show | plan-withdraw | plan-resume | plan-halt | sign | submit | execute | halt-now (see the top of this file)');
}
