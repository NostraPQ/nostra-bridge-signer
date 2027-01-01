#!/usr/bin/env node
// The bridge signer's key tool. It makes and checks a signer's key on the signer's own machine; nothing secret is printed.
//
//   bridge.js make-signer-key --dir <folder> --index <0-7> --who "<machine>"
//       makes signer <index>'s key ON this machine: the 24 words go only into <folder>/signer-<index>.secret.json
//       (mode 600, folder 700), with a backup note beside it; prints ONLY the public hand-in (the two public keys and
//       the Nostra signer address)
//   bridge.js import-signer-words --dir <folder> --index <0-7> --who "<machine>" --expect <signer-<index>.json>
//       signer <index>'s key from its 24 words on PAPER, typed ONCE on the server that will hold it.
//       The words are asked WITHOUT showing them (a real terminal only: never a pipe, a file or an argument). Nothing is
//       written unless they give exactly the public keys in --expect (the release's hand-in). Prints ONLY public things:
//       the Nostra signer address and the Ethereum address (bridge/release-service/src/evm-key.js) for vault v2
//   bridge.js signer-addresses --secret-file <file>
//       the public parts of an existing secret file: signer number, Nostra signer address, Ethereum address
//   bridge.js check-signers --file <signers.json | folder of signer-<#>.json> [--partial]
//       checks the public keys handed in (how many: nostra-rule/mainnet-set.js) and prints mainnet's
//       MAINNET_SIGNERS block and set id
//
// The signer service itself is bridge/service/bin/signer.mjs.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { fromHex } from '../../../chain-next/bytes.js';
import { addressOf } from '../../../chain-next/payment.js';
import { makeBridge } from '../../nostra-rule/rule.js';
import { importSignerWords, makeSignerKey, readHiddenLine, signerAddresses } from '../src/keyfile.js';

const { values: o, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    index: { type: 'string' }, file: { type: 'string' }, who: { type: 'string' }, dir: { type: 'string' },
    'secret-file': { type: 'string' }, partial: { type: 'boolean' }, expect: { type: 'string' },
  },
});
const [command] = positionals;
const say = text => process.stdout.write(`${text}\n`);
const fail = text => { process.stderr.write(`${text}\n`); process.exit(2); };
const need = name => o[name] ?? fail(`--${name} is needed.`);

async function main() {
  if (command === 'make-signer-key') {
    const made = makeSignerKey({ dir: need('dir'), index: Number(need('index')), who: o.who ?? '' });
    const { secretFile, backupFile, ...hand } = made;
    say(JSON.stringify(hand, null, 2)); // public keys only: this is the hand-in
    process.stderr.write(`Made. The 24 words are only in ${secretFile} (owner-only). Backup steps: ${backupFile}. Nothing secret was printed.\n`);
    return;
  }
  if (command === 'import-signer-words') {
    const index = Number(need('index'));
    const expected = JSON.parse(readFileSync(need('expect'), 'utf8'));
    if (expected.index !== index) fail(`${o.expect} is signer ${expected.index}'s, not signer ${index}'s. Nothing was changed.`);
    const dir = need('dir');
    let words = '';
    try {
      words = await readHiddenLine(`Signer ${index}: type its 24 words from the paper, with spaces, then Enter. Nothing shows while you type.\nwords: `);
      const made = importSignerWords({ dir, index, who: o.who ?? '', words, expected });
      say(JSON.stringify({ index: made.index, who: made.who, address: made.address, evmAddress: made.evmAddress, matchesRelease: true }, null, 2));
      process.stderr.write(`Done. The words match signer ${index} in the release. They are only in ${made.secretFile} (root only). Nothing secret was printed. Type clear.\n`);
    } catch (error) {
      fail(error.message);
    } finally {
      words = '';
    }
    return;
  }
  if (command === 'signer-addresses') {
    say(JSON.stringify(signerAddresses(need('secret-file')), null, 2));
    return;
  }
  if (command === 'check-signers') {
    // --file: a list of all of them, or a folder of signer-<#>.json hand-ins. --partial: fewer is fine (as they arrive).
    // How many, and the thresholds the set id is made with: mainnet's (nostra-rule/mainnet-set.js).
    const { MAINNET_SET } = await import('../../nostra-rule/mainnet-set.js');
    const { count, threshold, pause, resume } = MAINNET_SET;
    const path = need('file');
    const list = statSync(path).isDirectory()
      ? readdirSync(path).filter(name => /^signer-\d\.json$/.test(name)).sort().map(name => JSON.parse(readFileSync(join(path, name), 'utf8')))
      : JSON.parse(readFileSync(path, 'utf8'));
    const partial = Boolean(o.partial);
    const problems = [];
    if (!Array.isArray(list) || (partial ? list.length > count : list.length !== count)) problems.push(partial ? `There are at most ${count} signers.` : `There must be exactly ${count} signers.`);
    const seen = new Set();
    const indexes = new Set();
    (Array.isArray(list) ? list : []).forEach((signer, i) => {
      const where = `signer ${partial ? signer.index : i}`;
      const extra = Object.keys(signer).filter(key => !['index', 'who', 'lattice', 'hash', 'address'].includes(key));
      if (extra.length) problems.push(`${where}: unexpected fields ${extra.join(', ')} (a hand-in holds public keys only).`);
      if (partial ? !(Number.isInteger(signer.index) && signer.index >= 0 && signer.index < count) || indexes.has(signer.index) : signer.index !== i) problems.push(`${where}: "index" must be ${partial ? `0 to ${count - 1}, once each` : `${i} (the list is in signer order)`}.`);
      indexes.add(signer.index);
      if (!/^[0-9a-f]{3904}$/.test(signer.lattice ?? '')) problems.push(`${where}: "lattice" must be 3,904 lowercase hex characters (the 1,952-byte ML-DSA-65 key).`);
      if (!/^[0-9a-f]{64}$/.test(signer.hash ?? '')) problems.push(`${where}: "hash" must be 64 lowercase hex characters (the 32-byte SLH-DSA key).`);
      else if (/^[0-9a-f]{3904}$/.test(signer.lattice ?? '') && addressOf(fromHex(signer.lattice), fromHex(signer.hash)) !== signer.address) problems.push(`${where}: the keys don't give the address ${signer.address}. A copying mistake?`);
      for (const key of [signer.lattice, signer.hash]) { if (seen.has(key)) problems.push(`${where}: a key that another signer has too.`); seen.add(key); }
    });
    if (problems.length) fail(problems.join('\n'));
    if (partial && list.length < count) {
      say(`${list.length} of ${count} hand-ins, all well formed: ${list.map(s => `${s.index} (${s.who}) ${s.address}`).join('; ')}. Missing: ${Array.from({ length: count }, (_, i) => i).filter(i => !indexes.has(i)).join(', ')}.`);
      return;
    }
    if (partial) list.sort((a, b) => a.index - b.index);
    const set = makeBridge({ from: 1, signers: list.map(s => ({ lattice: fromHex(s.lattice), hash: fromHex(s.hash) })), source: { chainId: 4663n, vault: '0x0000000000000000000000000000000000000001' }, threshold, pause, resume });
    say(`All ${count} signers are well formed (release ${threshold} of ${count}, pause ${pause}, resume ${resume}). Signer set id: ${set.setId}`);
    say('const MAINNET_SIGNERS = [');
    for (const s of list) say(`  { lattice: '${s.lattice}', hash: '${s.hash}' }, // ${s.index}: ${s.who ?? ''} ${s.address}`);
    say('];');
    return;
  }
  fail('Commands: make-signer-key, import-signer-words, signer-addresses, check-signers. See the top of bin/bridge.js.');
}

main().catch(error => fail(error.message));
