# nostra-bridge-signer

The signer service and the coordinator of the Nostra bridge, the code behind https://bridge.nostra.sh/.

The bridge moves value between two chains:

- **Way in:** $NOSTRA locked in the bridge vault on Robinhood Chain (chain id 4663) becomes NOSTRA on the Nostra
  mainnet, 1 NOSTRA for every 2 $NOSTRA. The Nostra chain's own rule checks it, and the bridge issues the NOSTRA on mainnet.
- **Way back:** NOSTRA sent to the holder's deposit address on Nostra becomes $NOSTRA paid by the vault on Robinhood
  Chain, (amount − 20) × 2, after a 1-hour hold.

Nothing moves on either side without **6 of the 8 bridge signers**. This repository is what each signer runs.

## What's in it

| Folder | What |
|---|---|
| `bridge/service/bin/signer.mjs` | **The signer service.** One per server. Holds only that server's key(s), reads both chains itself (its own Nostra node and a Robinhood Chain RPC), and signs only what it has seen itself. |
| `bridge/service/bin/run.mjs` | **The coordinator.** Asks the signer services for signatures and carries the signed batches: way in to the Nostra nodes, way back to the vault. It holds no signer key. |
| `bridge/service/lib/` | The code of both. `remote.js` (signer service), `coordinator.js`, `scan.js` (reads Nostra), `vault.js` (reads the vault), `wayback.js` and `brake.js` (the watchers and the halt), `reserve.js` (the way in through the chain's rule), `depositproof.js`, `lockcheck.js`, `frozen.js` (settings that may never change on mainnet). |
| `bridge/service/lib/rule/` | The Nostra node's bridge rule, copied unchanged from node 1.2.0, so a signer builds exactly the bytes every node checks. |
| `bridge/service/tools/` | Tools run by hand: `emergency.mjs` (halt, resume, show the vault), `reserve-pause.mjs` (pause the way in with 2 keys), `reserve-open*.mjs`, `proof-check.mjs` and `lockcheck-now.mjs` (read-only checks before an update). |
| `bridge/release-service/` | The key tool (`bin/bridge.js`): `make-signer-key`, `import-signer-words`, `signer-addresses`, `check-signers`. It only makes and checks keys; the signing is done by the signer service. |
| `bridge/nostra-rule/`, `chain-next/`, `chain-1.2.0/` | The parts of the Nostra node the key tool and the tests need (24-word backup, post-quantum keys, addresses). |
| `bridge/mainnet/` | Public mainnet values: `deployment.json` (vault, token, guardian, the 8 signer addresses) and `pq-signers.json` (the 8 post-quantum public keys). Check them yourself, below. |
| `bridge/service/vendor/`, `clavis/vendor/` | noble-post-quantum, noble-hashes and noble-curves, copied unchanged (MIT). |
| `examples/` | A signer config, a coordinator config and a systemd unit, with placeholders. |

## How the signatures are combined

Each signer has **one key, from 24 words**. The same words give two kinds of key:

- a **post-quantum Nostra key**: ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205), the two signatures every Nostra
  payment carries;
- an **Ethereum key** for the vault: secp256k1, `HKDF-SHA256(the words' 32 bytes, info "Nostra bridge evm key v1")`.
  Robinhood Chain can only check ECDSA, so the way back is not post-quantum on that side. The Nostra side is.

**Way in.** The vault records each lock. After Robinhood Chain marks the lock *finalized*, each signer service reads it
from its own RPC, checks that the vault's code is the reviewed code (keccak-256 of its runtime code) and that the lock
is one the vault could have made, then signs the release with both post-quantum signatures. The coordinator collects
**6 of 8** and sends the release to the Nostra nodes. Every node checks the 6 pairs of signatures against the 8 public
keys fixed in the chain's rules, and the bridge issues the NOSTRA on mainnet.

**Way back.** A holder sends NOSTRA to their deposit address. When the payment is **60 Nostra blocks** deep, each signer
service rebuilds the batch from its own node and signs it (EIP-712, domain = the vault's address and chain id 4663).
The coordinator calls the vault with **6 of 8** signatures. The vault checks that they come from 6 different addresses
among its 8 fixed signers, holds the batch for **1 hour**, and then pays.

**Brakes.** During that hour every signer service compares each pending batch with what its own node shows. If one
doesn't match, it halts the vault: **2 keys halt**, alone when a server holds 2 keys, or together with a peer that sees
the same mismatch. The way in can be paused the same way, with 2 keys. **Resuming needs 6.** A deposit address only
counts when it comes with a proof made with its own keys (`lib/depositproof.js`), so the coordinator can't pass off a
stranger's address as a deposit address.

**Who holds the keys today.** The team runs all 8 keys, as the bridge page says. They are not independent signers yet.
This code is published so anyone can read what the signers sign and check it, and so outside signers can be added later
by an upgrade.

## Requirements

- Node.js 22 or later.
- Two packages from npm: `@noble/curves` and `@noble/hashes` (version 2.4.0). Everything else is in the repository.

```bash
npm install
```

## Test

```bash
npm test
```

Runs the signer service and coordinator tests (`bridge/service/test`) and the key tool tests
(`bridge/release-service/test`). No network is used: the tests start small pretend servers on 127.0.0.1 and stop
them. It takes about 5 minutes.

## Run a signer with your own key

**1. Make the key on the machine that will sign.** Nothing secret is ever printed:

```bash
node bridge/release-service/bin/bridge.js make-signer-key --dir <key folder> --index <0-7> --who "<name of this machine>"
```

It writes the 24 words only into `<key folder>/signer-<index>.secret.json` (mode 600, folder 700), with a backup note
beside it, and prints the **public hand-in**: the ML-DSA-65 and SLH-DSA public keys and the Nostra address. It never
overwrites a key. Back the 24 words up on paper, at the machine's own console. A key written on paper earlier can be
typed in once instead, without being shown: `import-signer-words --dir … --index … --expect <the public hand-in>`.

See the public parts of a key file at any time, including its Ethereum address:

```bash
node bridge/release-service/bin/bridge.js signer-addresses --secret-file <key folder>/signer-<index>.secret.json
```

A new signer's public keys only count once they are in the Nostra node's rules and in the vault, by an upgrade.

**2. Write the settings.** Copy `examples/signer.example.json` next to `bridge/mainnet/deployment.json` and
`bridge/mainnet/pq-signers.json`, and fill in:

- `nostraApi`: **your own** Nostra node's API. A signer must never sign from someone else's node.
- `rhRpc`: a Robinhood Chain RPC. `reserve.check.extraFile` can name a file with more RPCs, one per line, and
  `minSources` says how many must agree.
- `keys`: your key file(s) and their signer numbers.
- `haltWith` (optional): the key that pays the gas of a halt (it needs a little ETH on Robinhood Chain).
- `peers`: the other signer services, needed for the brakes when a server holds only 1 key.
- `host` / `port`: where the coordinator asks. Keep it private (127.0.0.1, a firewall rule, WireGuard or an SSH
  tunnel), never open to everyone.

`feeCoins`, `minCoins`, `maxCoins` and `fromHeight` are **frozen on mainnet**: the service refuses to start with other
values, because changing them would renumber past bridge-outs (`lib/frozen.js`).

**3. Start it.**

```bash
node bridge/service/bin/signer.mjs <your signer.json>
```

The key file must be readable by its owner only, or the service refuses it. `examples/nostra-bridge-signer.service`
runs it under systemd with `LoadCredential`, so the service itself runs as an unprivileged user.

The coordinator is started the same way (`node bridge/service/bin/run.mjs <coordinator.json>`, example in
`examples/coordinator.example.json`). It reads its own keys (operator, payer, deposit seed) from `privateDir`.

## Check the released addresses yourself

Don't trust the values in this repository: read them from the chains.

**Vault v2 and the token.** The bridge page (https://bridge.nostra.sh/) names them:

| | Address (Robinhood Chain, chain id 4663) |
|---|---|
| Vault v2 | `0x3f44b762c7aABcFbc766149102e111d9B61cA1fB` |
| $NOSTRA token | `0xe3a0Ab7b487d1C3f7c60A18DD14eeEAFD42F4F77` |

The vault's source is verified on Blockscout:
https://robinhoodchain.blockscout.com/address/0x3f44b762c7aABcFbc766149102e111d9B61cA1fB

On its *Read contract* tab, check:

- `token()` is the $NOSTRA token above;
- `signers()` gives the same 8 addresses as `bridge/mainnet/deployment.json`;
- `RELEASE_SIGS` = 6, `HALT_SIGS` = 2, `RESUME_SIGS` = 6, `SIGNER_COUNT` = 8, `hold()` = 3600 (1 hour);
- `guardian()` is the guardian address in `deployment.json`.

**The vault's code.** The signer services refuse to sign for a vault whose runtime code is not the reviewed code.
Compare its keccak-256 with `codeHash` in `bridge/service/lib/frozen.js`:

```bash
curl -s https://rpc.mainnet.chain.robinhood.com -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_getCode","params":["0x3f44b762c7aABcFbc766149102e111d9B61cA1fB","latest"]}'
```

then hash the returned bytes with keccak-256 (for example `cast keccak <code>` from Foundry).

**The post-quantum signer set.** Every Nostra node shows its bridge rule at `GET /api/bridge`
(https://explorer.nostra.sh/api/bridge). Its `setId` is made from the 8 public keys in `bridge/mainnet/pq-signers.json`
with 6 of 8, pause 2, resume 6, and the vault's address. The test `bridge/service/test/reserve.test.js` (U2) rebuilds
it from those keys: `2894789e1c648e96e9520b5a2e4e76a6988ac129c9edc9f04814c7c674bf71e7`.

## Security

Report a vulnerability privately through this repository's *Security* tab (*Report a vulnerability*), not in a public
issue. See `SECURITY.md`.

## Licence

MIT, see `LICENSE`. The files in `bridge/service/vendor/` and `clavis/vendor/` keep their own MIT licences (`THIRD-PARTY-NOTICES.md`).
