// The MAINNET bridge's settings that must never change (20 Dec 2026). Bridge-out numbers are not stored: every
// service recomputes them from all kept payments with TODAY's feeCoins, minCoins, maxCoins and fromHeight. Changing any of them
// renumbers past bridge-outs, and the vault then pays some twice and others never. So the coordinator and every signer service
// refuse to start on mainnet unless these are exactly the values below. Changing them needs a code change that numbers from a
// stated height on (old values below it, new above) and stores each number.
// Pinned for the way back's own check (lib/scan.js): the payout account, and the block where the reserve took over from it (node
// 1.2.0): since then it pays nothing, and nobody may move its coins or those of the deposit addresses.
// Also pinned: the vault's code (keccak-256 of its runtime code on Robinhood Chain, read 20 Dec 2026), for lib/lockcheck.js.
export const MAINNET = Object.freeze({
  vault: '0x3f44b762c7aabcfbc766149102e111d9b61ca1fb',
  chainId: 4663,
  feeCoins: 20,
  minCoins: 50,
  maxCoins: 500_000,
  fromHeight: 5650,
  payer: '0xda4cbfd5a9371cc1ae204e1d1b837e9c71fcc540f9bc2bebcb3ff49e2b17ceda',
  payerUntil: 7369,
  codeHash: '0x706fb1dd00bfcd1d688216ecb4c3162953adad1819ac5fbe8ba084ecd768e8ab',
});

export const isMainnet = vault => String(vault).toLowerCase() === MAINNET.vault;

// Throws (the service doesn't start) when a mainnet service's renumbering settings differ from the frozen ones.
export function checkFrozen(params, vault) {
  if (!isMainnet(vault)) return;
  for (const k of ['feeCoins', 'minCoins', 'maxCoins', 'fromHeight']) {
    if (params[k] !== MAINNET[k]) throw new Error(`STOPPED: ${k} is ${params[k]}, but the mainnet bridge's ${k} is frozen at ${MAINNET[k]}. Changing it renumbers past bridge-outs and the vault pays some twice.`);
  }
}
