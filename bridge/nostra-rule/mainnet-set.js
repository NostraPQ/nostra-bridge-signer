// Mainnet's signer set: how many keys, and how many of them release, pause and resume.
// The one place these numbers live for the key tool: `bridge.js check-signers` computes the set id with them. The node's
// rules.js holds the same numbers.
//
// 16 Dec 2026: 8 keys. A release needs 6, a pause 2, a resume 6. Everything else (wait 30, 50,000,000 N per 1,440 blocks, no end) is the rule's DEFAULTS.
export const MAINNET_SET = Object.freeze({ count: 8, threshold: 6, pause: 2, resume: 6 });
