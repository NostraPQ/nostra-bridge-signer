# Security

This code signs and carries real bridge payouts between Robinhood Chain and the Nostra mainnet. Please report
problems in it privately.

## Reporting a problem

Use GitHub's private security advisories: open the **Security** tab of this repository and choose
**Report a vulnerability**. Please don't open a public issue for a security problem.

Say what you found and, if you can, how to reproduce it: the command, the settings, and what happened on which chain.
We will reply, fix it, and credit you in the advisory if you wish.

Examples of what we want to hear about:

- a way to get a payout from the vault, or NOSTRA issued on mainnet, without a matching lock or bridge-out;
- a way to be paid twice for one lock or one bridge-out, or to make a payout go to the wrong address;
- a way to make a signer service sign something its own node and RPC don't show;
- a way to stop the brakes (the halt and the pause) from working, or to make them halt a true batch;
- anything that prints, logs or sends a signer's key or 24 words.

Bugs that put no funds or keys at risk can go in a normal issue.

## What the signers rely on

- 6 of the 8 signer keys are needed to pay anything, on either side. 2 keys halt the vault or pause the way in; 6 resume.
- Each signer service reads both chains itself and signs only what it has seen there.
- The vault holds every payout back for 1 hour, during which any signer service that sees a mismatch halts it.
- The team runs all 8 keys today. Outside signers can be added later by an upgrade.

## Never send us

Never send a private key, a key file or the 24 words of any wallet or signer, in a report or anywhere else. Nobody on
the team will ever ask for them.
