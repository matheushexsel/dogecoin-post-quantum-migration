# Migration plan for a quantum-resistant Dogecoin

Dates are relative because activation depends on review and community consensus. The order matters more than the dates.

## Phase 0: no consensus change (can start today)

| Action | Who |
|---|---|
| Never reuse addresses; sweep reused addresses to fresh ones | Wallets, exchanges, pools |
| Stop creating pay-to-public-key outputs, including in coinbase transactions | Miners, pools |
| Publish an exposure report: how many DOGE sit in outputs with a visible public key (`tools/exposure_scan.py` is a starting point) | Researchers, block explorers |
| Publish this proposal as a draft for the Dogecoin community's improvement process and collect review | Authors, core developers |
| Keep the libdogecoin commitment experiment going, and add a hash-based scheme alongside the lattice ones | libdogecoin contributors |
| Move wallet-to-server and exchange API connections to hybrid post-quantum TLS | Infrastructure operators |

The exposure report is the highest-value item. It turns an abstract risk into a number and tells exchanges which of their own cold wallets to move first.

## Phase 1: specification and testnet (target 6 to 12 months)

- Full specification with test vectors.
- Reference implementation in Dogecoin Core and libdogecoin.
- Independent cryptographic review and at least one implementation audit.
- Public testnet with wallets from at least two independent teams.
- Benchmarks of block validation on low-end hardware.

## Phase 2: soft fork activation (target 12 to 24 months)

- Miner signalling with a long lock-in period.
- Exchanges and custodians add P2QH deposits and withdrawals.
- Wallets default new receive addresses to P2QH.

## Phase 3: legacy sunset (announced years ahead)

Modelled on Bitcoin's BIP-361 discussion, in three steps, each with its own activation:

1. **No new legacy outputs.** Transactions may spend from legacy addresses but only pay to P2QH. Coins start flowing one way.
2. **Restrict ECDSA-only spends.** After a flag date, legacy outputs can no longer be spent with ECDSA alone.
3. **Rescue path.** Owners of coins whose public key was never revealed can still claim them by proving knowledge of the secret behind the address hash, through a commit-then-reveal transaction or a zero-knowledge proof of seed ownership. This needs research before it can be specified.

## The hard question: coins that never move

Lost coins and very old pay-to-public-key outputs cannot migrate. The community has to choose between leaving them spendable, which hands them to whoever builds the first capable machine, and freezing them, which breaks the expectation that valid coins stay valid. This document does not take a side. It recommends deciding early and in public, because the decision affects how urgent Phase 3 is.

## If a break is demonstrated before Phase 2

An emergency response would have to be faster and blunter: exchanges pause deposits, miners stop including spends from exposed public keys, and a rule similar to Phase 3 step 2 activates quickly. Writing that playbook in advance is part of Phase 0.
