# Threat model: quantum computers, AI-assisted cryptanalysis and Dogecoin

## What Dogecoin relies on

| Component | Primitive | Broken by a large quantum computer? |
|---|---|---|
| Transaction signatures | ECDSA on secp256k1 | Yes. Shor's algorithm recovers the private key from the public key. |
| Addresses | SHA-256 then RIPEMD-160 of the public key | No. Grover's algorithm gives only a quadratic speed-up. |
| Proof of work | Scrypt, merge-mined with Litecoin | No practical break. A quadratic speed-up is not a priority compared with signatures. |
| Transaction and block IDs | Double SHA-256 | No. |

The whole problem is the signature scheme. Everything in this proposal follows from that.

## Two kinds of attack

**Long-range attack.** The attacker has unlimited time. Any coin whose public key is already visible on the blockchain is a target. A public key is visible when:

- the output is pay-to-public-key (P2PK), common in early blocks and coinbase outputs;
- the address has been spent from at least once and still holds coins (address reuse), which is routine for exchanges, mining pools and tipping services;
- the public key was revealed off-chain, for example in a signed message or a multisig setup.

**Short-range attack.** The attacker sees a transaction in the mempool, where the public key is revealed, and must derive the private key and get a conflicting transaction mined before the original confirms. Dogecoin's one-minute blocks make this window shorter than Bitcoin's, but low fees make replacing a transaction cheap, and a miner-attacker can also reorganise recent blocks.

Hashed addresses that have never been spent from are safe against the long-range attack only. The moment their owner spends, they face the short-range attack. So hashing delays the problem; it does not solve it.

## What the December 2026 advisory changes

The advisory did not announce a break. What it changes for a project like Dogecoin is the planning assumption:

1. **Timelines are less predictable.** Estimates of when elliptic-curve cryptography falls were based on hardware progress. AI systems that find better algorithms can shorten the timeline without warning.
2. **Post-quantum algorithms are also under study.** Reports say AI-assisted research has touched the mathematics behind lattice schemes. No practical attack on ML-DSA or ML-KEM is public. Still, a blockchain cannot rotate keys in an afternoon, so it should not depend on one mathematical family.
3. **Migration takes years.** A soft fork needs design, review, implementation, miner and exchange adoption, and then every holder must move coins. Starting after a break is demonstrated is too late.

## Design consequences

- Use a **hybrid**: require ECDSA and a post-quantum signature together. A flaw in the new scheme then cannot make things worse than today.
- Prefer **hash-based signatures** (SLH-DSA) as the default. Their security reduces to the hash function, the best-understood assumption available.
- Build in **algorithm agility**, so a scheme can be added or disabled by a later soft fork without holders moving funds again.
- Avoid **stateful** hash-based schemes (XMSS, LMS) for user wallets. Reusing a one-time key after a backup restore leaks the private key.

## Out of scope

Wallet software supply chain, exchange custody, and TLS between wallets and servers matter and should move to hybrid ML-KEM key exchange, but they are not consensus matters and are not designed here.
