# Dogecoin Post-Quantum Migration Proposal

**An independent, open proposal for making Dogecoin (DOGE) quantum-resistant: threat model, a hybrid post-quantum signature design, a phased migration plan, and a cost calculator.**

> **Status: unofficial community draft.** This repository is not affiliated with, endorsed by, or reviewed by the Dogecoin Foundation or the Dogecoin Core developers. It is a proposal for discussion. It was drafted with AI assistance and has not been audited by cryptographers. Nothing here is financial advice.

🇧🇷 [Leia em português](README.pt-BR.md)

## Why this exists

On December 2, 2026 the US National Security Agency urged operators of national security systems to accelerate their migration to post-quantum cryptography, citing discoveries disclosed by frontier AI companies. Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle publicly backed the guidance. According to press reports, the NSA said the discoveries pose no immediate or widespread threat, and it did not name the affected algorithms. See [docs/sources.md](docs/sources.md) for what is and is not confirmed.

Dogecoin secures every coin with ECDSA over the secp256k1 elliptic curve, the family of cryptography that a large quantum computer running Shor's algorithm would break. Among the largest cryptocurrencies, Dogecoin is the one where an outside proposal is most useful:

| Reason | Detail |
|---|---|
| No published migration roadmap | Bitcoin has BIP-360 and BIP-361 drafts, Ethereum, XRP Ledger and Solana have dated targets. Dogecoin has an experimental prototype and no timeline. |
| The prototype does not protect funds | The 2026 mainnet experiment attaches a post-quantum proof to a transaction through `OP_RETURN`. Consensus still accepts a plain ECDSA signature, so a forged ECDSA signature still spends the coins. |
| The prototype leans on lattice schemes | Falcon-512 and Dilithium2 are lattice-based. Reports say part of the new AI-assisted research concerns the mathematics behind lattice cryptography. No practical attack on the NIST standards has been shown, but a single-family bet is now harder to justify. |
| Bitcoin's design cannot be copied directly | BIP-360 builds on SegWit and Taproot. Dogecoin has activated neither, so it needs its own design. |
| Small core team, large value at stake | One of the largest cryptocurrencies by market value, maintained by a handful of volunteers benefits from concrete, reviewable drafts. |

## What is proposed

1. **Now, no consensus change:** stop address reuse in wallets, stop creating pay-to-public-key outputs, publish an exposure audit of coins whose public keys are already on-chain.
2. **Soft fork, new output type (P2QH):** an output that commits to a Merkle root of spending conditions. Each spend requires **both** an ECDSA signature **and** a post-quantum signature, so funds stay safe if either one holds.
3. **Hash-based default, lattice optional:** SLH-DSA (FIPS 205) as the conservative default because its security rests only on hash functions; ML-DSA (FIPS 204) as a smaller optional leaf. Any algorithm can be disabled later without moving coins.
4. **Legacy sunset:** after a long, announced window, stop new sends to legacy addresses, then restrict ECDSA-only spends, with a rescue path for coins whose public key was never revealed.

Read the full documents:

- [Threat model: how quantum computers and AI-assisted cryptanalysis affect Dogecoin](docs/threat-model.md)
- [Proposal: Pay-to-Quantum-Resistant-Hash (P2QH) for Dogecoin](docs/proposal-p2qh.md)
- [Migration plan and timeline](docs/migration-plan.md)
- [FAQ: is Dogecoin quantum safe?](docs/faq.md)
- [Sources and confidence levels](docs/sources.md)

## What it costs

Post-quantum signatures are large. The table is produced by [`tools/pq_tx_cost.py`](tools/pq_tx_cost.py) for a simple payment with one input and two outputs, a 1 MB block every minute, and a fee of 0.01 DOGE per kilobyte. The framing sizes for the new output type are assumptions documented in the script.

| Spend type (1 input, 2 outputs) | PQ family | Tx size (bytes) | vs today | Max tx/s | Fee (DOGE) |
|---|---|---:|---:|---:|---:|
| ECDSA secp256k1 (today) | elliptic curve | 226 | 1.0x | 73.7 | 0.0023 |
| Hybrid ECDSA + SLH-DSA-SHA2-128s | hash-based | 8,210 | 36.3x | 2.0 | 0.0821 |
| Hybrid ECDSA + SLH-DSA-SHA2-128f | hash-based | 17,442 | 77.2x | 1.0 | 0.1744 |
| Hybrid ECDSA + ML-DSA-44 | lattice | 4,054 | 17.9x | 4.1 | 0.0405 |
| Hybrid ECDSA + ML-DSA-65 | lattice | 5,583 | 24.7x | 3.0 | 0.0558 |
| Hybrid ECDSA + Falcon-512 (FN-DSA draft) | lattice | 1,885 | 8.3x | 8.8 | 0.0189 |

The conservative hash-based option cuts on-chain capacity to about 2 transactions per second at today's block size. That trade-off, and the options for softening it, are discussed in the [proposal](docs/proposal-p2qh.md#capacity).

```bash
python3 tools/pq_tx_cost.py
```

## How to contribute

Open an issue or pull request. Reviews from cryptographers, Dogecoin Core and libdogecoin contributors, wallet developers and exchanges are the most valuable. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Text is licensed under [CC BY 4.0](LICENSE). Code in `tools/` is licensed under MIT (see file headers and [LICENSE](LICENSE)).

---

Keywords: Dogecoin quantum resistant, Dogecoin post-quantum cryptography, DOGE quantum computing threat, is Dogecoin quantum safe, Dogecoin ECDSA secp256k1 Shor's algorithm, Dogecoin SLH-DSA ML-DSA Falcon, Dogecoin soft fork proposal, Q-Day cryptocurrency, NSA post-quantum advisory 2026.
