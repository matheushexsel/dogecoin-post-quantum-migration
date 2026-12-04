# Dogecoin Post-Quantum Migration Proposal

**An independent, open proposal for making Dogecoin (DOGE) quantum-resistant, with a working reference implementation: hybrid ECDSA + post-quantum signatures, test vectors, a soft-fork simulator, an exposure scanner and a migration plan.**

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
- [Specification: exact formats and validation rules](docs/spec.md)
- [Migration plan and timeline](docs/migration-plan.md)
- [FAQ: is Dogecoin quantum safe?](docs/faq.md)
- [Sources and confidence levels](docs/sources.md)

## The code

The proposal is implemented as a Python reference, in the way Bitcoin improvement proposals ship reference code. It is for reviewing the rules, not for holding funds.

| Path | What it is |
|---|---|
| [`p2qh/slhdsa.py`](p2qh/slhdsa.py) | SLH-DSA-SHA2-128s (FIPS 205) in pure Python. Its output is byte-identical to an independent implementation. |
| [`p2qh/validate.py`](p2qh/validate.py) | The consensus rule for spending a P2QH output |
| [`p2qh/leaf.py`](p2qh/leaf.py), [`p2qh/tx.py`](p2qh/tx.py) | Leaves, Merkle tree, address, transaction and attestation formats, signature digest |
| [`p2qh/wallet.py`](p2qh/wallet.py) | Key derivation from one seed, signing |
| [`p2qh/chain.py`](p2qh/chain.py) | Block validator that runs a non-upgraded node and an upgraded node side by side |
| [`p2qh/exposure.py`](p2qh/exposure.py), [`tools/exposure_scan.py`](tools/exposure_scan.py) | Counts coins whose public key is already on-chain |
| [`tests/`](tests) | 58 tests and published [test vectors](tests/vectors.json) |
| [`docs/spec.md`](docs/spec.md) | Byte-level specification matching the code |

```bash
pip install -e ".[test]"
```

```bash
python -m p2qh demo
```

```bash
pytest -q
```

The demo migrates coins from a legacy address to a P2QH address, spends them with each algorithm, and shows a theft attempt being rejected by the upgraded node.

What the code is not: it is not a patch to Dogecoin Core, it is not constant-time, and it has not been audited. The exposure scanner's logic is tested on constructed transactions; its RPC loop has not yet been run against a live node.

## What it costs

Post-quantum signatures are large. These sizes are measured by [`tools/pq_tx_cost.py`](tools/pq_tx_cost.py) on real signed transactions (one input, two outputs), with a fee of 0.01 DOGE per kilobyte and one block per minute.

| Spend (1 input, 2 outputs) | Base bytes | Attestation bytes | Total | Fee (DOGE) | tx/s, no discount | tx/s, 75% discount |
|---|---:|---:|---:|---:|---:|---:|
| ECDSA P2PKH (today) | 225 | 0 | 225 | 0.0023 | 74.1 | 74.1 |
| P2QH: ECDSA + SLH-DSA-SHA2-128s | 137 | 8,028 | 8,165 | 0.0816 | 2.0 | 7.8 |
| P2QH: ECDSA + ML-DSA-44 | 137 | 3,876 | 4,013 | 0.0401 | 4.2 | 15.1 |

"No discount" counts every byte against today's 1 MB block. "75% discount" counts signature data at a quarter, as SegWit does, which allows up to 4 MB of data per block. The choice is discussed in the [proposal](docs/proposal-p2qh.md#capacity).

## How to contribute

Open an issue or pull request. Reviews from cryptographers, Dogecoin Core and libdogecoin contributors, wallet developers and exchanges are the most valuable. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Text is licensed under [CC BY 4.0](LICENSE). Code in `tools/` is licensed under MIT (see file headers and [LICENSE](LICENSE)).

---

Keywords: Dogecoin quantum resistant, Dogecoin post-quantum cryptography, DOGE quantum computing threat, is Dogecoin quantum safe, Dogecoin ECDSA secp256k1 Shor's algorithm, Dogecoin SLH-DSA ML-DSA Falcon, Dogecoin soft fork proposal, Q-Day cryptocurrency, NSA post-quantum advisory 2026.
