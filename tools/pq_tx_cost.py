#!/usr/bin/env python3
"""Estimate the on-chain cost of post-quantum signatures on Dogecoin.

Compares today's ECDSA P2PKH spend with the hybrid (ECDSA + post-quantum)
spend sketched in docs/proposal-p2qh.md. All figures are estimates derived
from the published key/signature sizes in FIPS 204, FIPS 205 and the Falcon
specification; the framing constants are assumptions listed below.

Usage: python3 tools/pq_tx_cost.py [--markdown]
"""
import sys

# Dogecoin parameters
BLOCK_BYTES = 1_000_000      # maximum block size
BLOCK_SECONDS = 60           # target block interval
FEE_PER_KB = 0.01            # DOGE per 1000 bytes (recommended relay fee)

# Transaction framing (bytes)
TX_OVERHEAD = 10             # version, input/output counts, locktime
IN_BASE = 41                 # outpoint 36 + scriptSig length 1 + sequence 4
OUT_P2PKH = 34
OUT_P2QH = 43                # value 8 + length 1 + version 1 + push 1 + 32-byte root
ECDSA_SIG, ECDSA_PK = 72, 33
# Assumed P2QH attestation framing: leaf script (~40), one 32-byte Merkle
# sibling (two-leaf tree), length prefixes (~8).
P2QH_FRAMING = 40 + 32 + 8

# (name, family, public key bytes, signature bytes)
SCHEMES = [
    ("SLH-DSA-SHA2-128s", "hash-based", 32, 7856),
    ("SLH-DSA-SHA2-128f", "hash-based", 32, 17088),
    ("ML-DSA-44", "lattice", 1312, 2420),
    ("ML-DSA-65", "lattice", 1952, 3309),
    ("Falcon-512 (FN-DSA draft)", "lattice", 897, 666),
]


def tx_size(inputs, outputs, in_size, out_size):
    return TX_OVERHEAD + inputs * in_size + outputs * out_size


def rows():
    legacy_in = IN_BASE + 1 + ECDSA_SIG + 1 + ECDSA_PK
    out = [("ECDSA secp256k1 (today)", "elliptic curve", tx_size(1, 2, legacy_in, OUT_P2PKH))]
    for name, family, pk, sig in SCHEMES:
        hybrid_in = IN_BASE + ECDSA_SIG + ECDSA_PK + pk + sig + P2QH_FRAMING
        out.append((f"Hybrid ECDSA + {name}", family, tx_size(1, 2, hybrid_in, OUT_P2QH)))
    return out


def main():
    md = "--markdown" in sys.argv
    base = None
    if md:
        print("| Spend type (1 input, 2 outputs) | PQ family | Tx size (bytes) | vs today | Max tx/s | Fee (DOGE) |")
        print("|---|---|---:|---:|---:|---:|")
    for name, family, size in rows():
        base = base or size
        tps = BLOCK_BYTES / size / BLOCK_SECONDS
        fee = size / 1000 * FEE_PER_KB
        if md:
            print(f"| {name} | {family} | {size:,} | {size / base:.1f}x | {tps:.1f} | {fee:.4f} |")
        else:
            print(f"{name:42s} {family:15s} {size:7,d} B  {size / base:5.1f}x  {tps:6.1f} tx/s  {fee:.4f} DOGE")


if __name__ == "__main__":
    main()
