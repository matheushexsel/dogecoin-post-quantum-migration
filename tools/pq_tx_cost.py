#!/usr/bin/env python3
"""Measure the on-chain cost of P2QH spends on Dogecoin.

Builds and signs real transactions with the reference implementation (one
input, two outputs) and reports their size, the fee at the recommended rate
and the resulting capacity under two block size policies:

* no discount: base bytes + attestation bytes <= 1,000,000 (the provisional
  rule in p2qh/chain.py);
* 75% discount: 4 x base bytes + attestation bytes <= 4,000,000 (the rule
  SegWit uses for witness data).

Usage: python3 tools/pq_tx_cost.py [--markdown]
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from p2qh.leaf import ALG_ECDSA_ML_DSA_44, ALG_ECDSA_SLH_DSA_128S  # noqa: E402
from p2qh.tx import Tx, TxIn, TxOut  # noqa: E402
from p2qh.wallet import LegacyKey, P2QHKey  # noqa: E402

BLOCK_SECONDS = 60
FEE_PER_KB = 0.01  # DOGE per 1000 bytes
SEED = bytes(32)


def measure():
    legacy, key = LegacyKey.from_seed(SEED), P2QHKey.from_seed(SEED)
    rows = []

    tx = Tx(vin=[TxIn(b"\x01" * 32, 0)], vout=[TxOut(1, legacy.script_pubkey())] * 2)
    tx.vin[0].script_sig = legacy.sign_input(tx, 0)
    rows.append(("ECDSA P2PKH (today)", tx.base_size(), 0))

    for label, alg in (("P2QH: ECDSA + SLH-DSA-SHA2-128s", ALG_ECDSA_SLH_DSA_128S),
                       ("P2QH: ECDSA + ML-DSA-44", ALG_ECDSA_ML_DSA_44)):
        prevout = TxOut(3, key.script_pubkey())
        tx = Tx(vin=[TxIn(b"\x01" * 32, 0)], vout=[TxOut(1, key.script_pubkey())] * 2)
        tx.attestations = [key.sign_input(tx, 0, [prevout], alg)]
        rows.append((label, tx.base_size(), tx.attestation_size()))
    return rows


def main():
    markdown = "--markdown" in sys.argv
    if markdown:
        print("| Spend (1 input, 2 outputs) | Base bytes | Attestation bytes | Total | Fee (DOGE) | tx/s, no discount | tx/s, 75% discount |")
        print("|---|---:|---:|---:|---:|---:|---:|")
    for label, base, att in measure():
        total = base + att
        fee = total / 1000 * FEE_PER_KB
        plain = 1_000_000 / total / BLOCK_SECONDS
        discounted = 4_000_000 / (4 * base + att) / BLOCK_SECONDS
        if markdown:
            print(f"| {label} | {base:,} | {att:,} | {total:,} | {fee:.4f} | {plain:.1f} | {discounted:.1f} |")
        else:
            print(f"{label:34s} base {base:4d}  att {att:5d}  total {total:5d}  fee {fee:.4f}  {plain:5.1f} / {discounted:5.1f} tx/s")


if __name__ == "__main__":
    main()
