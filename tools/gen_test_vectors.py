#!/usr/bin/env python3
"""Regenerate tests/vectors.json from the reference implementation."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from p2qh.leaf import ALG_ECDSA_ML_DSA_44, ALG_ECDSA_SLH_DSA_128S  # noqa: E402
from p2qh.tx import Tx, TxIn, TxOut, p2qh_sighash  # noqa: E402
from p2qh.wallet import P2QHKey  # noqa: E402

SEED = bytes(range(32))


def main():
    key = P2QHKey.from_seed(SEED)
    prevout = TxOut(1_000_000_000, key.script_pubkey())
    tx = Tx(vin=[TxIn(bytes([0xAB]) * 32, 1)], vout=[TxOut(900_000_000, key.script_pubkey())], locktime=7)
    vectors = {
        "comment": "P2QH draft 0.1 test vectors. SLH-DSA and ECDSA signatures are deterministic; "
                   "the ML-DSA attestation is one valid sample (ML-DSA signing is randomised).",
        "seed": SEED.hex(),
        "index": 0,
        "leaves": [
            {"alg_id": leaf.alg_id, "serialized": leaf.serialize().hex(), "leaf_hash": leaf.hash().hex(),
             "path": [p.hex() for p in path]}
            for leaf, path in zip(key.leaves, key.paths)
        ],
        "root": key.root.hex(),
        "script_pubkey": key.script_pubkey().hex(),
        "address_mainnet": key.address(),
        "address_testnet": key.address("tdge"),
        "spend": {
            "prevout_value": prevout.value,
            "tx": tx.serialize().hex(),
            "txid": tx.txid()[::-1].hex(),
            "sighash": {str(leaf.alg_id): p2qh_sighash(tx, 0, [prevout], leaf.hash()).hex() for leaf in key.leaves},
            "attestation_slh_dsa": key.sign_input(tx, 0, [prevout], ALG_ECDSA_SLH_DSA_128S).hex(),
            "attestation_ml_dsa_sample": key.sign_input(tx, 0, [prevout], ALG_ECDSA_ML_DSA_44).hex(),
        },
    }
    path = os.path.join(os.path.dirname(__file__), "..", "tests", "vectors.json")
    with open(path, "w") as handle:
        json.dump(vectors, handle, indent=1)
        handle.write("\n")
    print("wrote", os.path.normpath(path))


if __name__ == "__main__":
    main()
