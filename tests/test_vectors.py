"""Checks the published test vectors, so other implementations can rely on them."""
import json
import os

import pytest

from p2qh.leaf import ALG_ECDSA_SLH_DSA_128S, Leaf, decode_address, root_from_path, script_pubkey
from p2qh.tx import Tx, TxOut, p2qh_sighash
from p2qh.validate import verify_p2qh_input
from p2qh.wallet import P2QHKey


@pytest.fixture(scope="module")
def vectors():
    with open(os.path.join(os.path.dirname(__file__), "vectors.json")) as handle:
        return json.load(handle)


def test_derivation_matches(vectors):
    key = P2QHKey.from_seed(bytes.fromhex(vectors["seed"]), vectors["index"])
    assert key.root.hex() == vectors["root"]
    assert key.address() == vectors["address_mainnet"]
    assert key.address("tdge") == vectors["address_testnet"]
    assert [leaf.serialize().hex() for leaf in key.leaves] == [v["serialized"] for v in vectors["leaves"]]


def test_leaves_commit_to_root(vectors):
    root = bytes.fromhex(vectors["root"])
    assert decode_address(vectors["address_mainnet"]) == root
    assert script_pubkey(root).hex() == vectors["script_pubkey"]
    for entry in vectors["leaves"]:
        leaf = Leaf.parse(bytes.fromhex(entry["serialized"]))
        assert leaf.alg_id == entry["alg_id"] and leaf.hash().hex() == entry["leaf_hash"]
        assert root_from_path(leaf.hash(), [bytes.fromhex(p) for p in entry["path"]]) == root


def test_spend_vectors_validate(vectors):
    spend = vectors["spend"]
    prevouts = [TxOut(spend["prevout_value"], bytes.fromhex(vectors["script_pubkey"]))]
    for name in ("attestation_slh_dsa", "attestation_ml_dsa_sample"):
        tx = Tx.parse(bytes.fromhex(spend["tx"]))
        assert tx.txid()[::-1].hex() == spend["txid"]
        tx.attestations = [bytes.fromhex(spend[name])]
        verify_p2qh_input(tx, 0, prevouts)
    for entry in vectors["leaves"]:
        digest = p2qh_sighash(tx, 0, prevouts, bytes.fromhex(entry["leaf_hash"]))
        assert digest.hex() == spend["sighash"][str(entry["alg_id"])]


def test_slh_dsa_attestation_is_reproducible(vectors):
    spend = vectors["spend"]
    key = P2QHKey.from_seed(bytes.fromhex(vectors["seed"]), vectors["index"])
    tx = Tx.parse(bytes.fromhex(spend["tx"]))
    prevouts = [TxOut(spend["prevout_value"], key.script_pubkey())]
    assert key.sign_input(tx, 0, prevouts, ALG_ECDSA_SLH_DSA_128S).hex() == spend["attestation_slh_dsa"]
