import copy

import pytest

from conftest import DOGE
from p2qh.chain import Node, attestation_commitment, build_block, commitment_script, find_commitment, make_coinbase
from p2qh.leaf import ALG_ECDSA_ML_DSA_44
from p2qh.tx import Tx, TxIn, TxOut
from p2qh.validate import ValidationError

FUNDING = (b"\x11" * 32, 0)


def nodes(legacy):
    pair = Node(upgraded=False), Node(upgraded=True)
    for node in pair:
        node.add_utxo(*FUNDING, TxOut(1000 * DOGE, legacy.script_pubkey()))
    return pair


def migration(legacy, key):
    tx = Tx(vin=[TxIn(*FUNDING)], vout=[TxOut(999 * DOGE, key.script_pubkey())])
    tx.vin[0].script_sig = legacy.sign_input(tx, 0)
    return tx


def p2qh_spend(key, parent, alg=ALG_ECDSA_ML_DSA_44):
    prevout = parent.vout[0]
    tx = Tx(vin=[TxIn(parent.txid(), 0)], vout=[TxOut(prevout.value - DOGE, key.script_pubkey())])
    tx.attestations = [key.sign_input(tx, 0, [prevout], alg)]
    return tx


@pytest.fixture
def migrated(legacy, key):
    old, new = nodes(legacy)
    tx = migration(legacy, key)
    for node in (old, new):
        node.accept_block(build_block(1, [tx]))
    return old, new, tx


def test_migration_and_spend_accepted_by_both_nodes(migrated, key):
    old, new, tx = migrated
    spend = p2qh_spend(key, tx)
    block = build_block(2, [spend])
    old.accept_block(block)
    new.accept_block(block)
    assert old.utxos == new.utxos
    assert (spend.txid(), 0) in new.utxos


def test_legacy_spend_with_wrong_key_rejected_by_both(legacy, key):
    from p2qh.wallet import LegacyKey

    tx = Tx(vin=[TxIn(*FUNDING)], vout=[TxOut(999 * DOGE, key.script_pubkey())])
    tx.vin[0].script_sig = LegacyKey.from_seed(b"thief" * 4).sign_input(tx, 0)
    for node in nodes(legacy):
        with pytest.raises(ValidationError):
            node.accept_block(build_block(1, [tx]))


def test_theft_without_attestation_is_a_soft_fork_violation(migrated, legacy):
    old, new, tx = migrated
    theft = Tx(vin=[TxIn(tx.txid(), 0)], vout=[TxOut(998 * DOGE, legacy.script_pubkey())])
    block = build_block(2, [theft])
    with pytest.raises(ValidationError, match="missing attestation"):
        new.accept_block(block)
    old.accept_block(block)  # legacy nodes rely on upgraded miners, as with every soft fork


def test_commitment_is_required_and_checked(migrated, key):
    _, new, tx = migrated
    spend = p2qh_spend(key, tx)
    without = [make_coinbase(2, [TxOut(0, b"\x51")]), spend]
    with pytest.raises(ValidationError, match="commitment"):
        new.accept_block(without)
    wrong = [make_coinbase(2, [TxOut(0, b"\x51"), TxOut(0, commitment_script(bytes(32)))]), spend]
    with pytest.raises(ValidationError, match="commitment"):
        new.accept_block(wrong)
    good = build_block(2, [spend])
    assert find_commitment(good[0]) == attestation_commitment(good)
    new.accept_block(good)


def test_commitment_binds_attestation_bytes(migrated, key):
    """A relay cannot swap in a different valid attestation without changing the block."""
    _, new, tx = migrated
    spend = p2qh_spend(key, tx)
    block = build_block(2, [spend])
    swapped = copy.deepcopy(spend)
    swapped.attestations = [key.sign_input(spend, 0, [tx.vout[0]], ALG_ECDSA_ML_DSA_44)]
    assert swapped.attestations != spend.attestations  # ML-DSA signing is randomised
    assert swapped.txid() == spend.txid()
    with pytest.raises(ValidationError, match="commitment"):
        new.accept_block([block[0], swapped])


def test_attestation_on_legacy_input_rejected(legacy, key):
    _, new = nodes(legacy)
    tx = migration(legacy, key)
    tx.attestations = [b"\x00"]
    with pytest.raises(ValidationError, match="non-P2QH"):
        new.accept_block(build_block(1, [tx]))


def test_double_spend_and_inflation_rejected(migrated, key):
    _, new, tx = migrated
    spend = p2qh_spend(key, tx)
    with pytest.raises(ValidationError, match="missing or spent"):
        new.accept_block(build_block(2, [spend, spend]))
    inflate = Tx(vin=[TxIn(tx.txid(), 0)], vout=[TxOut(2000 * DOGE, key.script_pubkey())])
    inflate.attestations = [key.sign_input(inflate, 0, [tx.vout[0]], ALG_ECDSA_ML_DSA_44)]
    with pytest.raises(ValidationError, match="exceed"):
        new.accept_block(build_block(2, [inflate]))
    new.accept_block(build_block(2, [spend]))


def test_failed_block_leaves_state_unchanged(migrated, legacy):
    _, new, tx = migrated
    before = dict(new.utxos)
    theft = Tx(vin=[TxIn(tx.txid(), 0)], vout=[TxOut(1, legacy.script_pubkey())])
    with pytest.raises(ValidationError):
        new.accept_block(build_block(2, [theft]))
    assert new.utxos == before and new.height == 1


def test_total_size_limit_counts_attestations(migrated, key, monkeypatch):
    import p2qh.chain as chain

    _, new, tx = migrated
    spend = p2qh_spend(key, tx)
    monkeypatch.setattr(chain, "MAX_BLOCK_TOTAL_BYTES", spend.base_size() + spend.attestation_size())
    with pytest.raises(ValidationError, match="total size"):
        new.accept_block(build_block(2, [spend]))
