import copy

import pytest

from conftest import DOGE, make_spend
from p2qh import sigs
from p2qh.leaf import ALG_ECDSA_ML_DSA_44, ALG_ECDSA_SLH_DSA_128S, Leaf
from p2qh.tx import Attestation, TxOut
from p2qh.validate import ValidationError, verify_p2qh_input

ALGS = (ALG_ECDSA_SLH_DSA_128S, ALG_ECDSA_ML_DSA_44)


def with_att(tx, raw):
    tx = copy.deepcopy(tx)
    tx.attestations = [raw]
    return tx


def rebuilt(raw, **changes):
    att = Attestation.parse(raw)
    for name, value in changes.items():
        setattr(att, name, value)
    return att.serialize()


def assert_rejected(tx, prevouts, match, **kwargs):
    with pytest.raises(ValidationError, match=match):
        verify_p2qh_input(tx, 0, prevouts, **kwargs)


@pytest.mark.parametrize("alg", ALGS)
def test_valid_spend(signed, alg):
    tx, prevouts, atts = signed
    verify_p2qh_input(with_att(tx, atts[alg]), 0, prevouts)


@pytest.mark.parametrize("alg", ALGS)
def test_each_signature_is_required(signed, alg):
    tx, prevouts, atts = signed
    att = Attestation.parse(atts[alg])
    bad_ecdsa = bytearray(att.ecdsa_sig)
    bad_ecdsa[40] ^= 1
    assert_rejected(with_att(tx, rebuilt(atts[alg], ecdsa_sig=bytes(bad_ecdsa))), prevouts, "ECDSA")
    bad_pq = bytearray(att.pq_sig)
    bad_pq[100] ^= 1
    assert_rejected(with_att(tx, rebuilt(atts[alg], pq_sig=bytes(bad_pq))), prevouts, "post-quantum")


def test_high_s_ecdsa_signature_rejected(signed):
    tx, prevouts, atts = signed
    att = Attestation.parse(atts[ALG_ECDSA_ML_DSA_44])
    s = sigs.SECP256K1_N - int.from_bytes(att.ecdsa_sig[32:], "big")
    high_s = att.ecdsa_sig[:32] + s.to_bytes(32, "big")
    assert_rejected(with_att(tx, rebuilt(atts[ALG_ECDSA_ML_DSA_44], ecdsa_sig=high_s)), prevouts, "ECDSA")


def test_missing_attestation_and_nonempty_script_sig(signed):
    tx, prevouts, atts = signed
    assert_rejected(with_att(tx, b""), prevouts, "missing attestation")
    spend = with_att(tx, atts[ALG_ECDSA_ML_DSA_44])
    spend.vin[0].script_sig = b"\x51"
    assert_rejected(spend, prevouts, "scriptSig")


def test_trailing_bytes_and_truncation_rejected(signed):
    tx, prevouts, atts = signed
    raw = atts[ALG_ECDSA_ML_DSA_44]
    assert_rejected(with_att(tx, raw + b"\x00"), prevouts, "malformed")
    assert_rejected(with_att(tx, raw[:-1]), prevouts, "malformed")


def test_signature_commits_to_outputs_amounts_and_scripts(signed, other_key):
    tx, prevouts, atts = signed
    raw = atts[ALG_ECDSA_ML_DSA_44]
    changed = with_att(tx, raw)
    changed.vout[0].value -= 1
    assert_rejected(changed, prevouts, "ECDSA")
    changed = with_att(tx, raw)
    changed.vout[0].script_pubkey = other_key.script_pubkey()
    assert_rejected(changed, prevouts, "ECDSA")
    changed = with_att(tx, raw)
    changed.locktime = 5
    assert_rejected(changed, prevouts, "ECDSA")
    assert_rejected(with_att(tx, raw), [TxOut(prevouts[0].value + 1, prevouts[0].script_pubkey)], "ECDSA")


def test_attestation_cannot_be_replayed_on_another_input(key):
    tx, prevouts = make_spend(key, n_inputs=2)
    att0 = key.sign_input(tx, 0, prevouts, ALG_ECDSA_ML_DSA_44)
    att1 = key.sign_input(tx, 1, prevouts, ALG_ECDSA_ML_DSA_44)
    tx.attestations = [att0, att1]
    verify_p2qh_input(tx, 0, prevouts)
    verify_p2qh_input(tx, 1, prevouts)
    tx.attestations = [att1, att0]
    with pytest.raises(ValidationError):
        verify_p2qh_input(tx, 0, prevouts)


def test_key_from_another_address_rejected(signed, other_key):
    tx, prevouts, _ = signed
    foreign = other_key.sign_input(tx, 0, prevouts, ALG_ECDSA_ML_DSA_44)
    assert_rejected(with_att(tx, foreign), prevouts, "not committed")


def test_wrong_merkle_path_rejected(signed):
    tx, prevouts, atts = signed
    raw = atts[ALG_ECDSA_ML_DSA_44]
    assert_rejected(with_att(tx, rebuilt(raw, path=[])), prevouts, "not committed")
    assert_rejected(with_att(tx, rebuilt(raw, path=[bytes(32)])), prevouts, "not committed")


def test_unknown_and_mismatched_algorithm_rejected(signed):
    tx, prevouts, atts = signed
    att = Attestation.parse(atts[ALG_ECDSA_ML_DSA_44])
    unknown = Leaf(0x7F, att.leaf.ecdsa_pk, att.leaf.pq_pk)
    assert_rejected(with_att(tx, rebuilt(atts[ALG_ECDSA_ML_DSA_44], leaf=unknown)), prevouts, "unknown algorithm")
    relabelled = Leaf(ALG_ECDSA_SLH_DSA_128S, att.leaf.ecdsa_pk, att.leaf.pq_pk)
    assert_rejected(with_att(tx, rebuilt(atts[ALG_ECDSA_ML_DSA_44], leaf=relabelled)), prevouts, "length")


def test_disabled_algorithm_falls_back_to_other_leaf(signed):
    """If lattices were broken, a soft fork disables 0x02 and owners spend through 0x01."""
    tx, prevouts, atts = signed
    disabled = frozenset({ALG_ECDSA_ML_DSA_44})
    assert_rejected(with_att(tx, atts[ALG_ECDSA_ML_DSA_44]), prevouts, "disabled", disabled=disabled)
    verify_p2qh_input(with_att(tx, atts[ALG_ECDSA_SLH_DSA_128S]), 0, prevouts, disabled=disabled)


def test_non_p2qh_prevout_rejected(signed, legacy):
    tx, _, atts = signed
    prevouts = [TxOut(10 * DOGE, legacy.script_pubkey())]
    assert_rejected(with_att(tx, atts[ALG_ECDSA_ML_DSA_44]), prevouts, "not P2QH")
