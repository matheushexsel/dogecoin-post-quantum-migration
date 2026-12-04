"""Consensus rules for spending a P2QH output."""
from . import sigs
from .encoding import ParseError
from .leaf import (
    ALG_ECDSA_ML_DSA_44,
    ALG_ECDSA_SLH_DSA_128S,
    ALGORITHMS,
    program_from_script,
    root_from_path,
)
from .tx import Attestation, p2qh_sighash


class ValidationError(Exception):
    pass


# Algorithm identifiers a later soft fork has switched off. Empty at activation.
DISABLED_ALGORITHMS = frozenset()


def verify_p2qh_input(tx, input_index, prevouts, disabled=DISABLED_ALGORITHMS):
    """Raises ValidationError unless input `input_index` validly spends a P2QH output."""
    program = program_from_script(prevouts[input_index].script_pubkey)
    if program is None:
        raise ValidationError("previous output is not P2QH")
    if tx.vin[input_index].script_sig:
        raise ValidationError("scriptSig must be empty for P2QH inputs")
    raw = tx.attestations[input_index] if input_index < len(tx.attestations) else b""
    if not raw:
        raise ValidationError("missing attestation")
    try:
        att = Attestation.parse(raw)
    except ParseError as exc:
        raise ValidationError("malformed attestation: %s" % exc) from exc

    leaf = att.leaf
    if leaf.alg_id not in ALGORITHMS:
        raise ValidationError("unknown algorithm identifier")
    if leaf.alg_id in disabled:
        raise ValidationError("algorithm disabled")
    _, pq_pk_len, pq_sig_len = ALGORITHMS[leaf.alg_id]
    if len(leaf.pq_pk) != pq_pk_len or len(att.pq_sig) != pq_sig_len:
        raise ValidationError("wrong post-quantum key or signature length")

    leaf_hash = leaf.hash()
    if root_from_path(leaf_hash, att.path) != program:
        raise ValidationError("leaf is not committed to by the output")

    digest = p2qh_sighash(tx, input_index, prevouts, leaf_hash)
    if not sigs.ecdsa_verify(leaf.ecdsa_pk, digest, att.ecdsa_sig):
        raise ValidationError("invalid ECDSA signature")
    if leaf.alg_id == ALG_ECDSA_SLH_DSA_128S:
        ok = sigs.slh_verify(leaf.pq_pk, digest, att.pq_sig)
    elif leaf.alg_id == ALG_ECDSA_ML_DSA_44:
        ok = sigs.mldsa_verify(leaf.pq_pk, digest, att.pq_sig)
    else:  # pragma: no cover - guarded by the ALGORITHMS check above
        ok = False
    if not ok:
        raise ValidationError("invalid post-quantum signature")
