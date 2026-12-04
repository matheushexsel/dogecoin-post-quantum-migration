"""Signature back ends: ECDSA secp256k1, SLH-DSA-SHA2-128s and ML-DSA-44.

ECDSA and ML-DSA come from the `cryptography` package. SLH-DSA uses the
pure Python implementation in this package for verification, and the faster
`slh-dsa` package for signing when it is installed (both produce identical
deterministic signatures; the test suite checks this).
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)

from . import slhdsa

try:  # optional accelerator
    import slhdsa as _fast_slhdsa
except ImportError:  # pragma: no cover
    _fast_slhdsa = None

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
PQ_CONTEXT = b"P2QH"
_CURVE = ec.SECP256K1()
_PREHASHED = Prehashed(hashes.SHA256())

# --- ECDSA -----------------------------------------------------------------

ECDSA_PK_BYTES = 33
ECDSA_SIG_BYTES = 64


def ecdsa_pubkey(secret):
    key = ec.derive_private_key(secret, _CURVE)
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )


def ecdsa_sign(secret, digest):
    """Deterministic (RFC 6979) low-S signature over a 32-byte digest, as r || s."""
    key = ec.derive_private_key(secret, _CURVE)
    der = key.sign(digest, ec.ECDSA(_PREHASHED, deterministic_signing=True))
    r, s = decode_dss_signature(der)
    if s > SECP256K1_N // 2:
        s = SECP256K1_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_verify(pubkey, digest, sig, require_low_s=True):
    if len(pubkey) != ECDSA_PK_BYTES or len(sig) != ECDSA_SIG_BYTES or len(digest) != 32:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < SECP256K1_N and 0 < s < SECP256K1_N):
        return False
    if require_low_s and s > SECP256K1_N // 2:
        return False
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, pubkey)
        key.verify(encode_dss_signature(r, s), digest, ec.ECDSA(_PREHASHED))
    except (InvalidSignature, ValueError):
        return False
    return True


def ecdsa_der_to_compact(der):
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_compact_to_der(sig):
    return encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))


# --- SLH-DSA-SHA2-128s -----------------------------------------------------

SLH_PK_BYTES = slhdsa.PK_BYTES
SLH_SIG_BYTES = slhdsa.SIG_BYTES


def slh_keygen(seed48):
    """Deterministic key pair from 48 bytes: SK.seed || SK.prf || PK.seed."""
    if len(seed48) != 48:
        raise ValueError("SLH-DSA seed must be 48 bytes")
    return slhdsa.keygen(seed48[:16], seed48[16:32], seed48[32:])


def slh_sign(sk, msg):
    if _fast_slhdsa is not None:
        key = _fast_slhdsa.SecretKey((sk[:16], sk[16:32], sk[32:48], sk[48:]), _fast_slhdsa.sha2_128s)
        return key.sign_pure(msg, False, PQ_CONTEXT)
    return slhdsa.sign(msg, sk, PQ_CONTEXT)


def slh_verify(pk, msg, sig):
    return slhdsa.verify(msg, sig, pk, PQ_CONTEXT)


# --- ML-DSA-44 -------------------------------------------------------------

MLDSA_PK_BYTES = 1312
MLDSA_SIG_BYTES = 2420


def mldsa_keygen(seed32):
    """Returns (seed, public_key); the 32-byte seed is the private key."""
    key = mldsa.MLDSA44PrivateKey.from_seed_bytes(seed32)
    return seed32, key.public_key().public_bytes_raw()


def mldsa_sign(seed32, msg):
    return mldsa.MLDSA44PrivateKey.from_seed_bytes(seed32).sign(msg, PQ_CONTEXT)


def mldsa_verify(pk, msg, sig):
    if len(pk) != MLDSA_PK_BYTES or len(sig) != MLDSA_SIG_BYTES:
        return False
    try:
        mldsa.MLDSA44PublicKey.from_public_bytes(pk).verify(sig, msg, PQ_CONTEXT)
    except (InvalidSignature, ValueError):
        return False
    return True
