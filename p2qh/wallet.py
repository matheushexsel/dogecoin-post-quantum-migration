"""Key derivation and signing for P2QH and legacy P2PKH outputs.

One seed restores every key. Post-quantum schemes have no public derivation,
so each index is derived directly from the seed with HMAC-SHA512.
"""
import hashlib
import hmac
from dataclasses import dataclass

from . import sigs
from .encoding import base58check_encode
from .hashes import hash160
from .leaf import (
    ALG_ECDSA_ML_DSA_44,
    ALG_ECDSA_SLH_DSA_128S,
    HRP_MAINNET,
    Leaf,
    address,
    merkle_root_and_paths,
    script_pubkey,
)
from .tx import Attestation, legacy_sighash_all, p2qh_sighash

DOGE_P2PKH_VERSION = 0x1E


def derive(seed, purpose, index):
    """64 bytes of key material for (purpose, index)."""
    if len(seed) < 16:
        raise ValueError("seed must be at least 16 bytes")
    msg = purpose.encode() + b"\x00" + index.to_bytes(4, "big")
    return hmac.new(b"P2QH seed v0", seed + msg, hashlib.sha512).digest()


def ecdsa_secret(seed, index, purpose="ecdsa"):
    return int.from_bytes(derive(seed, purpose, index)[:32], "big") % (sigs.SECP256K1_N - 1) + 1


@dataclass
class P2QHKey:
    """Keys and Merkle tree behind one P2QH address."""

    ecdsa_secret: int
    slh_sk: bytes
    mldsa_seed: bytes
    leaves: list
    paths: list
    root: bytes

    @classmethod
    def from_seed(cls, seed, index=0, algorithms=(ALG_ECDSA_SLH_DSA_128S, ALG_ECDSA_ML_DSA_44)):
        secret = ecdsa_secret(seed, index)
        ecdsa_pk = sigs.ecdsa_pubkey(secret)
        slh_sk, slh_pk = sigs.slh_keygen(derive(seed, "slh-dsa-sha2-128s", index)[:48])
        mldsa_seed, mldsa_pk = sigs.mldsa_keygen(derive(seed, "ml-dsa-44", index)[:32])
        pq_pk = {ALG_ECDSA_SLH_DSA_128S: slh_pk, ALG_ECDSA_ML_DSA_44: mldsa_pk}
        leaves = [Leaf(alg, ecdsa_pk, pq_pk[alg]) for alg in algorithms]
        root, paths = merkle_root_and_paths([leaf.hash() for leaf in leaves])
        return cls(secret, slh_sk, mldsa_seed, leaves, paths, root)

    def script_pubkey(self):
        return script_pubkey(self.root)

    def address(self, hrp=HRP_MAINNET):
        return address(self.root, hrp)

    def sign_input(self, tx, input_index, prevouts, alg_id=ALG_ECDSA_SLH_DSA_128S):
        """Returns the serialised attestation for one input, using leaf `alg_id`."""
        position = next((i for i, leaf in enumerate(self.leaves) if leaf.alg_id == alg_id), None)
        if position is None:
            raise ValueError("this address has no leaf for that algorithm")
        leaf = self.leaves[position]
        digest = p2qh_sighash(tx, input_index, prevouts, leaf.hash())
        if alg_id == ALG_ECDSA_SLH_DSA_128S:
            pq_sig = sigs.slh_sign(self.slh_sk, digest)
        else:
            pq_sig = sigs.mldsa_sign(self.mldsa_seed, digest)
        ecdsa_sig = sigs.ecdsa_sign(self.ecdsa_secret, digest)
        return Attestation(leaf, self.paths[position], ecdsa_sig, pq_sig).serialize()


@dataclass
class LegacyKey:
    """Today's pay-to-public-key-hash address, for migration tests."""

    secret: int

    @classmethod
    def from_seed(cls, seed, index=0):
        return cls(ecdsa_secret(seed, index, "legacy-p2pkh"))

    def pubkey(self):
        return sigs.ecdsa_pubkey(self.secret)

    def script_pubkey(self):
        return b"\x76\xa9\x14" + hash160(self.pubkey()) + b"\x88\xac"

    def address(self):
        return base58check_encode(DOGE_P2PKH_VERSION, hash160(self.pubkey()))

    def sign_input(self, tx, input_index):
        """Returns the scriptSig for a P2PKH input."""
        digest = legacy_sighash_all(tx, input_index, self.script_pubkey())
        der = sigs.ecdsa_compact_to_der(sigs.ecdsa_sign(self.secret, digest)) + b"\x01"
        pubkey = self.pubkey()
        return bytes([len(der)]) + der + bytes([len(pubkey)]) + pubkey
