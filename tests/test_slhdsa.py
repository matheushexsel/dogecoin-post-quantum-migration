import hashlib

import pytest

from p2qh import slhdsa

SEEDS = (bytes([1]) * 16, bytes([2]) * 16, bytes([3]) * 16)


@pytest.fixture(scope="module")
def keypair():
    return slhdsa.keygen(*SEEDS)


@pytest.fixture(scope="module")
def signature(keypair):
    return slhdsa.sign(b"hello doge", keypair[0], b"P2QH")


def test_sizes(keypair, signature):
    assert slhdsa.SIG_BYTES == 7856
    assert (len(keypair[0]), len(keypair[1]), len(signature)) == (64, 32, 7856)


def test_known_answer(keypair, signature):
    # Values confirmed against the independent `slh-dsa` package (see below).
    assert keypair[1].hex() == "03030303030303030303030303030303d627c8bad26269965d3ad40ca4457a26"
    assert hashlib.sha256(signature).hexdigest() == (
        "6e80cfdc192f1da20990aa3618daaa10c5d8d8e742a2dbbacfa6c841d849dc6f"
    )


def test_verify_accepts_and_rejects(keypair, signature):
    _, pk = keypair
    assert slhdsa.verify(b"hello doge", signature, pk, b"P2QH")
    assert not slhdsa.verify(b"hello dog", signature, pk, b"P2QH")
    assert not slhdsa.verify(b"hello doge", signature, pk, b"")
    assert not slhdsa.verify(b"hello doge", signature[:-1], pk, b"P2QH")
    for position in (0, 20, 3000, 7855):
        bad = bytearray(signature)
        bad[position] ^= 1
        assert not slhdsa.verify(b"hello doge", bytes(bad), pk, b"P2QH")
    other_pk = slhdsa.keygen(SEEDS[0], SEEDS[1], bytes([4]) * 16)[1]
    assert not slhdsa.verify(b"hello doge", signature, other_pk, b"P2QH")


def test_randomized_signature_differs_and_verifies(keypair, signature):
    sk, pk = keypair
    randomized = slhdsa.sign(b"hello doge", sk, b"P2QH", addrnd=bytes([9]) * 16)
    assert randomized != signature
    assert slhdsa.verify(b"hello doge", randomized, pk, b"P2QH")


def test_matches_independent_implementation(keypair, signature):
    ref = pytest.importorskip("slhdsa")
    sk, pk = keypair
    ref_sk = ref.SecretKey((sk[:16], sk[16:32], sk[32:48], sk[48:]), ref.sha2_128s)
    ref_pk = ref.PublicKey.from_digest(pk, ref.sha2_128s)
    assert ref_sk.sign_pure(b"hello doge", False, b"P2QH") == signature
    assert ref_pk.verify_pure(b"hello doge", signature, b"P2QH")
    for i in range(5):
        msg = b"message %d" % i
        assert slhdsa.verify(msg, ref_sk.sign_pure(msg, True, b"P2QH"), pk, b"P2QH")
