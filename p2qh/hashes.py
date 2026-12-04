"""Hash helpers shared by the P2QH modules."""
import hashlib


def sha256(data):
    return hashlib.sha256(data).digest()


def dsha256(data):
    return sha256(sha256(data))


def hash160(data):
    try:
        ripemd = hashlib.new("ripemd160")
    except ValueError as exc:  # OpenSSL built without the legacy provider
        raise RuntimeError("this Python build lacks RIPEMD-160, needed for legacy addresses") from exc
    ripemd.update(sha256(data))
    return ripemd.digest()


def tagged_hash(tag, data):
    """BIP-340 style tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data)."""
    tag_hash = sha256(tag.encode())
    return sha256(tag_hash + tag_hash + data)
