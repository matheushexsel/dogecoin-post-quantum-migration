import pytest

from p2qh.encoding import (
    ParseError,
    Reader,
    base58check_decode,
    base58check_encode,
    bech32m_decode,
    bech32m_encode,
    compact_size,
)
from p2qh.leaf import address, decode_address


def test_bech32m_bip350_vector():
    addr = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
    hrp, version, program = bech32m_decode(addr)
    assert (hrp, version) == ("bc", 1)
    assert program.hex() == "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    assert bech32m_encode(hrp, version, program) == addr


def test_bech32m_rejects_corruption():
    addr = address(bytes(range(32)))
    assert decode_address(addr) == bytes(range(32))
    assert decode_address(addr.upper()) == bytes(range(32))
    for bad in (addr[:-1] + ("q" if addr[-1] != "q" else "p"), addr[:10] + addr[10].upper() + addr[11:]):
        with pytest.raises(ParseError):
            decode_address(bad)
    with pytest.raises(ParseError):
        decode_address(address(bytes(32), "tdge"))  # wrong network


def test_base58check_roundtrip():
    payload = bytes(range(20))
    text = base58check_encode(0x1E, payload)
    assert text.startswith("D")
    assert base58check_decode(text) == (0x1E, payload)
    with pytest.raises(ParseError):
        base58check_decode(text[:-1] + ("2" if text[-1] != "2" else "3"))


@pytest.mark.parametrize("n", [0, 252, 253, 65535, 65536, 2**32 - 1, 2**32])
def test_compact_size_roundtrip(n):
    assert Reader(compact_size(n)).compact_size() == n


def test_compact_size_must_be_canonical():
    with pytest.raises(ParseError):
        Reader(b"\xfd\x05\x00").compact_size()
