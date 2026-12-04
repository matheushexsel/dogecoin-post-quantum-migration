"""Serialisation primitives and address encodings (Bech32m, Base58Check)."""
from .hashes import dsha256


class ParseError(ValueError):
    pass


def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


class Reader:
    """Strict cursor over a byte string."""

    def __init__(self, data):
        self.data = bytes(data)
        self.pos = 0

    def read(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise ParseError("unexpected end of data")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def uint(self, n):
        return int.from_bytes(self.read(n), "little")

    def compact_size(self):
        first = self.uint(1)
        if first < 0xFD:
            return first
        width = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        value = self.uint(width)
        if value < {2: 0xFD, 4: 0x10000, 8: 0x100000000}[width]:
            raise ParseError("non-canonical compact size")
        return value

    def var_bytes(self):
        return self.read(self.compact_size())

    def done(self):
        return self.pos == len(self.data)

    def expect_done(self):
        if not self.done():
            raise ParseError("trailing bytes")


def var_bytes(data):
    return compact_size(len(data)) + data


# --- Bech32m (BIP-350) -----------------------------------------------------

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3


def _polymod(values):
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convert_bits(data, from_bits, to_bits, pad):
    acc = bits = 0
    out = []
    max_v = (1 << to_bits) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            raise ParseError("invalid data value")
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            out.append((acc >> bits) & max_v)
    if pad:
        if bits:
            out.append((acc << (to_bits - bits)) & max_v)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & max_v):
        raise ParseError("invalid padding")
    return out


def bech32m_encode(hrp, version, program):
    data = [version] + _convert_bits(program, 8, 5, True)
    polymod = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ _BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in data + checksum)


def bech32m_decode(address):
    """Returns (hrp, version, program)."""
    if address.lower() != address and address.upper() != address:
        raise ParseError("mixed case")
    address = address.lower()
    pos = address.rfind("1")
    if pos < 1 or pos + 7 > len(address) or len(address) > 90:
        raise ParseError("malformed address")
    hrp, payload = address[:pos], address[pos + 1:]
    if any(c not in _CHARSET for c in payload):
        raise ParseError("invalid character")
    data = [_CHARSET.index(c) for c in payload]
    if _polymod(_hrp_expand(hrp) + data) != _BECH32M_CONST:
        raise ParseError("bad checksum")
    return hrp, data[0], bytes(_convert_bits(data[1:-6], 5, 8, False))


# --- Base58Check (legacy Dogecoin addresses) --------------------------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check_encode(version, payload):
    raw = bytes([version]) + payload
    raw += dsha256(raw)[:4]
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, rem = divmod(n, 58)
        out = _B58[rem] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def base58check_decode(text):
    """Returns (version, payload)."""
    n = 0
    for c in text:
        if c not in _B58:
            raise ParseError("invalid base58 character")
        n = n * 58 + _B58.index(c)
    pad = len(text) - len(text.lstrip("1"))
    raw = b"\0" * pad + n.to_bytes((n.bit_length() + 7) // 8, "big")
    if len(raw) < 5 or dsha256(raw[:-4])[:4] != raw[-4:]:
        raise ParseError("bad checksum")
    return raw[0], raw[1:-4]
