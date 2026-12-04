"""Dogecoin transactions, P2QH attestations and the P2QH signature digest."""
from dataclasses import dataclass, field

from .encoding import ParseError, Reader, compact_size, var_bytes
from .hashes import dsha256, sha256, tagged_hash
from .leaf import MAX_PATH_LEN, Leaf

SIGHASH_EPOCH = 0x00
SIGHASH_ALL = 0x00
MAX_ATTESTATION_BYTES = 20_000


@dataclass
class TxIn:
    txid: bytes  # internal byte order
    vout: int
    script_sig: bytes = b""
    sequence: int = 0xFFFFFFFF

    def outpoint(self):
        return self.txid + self.vout.to_bytes(4, "little")

    def serialize(self):
        return self.outpoint() + var_bytes(self.script_sig) + self.sequence.to_bytes(4, "little")


@dataclass
class TxOut:
    value: int  # koinu (1 DOGE = 100,000,000 koinu)
    script_pubkey: bytes

    def serialize(self):
        return self.value.to_bytes(8, "little") + var_bytes(self.script_pubkey)


@dataclass
class Attestation:
    """Data that authorises spending one P2QH input."""

    leaf: Leaf
    path: list
    ecdsa_sig: bytes
    pq_sig: bytes

    def serialize(self):
        return (
            var_bytes(self.leaf.serialize())
            + compact_size(len(self.path))
            + b"".join(self.path)
            + var_bytes(self.ecdsa_sig)
            + var_bytes(self.pq_sig)
        )

    @classmethod
    def parse(cls, data):
        if len(data) > MAX_ATTESTATION_BYTES:
            raise ParseError("attestation too large")
        reader = Reader(data)
        leaf = Leaf.parse(reader.var_bytes())
        count = reader.compact_size()
        if count > MAX_PATH_LEN:
            raise ParseError("Merkle path too long")
        path = [reader.read(32) for _ in range(count)]
        att = cls(leaf, path, reader.var_bytes(), reader.var_bytes())
        reader.expect_done()
        return att


@dataclass
class Tx:
    version: int = 1
    vin: list = field(default_factory=list)
    vout: list = field(default_factory=list)
    locktime: int = 0
    # One entry per input: serialised Attestation, or b"" for non-P2QH inputs.
    attestations: list = field(default_factory=list)

    def serialize(self):
        """Legacy serialisation. This is all a non-upgraded node ever sees."""
        return (
            self.version.to_bytes(4, "little")
            + compact_size(len(self.vin))
            + b"".join(i.serialize() for i in self.vin)
            + compact_size(len(self.vout))
            + b"".join(o.serialize() for o in self.vout)
            + self.locktime.to_bytes(4, "little")
        )

    def _attestations(self):
        return self.attestations or [b""] * len(self.vin)

    def serialize_attestations(self):
        return b"".join(var_bytes(a) for a in self._attestations())

    def has_attestations(self):
        return any(self._attestations())

    def txid(self):
        return dsha256(self.serialize())

    def atxid(self):
        """Hash that also commits to attestation data (committed in the coinbase)."""
        return dsha256(self.serialize() + self.serialize_attestations())

    def base_size(self):
        return len(self.serialize())

    def attestation_size(self):
        return len(self.serialize_attestations()) if self.has_attestations() else 0

    def is_coinbase(self):
        return len(self.vin) == 1 and self.vin[0].txid == bytes(32) and self.vin[0].vout == 0xFFFFFFFF

    @classmethod
    def parse(cls, data, attestation_data=None):
        reader = Reader(data)
        tx = cls.read(reader)
        reader.expect_done()
        if attestation_data is not None:
            areader = Reader(attestation_data)
            tx.attestations = [areader.var_bytes() for _ in tx.vin]
            areader.expect_done()
        return tx

    @classmethod
    def read(cls, reader):
        version = reader.uint(4)
        vin = []
        for _ in range(reader.compact_size()):
            txid, vout = reader.read(32), reader.uint(4)
            vin.append(TxIn(txid, vout, reader.var_bytes(), reader.uint(4)))
        vout = [TxOut(reader.uint(8), reader.var_bytes()) for _ in range(reader.compact_size())]
        return cls(version, vin, vout, reader.uint(4))


def p2qh_sighash(tx, input_index, prevouts, leaf_hash):
    """Digest signed by both signatures of a P2QH input.

    `prevouts` lists the TxOut spent by every input, in order. Committing to
    all amounts and scripts lets an offline signer verify the fee.
    """
    if len(prevouts) != len(tx.vin) or not 0 <= input_index < len(tx.vin):
        raise ValueError("prevouts must match the transaction inputs")
    preimage = (
        bytes([SIGHASH_EPOCH, SIGHASH_ALL])
        + tx.version.to_bytes(4, "little")
        + tx.locktime.to_bytes(4, "little")
        + sha256(b"".join(i.outpoint() for i in tx.vin))
        + sha256(b"".join(p.value.to_bytes(8, "little") for p in prevouts))
        + sha256(b"".join(var_bytes(p.script_pubkey) for p in prevouts))
        + sha256(b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin))
        + sha256(b"".join(o.serialize() for o in tx.vout))
        + input_index.to_bytes(4, "little")
        + leaf_hash
    )
    return tagged_hash("P2QH/sighash", preimage)


def legacy_sighash_all(tx, input_index, script_code):
    """Original SIGHASH_ALL digest used by today's Dogecoin outputs."""
    copy = Tx(tx.version, [TxIn(i.txid, i.vout, b"", i.sequence) for i in tx.vin], tx.vout, tx.locktime)
    copy.vin[input_index].script_sig = script_code
    return dsha256(copy.serialize() + (1).to_bytes(4, "little"))
