"""A minimal block validator that shows the soft-fork behaviour of P2QH.

`Node(upgraded=False)` models software that predates P2QH: it never sees
attestations and treats a P2QH output as spendable by anyone. A node with
`upgraded=True` enforces the new rules. Only what the proposal touches is
modelled: P2PKH and P2QH outputs, the attestation commitment and block size.
Proof of work, AuxPoW, fees and coinbase maturity are out of scope.
"""
from dataclasses import dataclass, field

from . import sigs
from .encoding import ParseError, Reader
from .hashes import dsha256, hash160, tagged_hash
from .leaf import program_from_script
from .tx import Tx, TxIn, TxOut, legacy_sighash_all
from .validate import ValidationError, verify_p2qh_input

MAX_BLOCK_BASE_BYTES = 1_000_000
# Provisional: attestation bytes count against the same 1 MB as base bytes.
# docs/spec.md discusses discounting them instead.
MAX_BLOCK_TOTAL_BYTES = 1_000_000
COMMITMENT_MAGIC = b"P2QH"


def merkle_root(hashes):
    """Bitcoin-style Merkle root (last node duplicated on odd levels)."""
    if not hashes:
        return bytes(32)
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def attestation_commitment(txs):
    """Commitment to every transaction's attestation data; coinbase counts as zero."""
    hashes = [bytes(32)] + [tx.atxid() for tx in txs[1:]]
    return tagged_hash("P2QH/commitment", merkle_root(hashes))


def commitment_script(commitment):
    return b"\x6a\x24" + COMMITMENT_MAGIC + commitment


def find_commitment(coinbase):
    found = None
    for out in coinbase.vout:
        script = out.script_pubkey
        if len(script) == 38 and script[:2] == b"\x6a\x24" and script[2:6] == COMMITMENT_MAGIC:
            found = script[6:]
    return found


def make_coinbase(height, outputs):
    script_sig = bytes([4]) + height.to_bytes(4, "little")
    return Tx(vin=[TxIn(bytes(32), 0xFFFFFFFF, script_sig)], vout=list(outputs))


def build_block(height, txs, reward_script=b"\x51", reward=0):
    """Assemble a block (coinbase first) with a correct attestation commitment."""
    outputs = [TxOut(reward, reward_script)]
    if any(tx.has_attestations() for tx in txs):
        placeholder = make_coinbase(height, outputs)
        outputs.append(TxOut(0, commitment_script(attestation_commitment([placeholder] + txs))))
    return [make_coinbase(height, outputs)] + list(txs)


def _verify_p2pkh(tx, index, prevout):
    script = prevout.script_pubkey
    try:
        reader = Reader(tx.vin[index].script_sig)
        sig, pubkey = reader.read(reader.uint(1)), reader.read(reader.uint(1))
        reader.expect_done()
    except ParseError as exc:
        raise ValidationError("malformed P2PKH scriptSig") from exc
    if hash160(pubkey) != script[3:23]:
        raise ValidationError("public key does not match address")
    if not sig or sig[-1] != 0x01:
        raise ValidationError("only SIGHASH_ALL is modelled")
    try:
        compact = sigs.ecdsa_der_to_compact(sig[:-1])
    except ValueError as exc:
        raise ValidationError("bad DER signature") from exc
    digest = legacy_sighash_all(tx, index, script)
    if not sigs.ecdsa_verify(pubkey, digest, compact, require_low_s=False):
        raise ValidationError("invalid ECDSA signature")


def _is_p2pkh(script):
    return len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac"


@dataclass
class Node:
    upgraded: bool
    utxos: dict = field(default_factory=dict)  # (txid, vout) -> TxOut
    height: int = 0

    def add_utxo(self, txid, vout, txout):
        self.utxos[(txid, vout)] = txout

    def accept_block(self, txs):
        """Validates and applies a block, or raises ValidationError leaving state unchanged."""
        if not txs or not txs[0].is_coinbase():
            raise ValidationError("first transaction must be the coinbase")
        base = sum(tx.base_size() for tx in txs)
        if base > MAX_BLOCK_BASE_BYTES:
            raise ValidationError("block exceeds base size limit")
        if self.upgraded:
            total = base + sum(tx.attestation_size() for tx in txs)
            if total > MAX_BLOCK_TOTAL_BYTES:
                raise ValidationError("block exceeds total size limit")
            if any(tx.has_attestations() for tx in txs):
                if find_commitment(txs[0]) != attestation_commitment(txs):
                    raise ValidationError("missing or wrong attestation commitment")

        view = dict(self.utxos)
        for tx in txs[1:]:
            if tx.is_coinbase():
                raise ValidationError("more than one coinbase")
            if len({(i.txid, i.vout) for i in tx.vin}) != len(tx.vin):
                raise ValidationError("duplicate input")
            try:
                prevouts = [view[(i.txid, i.vout)] for i in tx.vin]
            except KeyError as exc:
                raise ValidationError("missing or spent input") from exc
            if sum(o.value for o in tx.vout) > sum(p.value for p in prevouts):
                raise ValidationError("outputs exceed inputs")
            if self.upgraded and len(tx.attestations) not in (0, len(tx.vin)):
                raise ValidationError("attestation count must match inputs")
            for index, prevout in enumerate(prevouts):
                self._verify_input(tx, index, prevouts)
            for txin in tx.vin:
                del view[(txin.txid, txin.vout)]
            for vout, out in enumerate(tx.vout):
                view[(tx.txid(), vout)] = out
        for vout, out in enumerate(txs[0].vout):
            view[(txs[0].txid(), vout)] = out
        self.utxos = view
        self.height += 1

    def _verify_input(self, tx, index, prevouts):
        script = prevouts[index].script_pubkey
        attestation = tx.attestations[index] if index < len(tx.attestations) else b""
        if _is_p2pkh(script):
            if self.upgraded and attestation:
                raise ValidationError("attestation on a non-P2QH input")
            _verify_p2pkh(tx, index, prevouts[index])
        elif program_from_script(script) is not None:
            if self.upgraded:
                verify_p2qh_input(tx, index, prevouts)
            # A legacy node runs the script: OP_2 <32 bytes> leaves a true
            # value on the stack, so any scriptSig made only of pushes passes.
        else:
            raise ValidationError("script type not modelled")
