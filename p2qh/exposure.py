"""Measure how many coins sit behind public keys that are already on-chain.

Feed every transaction in block order to `ExposureTracker.process_tx`. A coin
counts as exposed when a quantum attacker would not need to break a hash to
learn the public key that controls it:

* pay-to-public-key and bare multisig outputs (the key is in the output);
* pay-to-public-key-hash outputs whose key was revealed by an earlier spend
  from the same address (address reuse);
* pay-to-script-hash outputs whose redeem script was revealed the same way.
"""
from collections import defaultdict

from .encoding import ParseError, Reader
from .hashes import hash160
from .leaf import program_from_script

OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4 = 0x4C, 0x4D, 0x4E
OP_CHECKSIG, OP_CHECKMULTISIG = 0xAC, 0xAE


def script_pushes(script):
    """Data pushes in a script; stops quietly at the first malformed push."""
    reader = Reader(script)
    pushes = []
    try:
        while not reader.done():
            op = reader.uint(1)
            if 1 <= op <= 0x4B:
                pushes.append(reader.read(op))
            elif op == OP_PUSHDATA1:
                pushes.append(reader.read(reader.uint(1)))
            elif op == OP_PUSHDATA2:
                pushes.append(reader.read(reader.uint(2)))
            elif op == OP_PUSHDATA4:
                pushes.append(reader.read(reader.uint(4)))
    except ParseError:
        pass
    return pushes


def looks_like_pubkey(data):
    return (len(data) == 33 and data[0] in (2, 3)) or (len(data) == 65 and data[0] == 4)


def classify(script):
    """Returns (kind, identifier). The identifier links an output to later reveals."""
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return "p2pkh", script[3:23]
    if len(script) == 23 and script[:2] == b"\xa9\x14" and script[22] == 0x87:
        return "p2sh", script[2:22]
    if len(script) in (35, 67) and script[-1] == OP_CHECKSIG and looks_like_pubkey(script[1:-1]):
        return "p2pk", hash160(script[1:-1])
    if script and script[-1] == OP_CHECKMULTISIG and any(looks_like_pubkey(p) for p in script_pushes(script)):
        return "multisig", None
    if program_from_script(script) is not None:
        return "p2qh", script[2:]
    if script[:1] == b"\x6a":
        return "op_return", None
    return "other", None


class ExposureTracker:
    def __init__(self):
        self.utxos = {}  # (txid, vout) -> (value, kind, identifier)
        self.revealed = set()  # hash160 of every public key or redeem script seen

    def process_tx(self, tx):
        txid = tx.txid()
        if not tx.is_coinbase():
            for txin in tx.vin:
                spent = self.utxos.pop((txin.txid, txin.vout), None)
                pushes = script_pushes(txin.script_sig)
                for push in pushes:
                    if looks_like_pubkey(push):
                        self.revealed.add(hash160(push))
                if spent and spent[1] == "p2sh" and pushes:
                    self.revealed.add(hash160(pushes[-1]))
        for vout, out in enumerate(tx.vout):
            kind, ident = classify(out.script_pubkey)
            if kind == "op_return":
                continue
            if kind == "p2pk":
                self.revealed.add(ident)
            self.utxos[(txid, vout)] = (out.value, kind, ident)

    def report(self):
        """Totals in koinu, split into exposed, hashed (not yet exposed) and other."""
        totals = defaultdict(lambda: [0, 0])  # label -> [coins, outputs]
        for value, kind, ident in self.utxos.values():
            if kind in ("p2pk", "multisig"):
                label = "exposed:" + kind
            elif kind in ("p2pkh", "p2sh"):
                label = ("exposed:reused-" if ident in self.revealed else "hashed:") + kind
            elif kind == "p2qh":
                label = "protected:p2qh"
            else:
                label = "other"
            totals[label][0] += value
            totals[label][1] += 1
        result = {label: {"koinu": v[0], "outputs": v[1]} for label, v in sorted(totals.items())}
        total = sum(v["koinu"] for v in result.values())
        exposed = sum(v["koinu"] for k, v in result.items() if k.startswith("exposed:"))
        return {
            "categories": result,
            "total_koinu": total,
            "exposed_koinu": exposed,
            "exposed_share": exposed / total if total else 0.0,
        }
