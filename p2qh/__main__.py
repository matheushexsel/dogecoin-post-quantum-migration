"""Command line entry point: `python -m p2qh demo` or `python -m p2qh address`."""
import argparse
import time

from .chain import Node, build_block
from .leaf import ALG_ECDSA_ML_DSA_44, ALG_ECDSA_SLH_DSA_128S, ALGORITHMS
from .tx import Tx, TxIn, TxOut
from .validate import ValidationError
from .wallet import LegacyKey, P2QHKey

DOGE = 100_000_000


def _timed(label, fn):
    start = time.time()
    result = fn()
    print("  %-46s %.2fs" % (label, time.time() - start))
    return result


def demo(seed):
    print("1. Wallet derives a legacy address and a P2QH address from one seed")
    legacy = LegacyKey.from_seed(seed)
    key = _timed("derive ECDSA, SLH-DSA and ML-DSA keys", lambda: P2QHKey.from_seed(seed))
    print("  legacy address:", legacy.address())
    print("  P2QH address:  ", key.address())

    old_node, new_node = Node(upgraded=False), Node(upgraded=True)
    funding = (b"\x11" * 32, 0)
    for node in (old_node, new_node):
        node.add_utxo(*funding, TxOut(1000 * DOGE, legacy.script_pubkey()))

    print("\n2. Migrate 1000 DOGE from the legacy address to P2QH")
    migrate = Tx(vin=[TxIn(*funding)], vout=[TxOut(999 * DOGE, key.script_pubkey())])
    migrate.vin[0].script_sig = legacy.sign_input(migrate, 0)
    block = build_block(1, [migrate])
    old_node.accept_block(block)
    new_node.accept_block(block)
    print("  accepted by legacy node and upgraded node, %d bytes" % migrate.base_size())

    for step, alg in ((3, ALG_ECDSA_SLH_DSA_128S), (4, ALG_ECDSA_ML_DSA_44)):
        print("\n%d. Spend from P2QH with leaf %s" % (step, ALGORITHMS[alg][0]))
        prev_txid = migrate.txid() if step == 3 else spend.txid()
        prevout = TxOut(999 * DOGE if step == 3 else 998 * DOGE, key.script_pubkey())
        spend = Tx(vin=[TxIn(prev_txid, 0)], vout=[TxOut(prevout.value - DOGE, key.script_pubkey())])
        spend.attestations = [_timed("sign (ECDSA + post-quantum)", lambda: key.sign_input(spend, 0, [prevout], alg))]
        block = build_block(step - 1, [spend])
        _timed("upgraded node validates block", lambda: new_node.accept_block(block))
        old_node.accept_block(block)
        print("  base %d bytes + attestation %d bytes" % (spend.base_size(), spend.attestation_size()))

    print("\n5. A thief tries to spend the P2QH output without the keys")
    theft = Tx(vin=[TxIn(spend.txid(), 0)], vout=[TxOut(997 * DOGE, legacy.script_pubkey())])
    block = build_block(4, [theft])
    try:
        new_node.accept_block(block)
        print("  upgraded node: ACCEPTED (this would be a bug)")
    except ValidationError as exc:
        print("  upgraded node: rejected (%s)" % exc)
    old_node.accept_block(block)
    print("  legacy node:   accepted. Safety comes from upgraded miners, as with any soft fork.")


def main():
    parser = argparse.ArgumentParser(prog="p2qh", description="P2QH reference implementation")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("demo", "address"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--seed", default="00" * 32, help="hex seed (default: all zeros, for testing only)")
        cmd.add_argument("--index", type=int, default=0)
    args = parser.parse_args()
    seed = bytes.fromhex(args.seed)
    if args.command == "demo":
        demo(seed)
    else:
        print(P2QHKey.from_seed(seed, args.index).address())


if __name__ == "__main__":
    main()
