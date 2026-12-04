from conftest import DOGE
from p2qh import sigs
from p2qh.exposure import ExposureTracker, classify
from p2qh.hashes import hash160
from p2qh.tx import Tx, TxIn, TxOut
from p2qh.wallet import LegacyKey

COINBASE_IN = TxIn(bytes(32), 0xFFFFFFFF, b"\x01\x01")


def coinbase(outputs, tag):
    return Tx(vin=[TxIn(bytes(32), 0xFFFFFFFF, bytes([1, tag]))], vout=outputs)


def test_classify(key, legacy):
    pubkey = legacy.pubkey()
    assert classify(legacy.script_pubkey()) == ("p2pkh", hash160(pubkey))
    assert classify(bytes([33]) + pubkey + b"\xac") == ("p2pk", hash160(pubkey))
    assert classify(b"\xa9\x14" + bytes(20) + b"\x87") == ("p2sh", bytes(20))
    assert classify(b"\x51" + bytes([33]) + pubkey + b"\x51\xae")[0] == "multisig"
    assert classify(key.script_pubkey()) == ("p2qh", key.root)
    assert classify(b"\x6a\x04test")[0] == "op_return"


def test_address_reuse_exposes_remaining_coins(key):
    alice, bob = LegacyKey.from_seed(b"alice" * 4), LegacyKey.from_seed(b"bob" * 6)
    tracker = ExposureTracker()
    # Alice receives twice to the same address, Bob once, a miner is paid to a bare public key.
    fund = coinbase(
        [
            TxOut(100 * DOGE, alice.script_pubkey()),
            TxOut(50 * DOGE, alice.script_pubkey()),
            TxOut(30 * DOGE, bob.script_pubkey()),
            TxOut(20 * DOGE, bytes([33]) + sigs.ecdsa_pubkey(7) + b"\xac"),
        ],
        1,
    )
    tracker.process_tx(fund)
    report = tracker.report()
    assert report["exposed_koinu"] == 20 * DOGE  # only the pay-to-public-key output
    assert report["categories"]["hashed:p2pkh"] == {"koinu": 180 * DOGE, "outputs": 3}

    # Alice spends one output to a P2QH address; her other output is now exposed.
    spend = Tx(vin=[TxIn(fund.txid(), 0)], vout=[TxOut(99 * DOGE, key.script_pubkey())])
    spend.vin[0].script_sig = alice.sign_input(spend, 0)
    tracker.process_tx(spend)
    report = tracker.report()
    assert report["categories"]["exposed:reused-p2pkh"] == {"koinu": 50 * DOGE, "outputs": 1}
    assert report["categories"]["hashed:p2pkh"] == {"koinu": 30 * DOGE, "outputs": 1}
    assert report["categories"]["protected:p2qh"]["koinu"] == 99 * DOGE
    assert report["exposed_koinu"] == 70 * DOGE
    assert report["total_koinu"] == 199 * DOGE
    assert abs(report["exposed_share"] - 70 / 199) < 1e-12
