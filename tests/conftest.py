import pytest

from p2qh.tx import Tx, TxIn, TxOut
from p2qh.wallet import LegacyKey, P2QHKey

SEED = bytes(range(32))
DOGE = 100_000_000


@pytest.fixture(scope="session")
def key():
    return P2QHKey.from_seed(SEED)


@pytest.fixture(scope="session")
def other_key():
    return P2QHKey.from_seed(SEED, index=1)


@pytest.fixture(scope="session")
def legacy():
    return LegacyKey.from_seed(SEED)


def make_spend(key, value=10 * DOGE, n_inputs=1):
    """An unsigned transaction spending `n_inputs` P2QH outputs of `key`."""
    prevouts = [TxOut(value, key.script_pubkey()) for _ in range(n_inputs)]
    tx = Tx(
        vin=[TxIn(bytes([i + 1]) * 32, i) for i in range(n_inputs)],
        vout=[TxOut(value * n_inputs - DOGE, key.script_pubkey())],
    )
    return tx, prevouts


@pytest.fixture(scope="session")
def signed(key):
    """(tx, prevouts) with input 0 signed through each leaf: {alg_id: attestation}."""
    from p2qh.leaf import ALG_ECDSA_ML_DSA_44, ALG_ECDSA_SLH_DSA_128S

    tx, prevouts = make_spend(key)
    atts = {alg: key.sign_input(tx, 0, prevouts, alg) for alg in (ALG_ECDSA_SLH_DSA_128S, ALG_ECDSA_ML_DSA_44)}
    return tx, prevouts, atts
