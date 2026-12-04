"""P2QH leaves, the Merkle tree over them, and the output script and address."""
from dataclasses import dataclass

from . import sigs
from .encoding import ParseError, Reader, bech32m_decode, bech32m_encode, var_bytes
from .hashes import tagged_hash

ALG_ECDSA_SLH_DSA_128S = 0x01
ALG_ECDSA_ML_DSA_44 = 0x02

# algorithm id -> (name, PQ public key bytes, PQ signature bytes)
ALGORITHMS = {
    ALG_ECDSA_SLH_DSA_128S: ("ecdsa+slh-dsa-sha2-128s", sigs.SLH_PK_BYTES, sigs.SLH_SIG_BYTES),
    ALG_ECDSA_ML_DSA_44: ("ecdsa+ml-dsa-44", sigs.MLDSA_PK_BYTES, sigs.MLDSA_SIG_BYTES),
}

P2QH_VERSION = 2
OP_2 = 0x52
MAX_PATH_LEN = 32
HRP_MAINNET = "doge"
HRP_TESTNET = "tdge"


@dataclass(frozen=True)
class Leaf:
    alg_id: int
    ecdsa_pk: bytes
    pq_pk: bytes

    def serialize(self):
        return bytes([self.alg_id]) + self.ecdsa_pk + var_bytes(self.pq_pk)

    @classmethod
    def parse(cls, data):
        reader = Reader(data)
        leaf = cls(reader.uint(1), reader.read(sigs.ECDSA_PK_BYTES), reader.var_bytes())
        reader.expect_done()
        return leaf

    def hash(self):
        return tagged_hash("P2QH/leaf", self.serialize())


def branch_hash(a, b):
    """Children are sorted, so a Merkle path needs no left/right flags."""
    return tagged_hash("P2QH/branch", min(a, b) + max(a, b))


def merkle_root_and_paths(leaf_hashes):
    """Returns (root, [path for each leaf]). Odd nodes are promoted unchanged."""
    if not leaf_hashes:
        raise ValueError("at least one leaf is required")
    if len(set(leaf_hashes)) != len(leaf_hashes):
        raise ValueError("duplicate leaves")
    level = [(h, [i]) for i, h in enumerate(leaf_hashes)]
    paths = [[] for _ in leaf_hashes]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            (ha, ia), (hb, ib) = level[i], level[i + 1]
            for idx in ia:
                paths[idx].append(hb)
            for idx in ib:
                paths[idx].append(ha)
            nxt.append((branch_hash(ha, hb), ia + ib))
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    if max(len(p) for p in paths) > MAX_PATH_LEN:
        raise ValueError("tree too deep")
    return level[0][0], paths


def root_from_path(leaf_hash, path):
    node = leaf_hash
    for sibling in path:
        node = branch_hash(node, sibling)
    return node


def script_pubkey(root):
    if len(root) != 32:
        raise ValueError("root must be 32 bytes")
    return bytes([OP_2, 32]) + root


def program_from_script(script):
    """Returns the 32-byte root if `script` is a P2QH output, else None."""
    if len(script) == 34 and script[0] == OP_2 and script[1] == 32:
        return script[2:]
    return None


def address(root, hrp=HRP_MAINNET):
    return bech32m_encode(hrp, P2QH_VERSION, root)


def decode_address(addr, hrp=HRP_MAINNET):
    got_hrp, version, program = bech32m_decode(addr)
    if got_hrp != hrp or version != P2QH_VERSION or len(program) != 32:
        raise ParseError("not a P2QH address for this network")
    return program
