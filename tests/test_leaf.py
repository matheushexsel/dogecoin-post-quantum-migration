import pytest

from p2qh.hashes import tagged_hash
from p2qh.leaf import Leaf, branch_hash, merkle_root_and_paths, program_from_script, root_from_path, script_pubkey


def hashes(n):
    return [tagged_hash("test", bytes([i])) for i in range(n)]


@pytest.mark.parametrize("n", range(1, 10))
def test_every_leaf_proves_membership(n):
    leaves = hashes(n)
    root, paths = merkle_root_and_paths(leaves)
    for leaf, path in zip(leaves, paths):
        assert root_from_path(leaf, path) == root
    assert root_from_path(tagged_hash("test", b"absent"), paths[0]) != root


def test_single_leaf_root_is_leaf_hash():
    leaf = hashes(1)[0]
    assert merkle_root_and_paths([leaf]) == (leaf, [[]])


def test_branch_is_order_independent():
    a, b = hashes(2)
    assert branch_hash(a, b) == branch_hash(b, a)


def test_duplicate_or_empty_leaves_rejected():
    with pytest.raises(ValueError):
        merkle_root_and_paths([])
    with pytest.raises(ValueError):
        merkle_root_and_paths(hashes(1) * 2)


def test_leaf_roundtrip_and_script(key):
    for leaf in key.leaves:
        assert Leaf.parse(leaf.serialize()) == leaf
    script = script_pubkey(key.root)
    assert len(script) == 34 and program_from_script(script) == key.root
    assert program_from_script(b"\x51" + script[1:]) is None
    assert program_from_script(script + b"\x00") is None
