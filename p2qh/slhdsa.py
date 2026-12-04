"""SLH-DSA-SHA2-128s (FIPS 205), pure Python reference implementation.

Written for clarity and for cross-checking the P2QH specification, not for
speed or side-channel resistance. Do not use it to protect real funds.
Function names follow the algorithm names in FIPS 205.
"""
import hashlib
import hmac

# Parameter set SLH-DSA-SHA2-128s (FIPS 205, Table 2)
N = 16
H = 63
D = 7
HP = 9
A = 12
K = 14
LG_W = 4
M = 30
W = 1 << LG_W
LEN1 = 32
LEN2 = 3
LEN = LEN1 + LEN2

PK_BYTES = 2 * N
SK_BYTES = 4 * N
SIG_BYTES = N + K * (1 + A) * N + (H + D * LEN) * N  # 7856

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)

_sha256 = hashlib.sha256
_PAD = bytes(64 - N)


class Adrs:
    """32-byte hash address; SHA2 parameter sets hash its 22-byte compressed form."""

    __slots__ = ("layer", "tree", "type", "w1", "w2", "w3")

    def __init__(self, layer=0, tree=0, type_=0, w1=0, w2=0, w3=0):
        self.layer, self.tree, self.type = layer, tree, type_
        self.w1, self.w2, self.w3 = w1, w2, w3

    def copy(self):
        return Adrs(self.layer, self.tree, self.type, self.w1, self.w2, self.w3)

    def set_type_and_clear(self, type_):
        self.type, self.w1, self.w2, self.w3 = type_, 0, 0, 0

    def compressed(self):
        return (
            bytes([self.layer])
            + self.tree.to_bytes(8, "big")
            + bytes([self.type])
            + self.w1.to_bytes(4, "big")
            + self.w2.to_bytes(4, "big")
            + self.w3.to_bytes(4, "big")
        )


def _thash(pk_seed, adrs, data):
    """F, H and T_l for security category 1."""
    return _sha256(pk_seed + _PAD + adrs.compressed() + data).digest()[:N]


def _prf(pk_seed, sk_seed, adrs):
    return _sha256(pk_seed + _PAD + adrs.compressed() + sk_seed).digest()[:N]


def _prf_msg(sk_prf, opt_rand, msg):
    return hmac.new(sk_prf, opt_rand + msg, _sha256).digest()[:N]


def _mgf1(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += _sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _h_msg(r, pk_seed, pk_root, msg):
    inner = _sha256(r + pk_seed + pk_root + msg).digest()
    return _mgf1(r + pk_seed + inner, M)


def _base_2b(data, b, out_len):
    value = int.from_bytes(data, "big")
    total_bits = len(data) * 8
    mask = (1 << b) - 1
    return [(value >> (total_bits - b * (i + 1))) & mask for i in range(out_len)]


# --- WOTS+ -----------------------------------------------------------------

def _chain(x, start, steps, pk_seed, adrs):
    for j in range(start, start + steps):
        adrs.w3 = j
        x = _thash(pk_seed, adrs, x)
    return x


def _wots_digits(msg):
    digits = _base_2b(msg, LG_W, LEN1)
    csum = sum(W - 1 - d for d in digits)
    csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8
    return digits + _base_2b(csum.to_bytes((LEN2 * LG_W + 7) // 8, "big"), LG_W, LEN2)


def _wots_sk(sk_seed, pk_seed, adrs, i):
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.w1 = adrs.w1
    sk_adrs.w2 = i
    return _prf(pk_seed, sk_seed, sk_adrs)


def _wots_pk_compress(parts, pk_seed, adrs):
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.w1 = adrs.w1
    return _thash(pk_seed, pk_adrs, b"".join(parts))


def _wots_pkgen(sk_seed, pk_seed, adrs):
    parts = []
    for i in range(LEN):
        sk = _wots_sk(sk_seed, pk_seed, adrs, i)
        adrs.w2 = i
        parts.append(_chain(sk, 0, W - 1, pk_seed, adrs))
    return _wots_pk_compress(parts, pk_seed, adrs)


def _wots_sign(msg, sk_seed, pk_seed, adrs):
    sig = []
    for i, digit in enumerate(_wots_digits(msg)):
        sk = _wots_sk(sk_seed, pk_seed, adrs, i)
        adrs.w2 = i
        sig.append(_chain(sk, 0, digit, pk_seed, adrs))
    return b"".join(sig)


def _wots_pk_from_sig(sig, msg, pk_seed, adrs):
    parts = []
    for i, digit in enumerate(_wots_digits(msg)):
        adrs.w2 = i
        parts.append(_chain(sig[i * N:(i + 1) * N], digit, W - 1 - digit, pk_seed, adrs))
    return _wots_pk_compress(parts, pk_seed, adrs)


# --- XMSS ------------------------------------------------------------------

def _xmss_tree(sk_seed, pk_seed, adrs):
    """All levels of one XMSS tree: levels[0] are the WOTS+ public keys."""
    leaves = []
    for i in range(1 << HP):
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.w1 = i
        leaves.append(_wots_pkgen(sk_seed, pk_seed, adrs))
    levels = [leaves]
    adrs.set_type_and_clear(TREE)
    for z in range(1, HP + 1):
        prev = levels[-1]
        adrs.w2 = z
        level = []
        for i in range(len(prev) // 2):
            adrs.w3 = i
            level.append(_thash(pk_seed, adrs, prev[2 * i] + prev[2 * i + 1]))
        levels.append(level)
    return levels


def _xmss_sign(msg, sk_seed, idx, pk_seed, adrs):
    levels = _xmss_tree(sk_seed, pk_seed, adrs)
    auth = b"".join(levels[j][(idx >> j) ^ 1] for j in range(HP))
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.w1 = idx
    return _wots_sign(msg, sk_seed, pk_seed, adrs) + auth, levels[HP][0]


def _xmss_pk_from_sig(idx, sig, msg, pk_seed, adrs):
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.w1 = idx
    node = _wots_pk_from_sig(sig[:LEN * N], msg, pk_seed, adrs)
    auth = sig[LEN * N:]
    adrs.set_type_and_clear(TREE)
    adrs.w3 = idx
    for k in range(HP):
        adrs.w2 = k + 1
        sibling = auth[k * N:(k + 1) * N]
        if (idx >> k) & 1 == 0:
            adrs.w3 //= 2
            node = _thash(pk_seed, adrs, node + sibling)
        else:
            adrs.w3 = (adrs.w3 - 1) // 2
            node = _thash(pk_seed, adrs, sibling + node)
    return node


# --- Hypertree -------------------------------------------------------------

def _ht_sign(msg, sk_seed, pk_seed, idx_tree, idx_leaf):
    sig = b""
    root = msg
    for layer in range(D):
        adrs = Adrs(layer=layer, tree=idx_tree)
        part, root = _xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs)
        sig += part
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
    return sig


def _ht_verify(msg, sig, pk_seed, idx_tree, idx_leaf, pk_root):
    xmss_len = (HP + LEN) * N
    node = msg
    for layer in range(D):
        adrs = Adrs(layer=layer, tree=idx_tree)
        node = _xmss_pk_from_sig(idx_leaf, sig[layer * xmss_len:(layer + 1) * xmss_len], node, pk_seed, adrs)
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
    return hmac.compare_digest(node, pk_root)


# --- FORS ------------------------------------------------------------------

def _fors_sk(sk_seed, pk_seed, adrs, idx):
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.w1 = adrs.w1
    sk_adrs.w3 = idx
    return _prf(pk_seed, sk_seed, sk_adrs)


def _fors_sign(md, sk_seed, pk_seed, adrs):
    sig = b""
    for i, index in enumerate(_base_2b(md, A, K)):
        base = i << A
        sig += _fors_sk(sk_seed, pk_seed, adrs, base + index)
        adrs.w2 = 0
        level = []
        for j in range(1 << A):
            adrs.w3 = base + j
            level.append(_thash(pk_seed, adrs, _fors_sk(sk_seed, pk_seed, adrs, base + j)))
        for z in range(A):
            sig += level[(index >> z) ^ 1]
            adrs.w2 = z + 1
            offset = i << (A - z - 1)
            nxt = []
            for j in range(len(level) // 2):
                adrs.w3 = offset + j
                nxt.append(_thash(pk_seed, adrs, level[2 * j] + level[2 * j + 1]))
            level = nxt
    return sig


def _fors_pk_from_sig(sig, md, pk_seed, adrs):
    roots = []
    item = (1 + A) * N
    for i, index in enumerate(_base_2b(md, A, K)):
        chunk = sig[i * item:(i + 1) * item]
        adrs.w2 = 0
        adrs.w3 = (i << A) + index
        node = _thash(pk_seed, adrs, chunk[:N])
        for j in range(A):
            sibling = chunk[(1 + j) * N:(2 + j) * N]
            adrs.w2 = j + 1
            if (index >> j) & 1 == 0:
                adrs.w3 //= 2
                node = _thash(pk_seed, adrs, node + sibling)
            else:
                adrs.w3 = (adrs.w3 - 1) // 2
                node = _thash(pk_seed, adrs, sibling + node)
        roots.append(node)
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.w1 = adrs.w1
    return _thash(pk_seed, pk_adrs, b"".join(roots))


# --- SLH-DSA ---------------------------------------------------------------

def _split_digest(digest):
    md_len = (K * A + 7) // 8
    tree_len = (H - HP + 7) // 8
    leaf_len = (HP + 7) // 8
    md = digest[:md_len]
    idx_tree = int.from_bytes(digest[md_len:md_len + tree_len], "big") % (1 << (H - HP))
    idx_leaf = int.from_bytes(digest[md_len + tree_len:md_len + tree_len + leaf_len], "big") % (1 << HP)
    return md, idx_tree, idx_leaf


def keygen(sk_seed, sk_prf, pk_seed):
    """slh_keygen_internal. Returns (secret_key, public_key)."""
    for part in (sk_seed, sk_prf, pk_seed):
        if len(part) != N:
            raise ValueError("each seed must be %d bytes" % N)
    pk_root = _xmss_tree(sk_seed, pk_seed, Adrs(layer=D - 1))[HP][0]
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def _message(msg, ctx):
    if len(ctx) > 255:
        raise ValueError("context longer than 255 bytes")
    return b"\x00" + bytes([len(ctx)]) + ctx + msg


def sign(msg, sk, ctx=b"", addrnd=None):
    """slh_sign (pure). Deterministic unless `addrnd` (N random bytes) is given."""
    if len(sk) != SK_BYTES:
        raise ValueError("bad secret key length")
    sk_seed, sk_prf, pk_seed, pk_root = (sk[i * N:(i + 1) * N] for i in range(4))
    msg = _message(msg, ctx)
    r = _prf_msg(sk_prf, addrnd if addrnd is not None else pk_seed, msg)
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    adrs = Adrs(tree=idx_tree, type_=FORS_TREE, w1=idx_leaf)
    sig_fors = _fors_sign(md, sk_seed, pk_seed, adrs)
    pk_fors = _fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    return r + sig_fors + _ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)


def verify(msg, sig, pk, ctx=b""):
    """slh_verify (pure). Returns True or False, never raises on bad input."""
    if len(pk) != PK_BYTES or len(sig) != SIG_BYTES or len(ctx) > 255:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    msg = _message(msg, ctx)
    r = sig[:N]
    fors_len = K * (1 + A) * N
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    adrs = Adrs(tree=idx_tree, type_=FORS_TREE, w1=idx_leaf)
    pk_fors = _fors_pk_from_sig(sig[N:N + fors_len], md, pk_seed, adrs)
    return _ht_verify(pk_fors, sig[N + fors_len:], pk_seed, idx_tree, idx_leaf, pk_root)
