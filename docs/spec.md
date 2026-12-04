# P2QH specification (draft 0.1)

This document states the exact rules implemented by the reference code in [`p2qh/`](../p2qh). Where the two disagree, treat it as a bug and open an issue. The rationale is in the [proposal](proposal-p2qh.md).

All integers are little-endian unless stated. `CompactSize` is Bitcoin's variable-length integer and must be minimally encoded. `var_bytes(x)` is `CompactSize(len(x)) || x`.

## Hashes

```
tagged_hash(tag, data) = SHA256(SHA256(tag) || SHA256(tag) || data)
```

| Tag | Used for |
|---|---|
| `P2QH/leaf` | Leaf hash |
| `P2QH/branch` | Merkle branch |
| `P2QH/sighash` | Signature digest |
| `P2QH/commitment` | Block attestation commitment |

## Leaves

```
leaf      = alg_id (1 byte) || ecdsa_pk (33 bytes, compressed) || var_bytes(pq_pk)
leaf_hash = tagged_hash("P2QH/leaf", leaf)
```

| `alg_id` | Post-quantum scheme | `pq_pk` bytes | `pq_sig` bytes |
|---|---|---:|---:|
| `0x01` | SLH-DSA-SHA2-128s (FIPS 205) | 32 | 7,856 |
| `0x02` | ML-DSA-44 (FIPS 204) | 1,312 | 2,420 |

Any other `alg_id` makes the spend invalid.

## Merkle tree

```
branch(a, b) = tagged_hash("P2QH/branch", min(a, b) || max(a, b))
```

Comparison is lexicographic on the 32-byte values. Leaves are paired left to right; an unpaired node is promoted to the next level unchanged. A tree with one leaf has that leaf's hash as its root. A path is the list of sibling hashes from the leaf upward, at most 32 entries.

## Output and address

```
scriptPubKey = 0x52 0x20 <32-byte root>        (OP_2, push 32 bytes)
```

The address is Bech32m (BIP-350) with version 2 and the root as the program. The human-readable part is `doge` on mainnet and `tdge` on testnet. Both are provisional.

## Attestation

Each transaction carries one attestation field per input, outside the legacy serialisation:

```
attestations = var_bytes(att_0) || var_bytes(att_1) || ...
```

The field is empty for inputs that do not spend a P2QH output. For a P2QH input:

```
att = var_bytes(leaf)
   || CompactSize(path_len) || path_len x 32 bytes
   || var_bytes(ecdsa_sig)        (64 bytes: r || s, big-endian)
   || var_bytes(pq_sig)
```

An attestation is at most 20,000 bytes and must have no trailing bytes.

## Signature digest

`prevouts` is the list of outputs spent by every input of the transaction, in input order.

```
preimage = 0x00                                  epoch
        || 0x00                                  hash type (all inputs, all outputs)
        || version (4) || locktime (4)
        || SHA256(all outpoints)                 each: txid (32) || index (4)
        || SHA256(all prevout amounts)           each 8 bytes
        || SHA256(all prevout scriptPubKeys)     each as var_bytes
        || SHA256(all input sequences)           each 4 bytes
        || SHA256(all outputs)                   each: value (8) || var_bytes(scriptPubKey)
        || input_index (4)
        || leaf_hash (32)
digest   = tagged_hash("P2QH/sighash", preimage)
```

- The ECDSA signature is over `digest` directly (it is the message hash).
- The post-quantum signature is over `digest` as the message, using the pure (not pre-hash) variant with the context string `P2QH` (ASCII, 4 bytes).

## Input validation

An input spending a P2QH output is valid only if all of the following hold:

1. `scriptSig` is empty.
2. The attestation is present and parses exactly.
3. `alg_id` is known and has not been disabled.
4. `pq_pk` and `pq_sig` have the lengths in the table above.
5. Folding `leaf_hash` with the path gives the root in the output.
6. `ecdsa_sig` is 64 bytes, `0 < r < n`, `0 < s <= n/2`, and verifies against `ecdsa_pk` and `digest`.
7. `pq_sig` verifies against `pq_pk` and `digest`.

An input that does not spend a P2QH output must have an empty attestation.

## Block commitment

```
atxid(tx)  = SHA256d(legacy serialisation || attestations)
root       = Bitcoin-style Merkle root of [32 zero bytes for the coinbase, atxid(tx_1), ...]
commitment = tagged_hash("P2QH/commitment", root)
```

A block containing any non-empty attestation must have a coinbase output whose script is

```
0x6a 0x24 "P2QH" <32-byte commitment>
```

If several outputs match, the last one counts.

## Block size

Non-upgraded nodes see only the legacy serialisation, so the existing 1,000,000-byte limit applies to it unchanged. The reference code additionally requires legacy bytes plus attestation bytes to stay within 1,000,000. This second limit is a placeholder for the community's decision on a discount; see [capacity](proposal-p2qh.md#capacity).

## Key derivation used by the reference wallet

Not consensus. Wallets must agree on it for seed backups to be portable.

```
material(purpose, index) = HMAC-SHA512(key = "P2QH seed v0", msg = seed || purpose || 0x00 || index (4, big-endian))
```

| Purpose string | Use |
|---|---|
| `ecdsa` | first 32 bytes as integer `mod (n - 1) + 1` is the secret key |
| `slh-dsa-sha2-128s` | first 48 bytes are `SK.seed || SK.prf || PK.seed` |
| `ml-dsa-44` | first 32 bytes are the key generation seed |

## Test vectors

[`tests/vectors.json`](../tests/vectors.json) contains a seed, the derived leaves, root and addresses, a transaction, its signature digests, and valid attestations for both algorithms. Regenerate with `python3 tools/gen_test_vectors.py`.

## Known gaps

- Not checked against Dogecoin Core's source: whether the inherited script code gives the `OP_2 <32 bytes>` pattern any special treatment.
- No multisignature leaf type.
- No fee or signature-operation accounting for attestation data.
- Verification cost on low-end hardware has not been benchmarked.
