# Proposal: Pay-to-Quantum-Resistant-Hash (P2QH) for Dogecoin

Draft 0.1, December 2026. Unofficial. For discussion. Exact formats: [specification](spec.md).

## Summary

Add a new output type to Dogecoin through a soft fork. A P2QH output commits to the Merkle root of a small tree of spending conditions. To spend, the owner reveals one condition and satisfies it. The standard condition requires an ECDSA signature **and** a post-quantum signature over the same transaction digest.

## Motivation

See the [threat model](threat-model.md). The existing prototype in libdogecoin attaches a post-quantum proof through `OP_RETURN`. It is a useful experiment and shows the signatures can be produced and relayed, but consensus does not check the proof, so it cannot stop a thief who forges the ECDSA signature. Protection requires a consensus rule.

Bitcoin's BIP-360 cannot be ported as is, because it relies on SegWit and Tapscript, which Dogecoin has not activated.

## Design

### Output

```
scriptPubKey: OP_2 <32-byte Merkle root>
```

This is the version-plus-program pattern SegWit introduced: a small-number opcode followed by a single data push. Nodes that have not upgraded see a script that leaves a non-zero value on the stack, so they treat the output as spendable by anyone and keep following the chain. Upgraded nodes enforce the rules below. Dogecoin has not assigned this pattern to anything, so it is free to use. The address uses a new prefix so wallets that do not understand it refuse to send to it.

Only a hash is published in the output. No public key of any kind appears on-chain until the coin is spent.

### Attestation

Post-quantum signatures exceed Dogecoin's 520-byte limit on script data elements, so they cannot sit in `scriptSig`. Each P2QH input carries an **attestation** stored outside the legacy transaction serialisation and committed to by a hash in the coinbase transaction. Old nodes never see it; new nodes require it. This is the same structure as SegWit's witness.

An attestation contains:

1. the leaf being used (algorithm identifier and public keys);
2. the Merkle path from that leaf to the root;
3. the signatures the leaf requires.

### Leaves and algorithm identifiers

| ID | Leaf requires | Role |
|---|---|---|
| `0x01` | ECDSA secp256k1 + SLH-DSA-SHA2-128s | Default. Conservative, hash-based. |
| `0x02` | ECDSA secp256k1 + ML-DSA-44 | Optional. Smaller and cheaper, lattice-based. |
| `0x03` to `0x7f` | Reserved | Future schemes, for example FN-DSA once standardised. |

A wallet may put several leaves in the tree, for example `0x02` for everyday spending and `0x01` as a fallback. If a scheme is later broken, a soft fork disables its identifier, and owners spend through another leaf they already committed to. Nobody has to move coins in a hurry.

Unknown identifiers make the transaction invalid, not anyone-can-spend, so a future upgrade cannot be front-run.

### Signature digest

Both signatures sign a digest that commits to the transaction, the amounts and scripts of all inputs being spent, and the leaf hash. Committing to the amounts lets hardware wallets verify fees without seeing previous transactions.

### Why require ECDSA as well

Requiring both means an attacker must break both. If a flaw is found in SLH-DSA or ML-DSA or in their new implementations, P2QH outputs are no weaker than today's. If elliptic curves fall, the post-quantum signature still protects the coin. The cost is about 105 extra bytes, small next to the post-quantum signature.

### Why SLH-DSA as the default

SLH-DSA's security depends only on the properties of SHA-256, which Dogecoin already trusts for addresses, block hashes and transaction IDs. It adds no new mathematical assumption. Lattice schemes are much smaller but rest on newer assumptions that are now the subject of active AI-assisted research. Offering both through separate leaves lets each holder choose, and lets the network react if either weakens.

## Capacity

Run `python3 tools/pq_tx_cost.py`. A simple hybrid payment measures 8,165 bytes with SLH-DSA-128s and 4,013 bytes with ML-DSA-44, against 225 bytes today. If every byte counts against a 1 MB block per minute, that is roughly 2 and 4 transactions per second.

Options, to be decided by the community:

- **Discount attestation bytes** in the block size and fee calculation, as SegWit does for witness data. A factor of 4 gives about 8 to 15 transactions per second and raises worst-case block data to about 4 MB per minute.
- **Signature aggregation.** A block-level proof that all post-quantum signatures are valid could replace the individual signatures. This is research, not ready for a first deployment.
- **Accept lower base-layer throughput** and rely on batching by exchanges and payment processors.

Verification time also matters with one-minute blocks. SLH-DSA verification is fast compared with signing, but the proposal needs benchmarks on low-end hardware before parameters are fixed.

## Compatibility

- Soft fork. Non-upgraded nodes keep following the chain.
- AuxPoW and merge mining with Litecoin are unaffected. The attestation commitment lives in the Dogecoin coinbase, not in the parent chain.
- Wallets need new key derivation for post-quantum keys from the existing seed, so that a seed phrase backup still restores everything. The derivation must be specified exactly so wallets stay interoperable.

## Open questions

1. Which version number, address prefix and activation mechanism to use.
2. The exact discount for attestation data, if any.
3. Whether `0x01` should use the "s" (small) or "f" (fast signing) parameter set, given hardware wallet signing time.
4. Multisignature: a threshold of post-quantum signatures multiplies the size. Tree leaves per signer subset may be a workable alternative.
5. Whether Dogecoin should first activate SegWit as is and build on it, instead of the dedicated attestation structure described here.

## What this draft is not

It is the rationale. The exact rules are in the [specification](spec.md), with a Python reference implementation and test vectors in this repository. There is no patch for Dogecoin Core, no security proof and no audit yet.
