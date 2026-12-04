# FAQ: Dogecoin and quantum computing

## Is Dogecoin quantum safe?

No. Dogecoin signs transactions with ECDSA on the secp256k1 curve. A sufficiently large quantum computer running Shor's algorithm could compute a private key from its public key. No such machine is publicly known to exist today.

## Has Dogecoin been hacked by a quantum computer?

No. There is no public evidence of any cryptocurrency key being broken by a quantum computer.

## What did the NSA announce in December 2026, and does it affect Dogecoin?

According to press reports, the NSA urged faster adoption of post-quantum cryptography on December 2, 2026 after AI companies disclosed new findings, said there was no immediate or widespread threat, and did not name the affected algorithms. It was addressed to US national security systems, not to cryptocurrencies. It affects Dogecoin indirectly: it is a signal that timelines for breaking elliptic-curve cryptography are less certain than assumed. See [sources](sources.md).

## Which DOGE are most at risk?

Coins in addresses whose public key is already on the blockchain: old pay-to-public-key outputs and any address that has sent a transaction and still holds a balance. Coins in an address that has only ever received are protected by a hash until they are spent.

## What can I do today as a holder?

Use a wallet that generates a new address for every receipt, and move coins out of any address you have already spent from. This does not make you quantum safe, but it removes you from the easiest group of targets.

## Does Dogecoin already have post-quantum transactions?

In 2026 developers working with the Dogecoin Foundation sent mainnet transactions that carry a commitment to a post-quantum signature in an `OP_RETURN` output. It is an experiment that proves the tooling works. The network does not enforce it, so it does not yet protect funds.

## Why not just copy Bitcoin's BIP-360?

BIP-360 builds on SegWit and Taproot script trees. Dogecoin has activated neither, so it needs either those upgrades first or its own structure. This proposal sketches the second option.

## Which post-quantum algorithm should Dogecoin use?

This proposal suggests SLH-DSA (hash-based) as the default and ML-DSA (lattice-based) as an optional smaller alternative, always combined with ECDSA. Hash-based signatures are large but rest on the most conservative assumption.

## Will post-quantum Dogecoin transactions cost more?

Yes. A simple payment grows from about 225 bytes to between 4 and 8 kilobytes depending on the algorithm, and the fee grows with size unless the community discounts signature data. See the table in the [README](../README.md).

## Is mining affected?

Not meaningfully. Quantum computers give at most a quadratic speed-up against Scrypt proof of work, far less dangerous than the break of signatures.

## Who wrote this, and is it official?

It is an independent community draft, not an official Dogecoin document. It was written with AI assistance and needs expert review.
