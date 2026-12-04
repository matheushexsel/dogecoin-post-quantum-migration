# Sources and confidence levels

This proposal was written on December 4, 2026, two days after the NSA advisory. The primary documents could not be retrieved when drafting, so the description of the advisory rests on press coverage. Check the primary sources before quoting any of it.

## The December 2026 advisory

| Claim | Confidence | Source |
|---|---|---|
| NSA urged faster post-quantum migration for National Security Systems on December 2, 2026 | Reported consistently by several outlets | [The Hacker News](https://thehackernews.com/2026/12/nsa-urges-immediate-post-quantum.html), [CNBC](https://www.cnbc.com/2026/12/02/nsa-post-quantum-cryptography-ai-risk.html), [CSO Online](https://www.csoonline.com/article/4256210/nsa-urges-immediate-post-quantum-shift-after-ai-labs-report-cryptography-breakthroughs.html), [CyberInsider](https://cyberinsider.com/nsa-urges-immediate-post-quantum-cryptography-transition/) |
| Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle backed the guidance | Reported by press | [Al Jazeera](https://www.aljazeera.com/news/2026/12/4/tech-giants-sound-alarm-over-encryption-tech-what-you-need-to-know) |
| NSA said there is no immediate or widespread threat and did not name affected algorithms | Reported by press | Same as above |
| An accompanying "Immediate Actions" document asks operators to inventory ECDH, ECDSA on curves other than P-384 or P-521, and EdDSA | Reported by press, not verified against the document | [Info-Tech](https://www.infotech.com/research/nsa-issues-advisory-on-post-quantum-cryptography-what-cios-and-cisos-need-to-do-now) |
| Part of the AI-assisted research concerns mathematical problems behind lattice-based post-quantum cryptography, with no practical attack on standardized algorithms demonstrated | Secondary reporting only; details undisclosed | Press coverage above |

## Status of other chains

| Claim | Confidence | Source |
|---|---|---|
| Bitcoin's BIP-360 and BIP-361 are drafted but not activated | Reported | [The Inference on BlackRock's December 2 paper](https://theinference.org/article/blackrock-graded-the-quantum-defenses-of-the-coins-in-its-own-etfs-and-two-chains-have-no-plan) |
| Ethereum targets 2029, XRP Ledger 2028, Solana has a 2027 target | Secondary reporting, dates vary between outlets | Same, plus [DropsTab](https://news.dropstab.com/research/quantum-resistant-crypto) |
| Dogecoin has an experimental `OP_RETURN` commitment prototype using Falcon-512, Dilithium2 and Raccoon, developed in libdogecoin, and no published migration timeline | Developer posts and crypto press | [Ed Tubbs on X](https://x.com/EdTubbs/status/2042639466301432245), [Coinpaper](https://coinpaper.com/16160/dogecoin-takes-first-step-toward-quantum-resistance-with-mainnet-test), [dogecoin/dogecoin issue 2241](https://github.com/dogecoin/dogecoin/issues/2241) |

## Standards

- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)
