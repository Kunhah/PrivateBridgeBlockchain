# Upstream inventory

Composed, not copied: no consensus or cryptography source has been vendored into
this repository. Licenses and notices of the dependencies below apply.

## In use

| Need | Dependency | Notes |
|---|---|---|
| Proof system | [arkworks](https://github.com/arkworks-rs) `ark-groth16`, `ark-bn254`, `ark-r1cs-std`, `ark-relations` 0.6 (MIT OR Apache-2.0) | Groth16 over BN254. Requires a per-circuit trusted setup, which this project does not yet have. |
| Poseidon | `ark-crypto-primitives` 0.6 sponge (MIT OR Apache-2.0) | Grain-LFSR reference parameters, generated deterministically at first use. |
| Signatures | `ed25519-dalek` 2 (BSD-3-Clause) | Validator votes and bridge signer signatures; `verify_strict` everywhere. |
| Key agreement | `curve25519-dalek` 4, Ristretto255 (BSD-3-Clause) | Sealed box for note ciphertexts and withdrawal destinations. |
| Authenticated encryption | `chacha20poly1305` 0.10 (Apache-2.0 OR MIT) | One fresh key per message, so the fixed nonce is safe. |
| Hashing outside the field | `sha2`, `sha3` (Apache-2.0 OR MIT) | Canonical payload digests and key derivation. |

## Studied, not imported

| Topic | Source | Why |
|---|---|---|
| Shielded note design | [Zcash Sapling/Orchard specifications](https://zips.z.cash/protocol/protocol.pdf) | The note/nullifier/anchor model this chain follows. |
| Rust shielded actions | [Penumbra](https://github.com/penumbra-zone/penumbra) (MIT OR Apache-2.0) | Component separation between ledger, circuits, and wallet. |
| CryptoNote privacy | [Monero](https://github.com/monero-project/monero) (BSD-3-Clause) | Stealth addresses and key images; the primitives here are Ristretto-based and are *not* Monero-compatible. |
| Transparent proving | [Halo2](https://github.com/zcash/halo2), [Plonky3](https://github.com/Plonky3/Plonky3) | Candidates for removing the trusted setup. |
| Cross-chain verification | IBC and light-client designs | The direction deposits must move in: client-verified finality rather than attestation. |

## Policy

Before importing any code: pin a commit, record the license and notices, run
known-answer tests against the upstream vectors, and have the integration
reviewed. Popularity is not a security review.
