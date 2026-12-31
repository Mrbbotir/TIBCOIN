# TIBCOIN Roadmap & MVP Acceptance Criteria

## Phase 1 — Independent Post-Quantum MVP (Implemented in this Repository)
| Criterion | Verification Method | Location |
|---|---|---|
| Transparent zero-premine Genesis | Unit & Integration Tests | `tib-primitives/src/lib.rs`, `tib-node/tests/integration_tests.rs` |
| NIST FIPS 204 ML-DSA-65 signing & verification | Unit Tests (roundtrip, tamper, wrong context, wrong key) | `tib-crypto/src/lib.rs` |
| Bech32m addresses (`tib1...` / `ttib1...` / `rtib1...`) | Unit Tests (encode/decode + checksum tamper rejection) | `tib-crypto/src/lib.rs` |
| LWMA per-block difficulty retargeting | Unit Tests (fast vs slow block cadence) | `tib-consensus/src/lib.rs` |
| Coinbase maturity & UTXO double-spend prevention | Unit & Integration Tests | `tib-consensus/src/lib.rs`, `tib-mempool/src/lib.rs` |
| Atomic persistent storage & Chain Reorganization | Unit Test (`atomic_reorg_reverts_old_utxos_and_applies_heavier_fork`) | `tib-storage/src/lib.rs` |
| Multi-node TCP P2P gossip + IBD sync | Integration Test (Nodes A, B, C + late-joining Node D) | `tib-node/tests/integration_tests.rs` |
| Public CPU miner + ML-DSA CLI wallet + JSON-RPC | Runnable binaries (`tib-node`, `tib-miner`, `tib-wallet`) | `crates/tib-node`, `crates/tib-miner`, `crates/tib-wallet` |

## Phase 2 — Hybrid Quantus AuxPoW & Network Hardening
- Audit the 6 Quantus repository files and implement `QtcExternalVerifier` using `qpow-math` + `sp-trie`.
- Activate Hybrid Dual-PoW (separate LWMA targets for `NativePow` and `QtcAuxPow`).
- Upgrade `tib-network` transport to `rust-libp2p` (Kademlia DHT + Gossipsub + Compact Blocks).
- Encrypt wallet secret keys at rest (Argon2id + XChaCha20-Poly1305) with BIP-39-style post-quantum seed derivation.

## Phase 3 — Post-Quantum Privacy (STARK Shielded Pool)
- Integrate Poseidon2 Merkle Commitment Tree (`BlockHeader.state_root`) and Nullifier Set.
- Activate `TX_VERSION_V2` with `ShieldedBundleV2` verified via transparent-setup STARK proofs (Plonky3 / Winterfell).
