---
name: "Phase 1: Compile, Harden & Test TIBCOIN MVP"
about: "Verify, compile, fix lints, and pass full test suite for the 9-crate Rust MVP workspace"
title: "Verify, compile, harden, and pass full test suite for TIBCOIN MVP"
labels: ["mvp", "phase-1"]
---

## Context
The initial 9-crate Rust workspace for TIBCOIN (Model C modular UTXO architecture with NIST FIPS 204 ML-DSA-65 signatures, BLAKE3-256, LWMA difficulty adjustment, `redb` atomic storage/reorg, Tokio TCP P2P, JSON-RPC, CPU miner, and CLI wallet) has been scaffolded. See `README.md`, `docs/ARCHITECTURE.md`, and `docs/ROADMAP_AND_ACCEPTANCE.md`.

## Tasks
1. Run `cargo build --workspace` and resolve any compiler errors or crate version API mismatches (specifically verify `fips204`, `redb`, `bincode`, and `tokio` APIs).
2. Run `cargo clippy --workspace --all-targets -- -D warnings` and fix all warnings cleanly without suppressing real bugs.
3. Run `cargo test --workspace` and ensure every unit test and multi-node integration test passes reliably (no flaky timing issues in P2P/IBD tests).
4. Add missing edge-case unit tests if needed for:
   - Invalid ML-DSA-65 signature / wrong public key / malformed Bech32m address rejection
   - Double-spend rejection within the same block and across consecutive blocks
   - Excessive coinbase reward rejection and immature coinbase spending rejection
   - Block timestamp violations (older than MTP or too far in the future)
   - Fork choice strictly using cumulative target work (never lucky raw PoW hash work)
5. Add an end-to-end smoke test script (`scripts/local_testnet_smoke.sh`) that boots 2 regtest nodes, creates 2 ML-DSA wallets, mines blocks, sends a signed transaction, confirms it, and verifies matching balance on Node B.

## Acceptance Criteria
- `cargo fmt --all -- --check` passes.
- `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --workspace` passes 100% deterministically.
- Zero premine invariant in Genesis remains intact.
- Provide a short PR summary listing any API adjustments made and exact test results.
