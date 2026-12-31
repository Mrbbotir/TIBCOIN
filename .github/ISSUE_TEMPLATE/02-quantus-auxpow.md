---
name: "Phase 2: Live Quantus Audit & Hybrid AuxPoW"
about: "Audit live Quantus (QTC) repos and implement QtcExternalVerifier + Hybrid Dual-PoW"
title: "Audit live Quantus (QTC) repositories and implement Phase-2 Hybrid AuxPoW (QtcExternalVerifier)"
labels: ["auxpow", "phase-2", "research"]
---

## Context
Read `docs/AUXPOW_QUANTUS_SPEC.md`, `crates/tib-consensus/src/pow.rs` (`QtcAuxPowProof`, `QtcExternalVerifier`, `verify_qtc_auxpow`), and `crates/tib-miner/src/auxpow_coordinator.rs`.

Our goal is to enable TIBCOIN to verify Quantus (QTC) QPoW merge-mining proofs **trustlessly inside TIBCOIN nodes without modifying Quantus consensus**, activated strictly in **Hybrid Dual-PoW mode** (separate LWMA targets for NativePoW and QtcAuxPow to mitigate zero-cost 51% attacks by non-participating QTC miners).

## Phase A — Live Source Audit (Do NOT assume prior claims)
Inspect the latest commits of:
- `https://github.com/Quantus-Network/chain`
- `https://github.com/Quantus-Network/quantus-miner`

Audit and document with exact file paths, line numbers, and commit hashes in `docs/QUANTUS_AUDIT_REPORT.md`:
1. `primitives/header/src/lib.rs`: Exact `Header` fields, SCALE encoding, hashing algorithm, and confirmation that `pre_hash` commits to `extrinsics_root` while excluding `Seal`.
2. `qpow-math/src/lib.rs`: Exact `is_valid_nonce(block_hash, nonce, difficulty)` implementation, Poseidon2 parameters, `U512` distance/difficulty formula, and confirmation of statelessness.
3. `client/consensus/qpow/src/lib.rs` and `primitives/consensus/qpow/src/lib.rs`: Exact `Seal` structure and what hash is passed as `block_hash`.
4. `pallets/qpow/src/lib.rs`, `runtime/src/apis.rs`, and `runtime/src/lib.rs`: Whether `System::remark` (or another arbitrary-byte extrinsic/digest) is permitted by `BaseCallFilter`, and the exact `StateVersion` (`V0` vs `V1`) used for `extrinsics_root`.
5. `quantus-miner`: Exact job/template RPC or Stratum interface for building a Merge-Mining Proxy.

## Phase B — Implementation (only if Phase A confirms feasibility without modifying QTC consensus)
1. Implement a real `QtcExternalVerifier` crate/module inside `tib-consensus` using the audited `qpow-math` logic and Substrate Patricia-Merkle Trie verification (`sp-trie` / `trie-db` with Quantus's exact hasher and `StateVersion`).
2. Add Hybrid Dual-PoW target tracking (independent LWMA targets for `NativePow` and `QtcAuxPow`) behind `ConsensusParams::auxpow_activation_height`.
3. Complete `crates/tib-miner/src/auxpow_coordinator.rs` to bridge a Quantus block template + TIBCOIN `getblocktemplate` into a single QPoW mining pass.
4. Add full unit & integration tests using realistic SCALE-encoded Quantus pre-headers, real Patricia-Merkle Trie proofs, and real `qpow-math::is_valid_nonce` vectors, plus negative tests for:
   - Replay attack (different `chain_id` or `parent_hash`)
   - Duplicate `TIBAUXP1` commitment in extrinsic
   - Invalid Trie proof / forged `extrinsics_root`
   - Insufficient QPoW difficulty vs TIB target
   - Oversized DoS proof (`> MAX_AUXPOW_PROOF_BYTES`)

If Phase A reveals that Quantus blocks all arbitrary-byte extrinsics and digests, STOP before Phase B, document the exact blocker with code citations in `docs/QUANTUS_AUDIT_REPORT.md`, and propose the minimal upstream or alternative design.

## Acceptance Criteria
- `docs/QUANTUS_AUDIT_REPORT.md` cites exact commit hashes and verified code behavior (zero guesswork).
- All existing MVP tests plus new AuxPoW positive/negative tests pass under `cargo test --workspace`.
