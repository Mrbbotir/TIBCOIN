# Quantus Live Source Audit and AuxPoW Feasibility

Audit date: 2026-12-31

## Repositories and exact revisions

The live source was cloned to `/tmp/quantus-audit` and was not added to this repository.

- Quantus chain: `https://github.com/Quantus-Network/chain`
  - Commit: `2415b81dff11033dbdaeef1a37e7a572cb58282c`
- Quantus miner: `https://github.com/Quantus-Network/quantus-miner`
  - Commit: `003cfbd40dff34a0e26c11730189928c8011ad6b` (verified from `git rev-parse HEAD`)

The commit hashes above are the exact audited revisions. The following citations use repository-relative file paths and 1-based line numbers from those revisions.

## Phase A findings

### 1. Block header

Source: `primitives/header/src/lib.rs`, commit `2415b81dff11033dbdaeef1a37e7a572cb58282c`.

- `Header` has `parent_hash`, `number`, `state_root`, `extrinsics_root`, `zk_tree_root`, and `digest`, in that order (`primitives/header/src/lib.rs:147-173`). The derive macro includes SCALE `Encode`/`Decode` (`:147`), so the header is SCALE-encoded as a composite in this field order.
- The custom header hash is Poseidon2 over a felt-aligned preimage, not Blake2 (`:263-350`). The preimage binds `parent_hash`, block number, `state_root`, `extrinsics_root`, `zk_tree_root`, and the SCALE-encoded digest (`:299-348`). Thus `extrinsics_root` is committed by the pre-seal header hash.
- The digest is SCALE-encoded and copied into a fixed commitment window (`:329-346`). Consensus import extracts the PoW seal and verifies the header as a pre-seal header before hashing (`client/consensus/qpow/src/lib.rs:571-590`). Therefore, when the seal is removed, the canonical QPoW pre-hash commits to `extrinsics_root` and excludes `Seal`.

Conclusion: the header design supports a trustless TIB proof containing a QTC pre-seal header and `extrinsics_root`.

### 2. QPoW math

Source: `qpow-math/src/lib.rs`, commit `2415b81dff11033dbdaeef1a37e7a572cb58282c`.

- `is_valid_nonce(block_hash, nonce, difficulty)` is at `qpow-math/src/lib.rs:7-27`.
- It rejects zero difficulty (`:8-14`), concatenates the 32-byte block hash and 64-byte nonce into a 96-byte input (`:30-37`), calls `qp_poseidon_core::hash_squeeze_twice` (`:39-43`), converts the 64-byte result to big-endian `U512` (`:42-43`), computes `target = U512::MAX / difficulty`, and accepts `hash_result < target` (`:20-26`).
- The implementation is stateless: it has no runtime or chain-state dependency. It is pure deterministic arithmetic plus `get_nonce_hash`.
- The Poseidon2 implementation used by `qpow-math` is `qp-poseidon-core` 3.1.0. Its parameters are Goldilocks field, width 12, rate 8, capacity 4, output 4 field elements, 22 internal rounds, 8 external rounds, S-box exponent 7, and seed `0x3141592653589793` (`qp-poseidon-core-3.1.0/src/poseidon2.rs:9-32,82-95`; S-box at `:129-136`). The exact `hash_squeeze_twice` operation is in `qp-poseidon-core-3.1.0/src/lib.rs:206-216`.

Conclusion: the QPoW algorithm can be implemented inside TIB without trusted external computation.

### 3. Seal and verified block hash

Sources:

- `primitives/consensus/qpow/src/lib.rs`
- `client/consensus/qpow/src/lib.rs`

Commit: `2415b81dff11033dbdaeef1a37e7a572cb58282c`.

- `Seal` is `Vec<u8>` and the engine ID is `b"pow_"` (`primitives/consensus/qpow/src/lib.rs:7-9`).
- Consensus extracts `DigestItem::Seal` and removes it from the header digest before hashing (`client/consensus/qpow/src/lib.rs:524-538`).
- The pre-seal header is hashed at `client/consensus/qpow/src/lib.rs:573-580`.
- The 64-byte seal is decoded to the nonce and `pre_hash.0` is passed to `verify_and_get_achieved_difficulty` (`client/consensus/qpow/src/lib.rs:582-590`).

Conclusion: a proof must supply the exact 64-byte nonce and the SCALE-encoded pre-seal header; the TIB verifier must derive the same Poseidon header hash after removing the seal.

### 4. Arbitrary-byte extrinsic and trie state version

Sources:

- `runtime/src/configs/mod.rs`
- `pallets/frame-system/src/lib.rs`
- `runtime/src/lib.rs`

Commit: `2415b81dff11033dbdaeef1a37e7a572cb58282c`.

- Runtime `frame_system::Config` derives the solo-chain default configuration (`runtime/src/configs/mod.rs:102-106`).
- The solo-chain default explicitly sets `BaseCallFilter = Everything` (`pallets/frame-system/src/lib.rs:392-466`). Runtime does not override `BaseCallFilter`, so signed `System::remark(Vec<u8>)` dispatch is permitted.
- `System::remark` accepts an arbitrary `Vec<u8>` (`pallets/frame-system/src/lib.rs:727-733`) and `System::remark_with_event` also accepts arbitrary bytes (`:836-844`).
- Runtime `VERSION.system_version` is `1` (`runtime/src/lib.rs:82-92`).
- Substrate `sp-version 43.0.0` maps `system_version` 0 or 1 to `StateVersion::V0` for `extrinsics_root_state_version` (`sp-version 43.0.0/src/lib.rs:726-737` in the downloaded crates.io source). This agrees with frame-system's use of `T::Version::get().extrinsics_root_state_version()` at `pallets/frame-system/src/lib.rs:2093-2102`.

Conclusion: a 48-byte `TIBAUXP1` commitment can be embedded in a signed `System::remark` extrinsic, and the inclusion proof must use Substrate ordered-trie `StateVersion::V0` with BlakeTwo256 (`runtime/src/configs/mod.rs:119-123`).

### 5. Quantus miner interface

Source repository: `https://github.com/Quantus-Network/quantus-miner`, commit `003cfbd40dff34a0e26c11730189928c8011ad6b`.

- The miner protocol is QUIC/TLS 1.3, ALPN `quantus-miner/2`, default port 9833, and uses `Ready`, `NewJob`, and `JobResult` messages (`quantus-miner/README.md:162-172`).
- `quantus-miner-api` 0.3.0 defines `Ready { token }`, `NewJob(MiningRequest)`, and `JobResult(MiningResult)` (`quantus-miner-api-0.3.0/src/lib.rs:29-55`). `MiningRequest` carries `job_id`, hex `mining_hash`, and decimal `difficulty` (`:112-120`).
- The node-to-miner job is not a full block template: it supplies only the mining hash and difficulty, and the miner starts an independent nonce search (`quantus-miner/crates/miner-service/src/quic.rs:241-249,286-329`). The job-result response supplies hex nonce and the winning 64-byte work (`quantus-miner-api-0.3.0/src/lib.rs:122-139`).
- The miner service submits `JobResult::Completed` to the node through the QUIC protocol (`quantus-miner/crates/miner-service/src/quic.rs:192-218`).

Conclusion: the present public miner protocol is sufficient for QPoW nonce search but does not expose a block-template API containing arbitrary extrinsics or a Patricia-Merkle proof. A merge-mining proxy must therefore obtain and assemble the QTC block template through the chain's node RPC/template API and bridge that template to the miner protocol, rather than assume the miner itself injects the commitment.

## Feasibility decision

**AuxPoW is feasible without modifying Quantus consensus.**

There is no Phase-A blocker. Quantus permits arbitrary-byte `System::remark` extrinsics, the QPoW pre-hash excludes the 64-byte seal and includes `extrinsics_root`, `is_valid_nonce` is stateless, and the exact extrinsics trie version is V0.

## Phase B implementation constraints established by the audit

1. Implement a concrete TIB `QtcExternalVerifier` using `qp-poseidon-core` 3.1.0-compatible Poseidon2 logic and QPoW math.
2. Decode the SCALE-encoded pre-seal header, verify that the supplied `extrinsics_root` matches it, and calculate the canonical Poseidon header hash.
3. Verify the commitment extrinsic with a Substrate ordered Patricia-Merkle Trie proof using BlakeTwo256 and `StateVersion::V0`.
4. Verify the 64-byte QPoW nonce against TIB target difficulty using `U512::MAX / difficulty`.
5. The merge-mining proxy must construct a QTC template containing the commitment, obtain the exact extrinsic index/root/trie proof, and coordinate the QTC miner job and TIB proof submission.

## Exact blocker status

No blocker was found for Phase B. This report does not claim that the existing TIB implementation is complete; implementation and realistic proof tests remain required.

## Phase B implementation status

The concrete `QtcExternalVerifier` is implemented in
`crates/tib-consensus/src/qtc.rs` and exported as `QuantusVerifier`.

- It uses the audited Quantus `qp-header` and `qpow-math` revisions at commit
  `2415b81dff11033dbdaeef1a37e7a572cb58282c`.
- It SCALE-decodes the pre-seal Quantus header, verifies `extrinsics_root`,
  rejects an embedded PoW seal, and derives the canonical Quantus header hash.
- It verifies ordered-trie inclusion using `sp-trie::LayoutV0<Blake2Hasher>`,
  matching Quantus `StateVersion::V0`.
- It converts TIB target to U512 difficulty space and delegates QPoW
  verification to audited `qpow-math::is_valid_nonce`.
- Independent NativePoW/AuxPoW LWMA targets are selected by proof mode in
  `crates/tib-consensus/src/difficulty.rs` and
  `crates/tib-consensus/src/validator.rs`.
- Tests cover a real SCALE header, real V0 trie proof, real QPoW math,
  duplicate commitments, invalid/insufficient proof cases, and oversized
  proof rejection.
