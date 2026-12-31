# Quantus (QTC) Hybrid AuxPoW Technical Specification & Audit Plan

## 1. Executive Answer
**Yes** — TIBCOIN can verify Quantus QPoW merge-mining proofs trustlessly **without modifying Quantus consensus**, provided two verifiable conditions hold in the live Quantus chain codebase:
1. Quantus permits an extrinsic carrying >= 48 arbitrary bytes (e.g. `frame_system::Call::remark`) in its `BaseCallFilter`, OR permits an extra `DigestItem::Other` in the header.
2. Quantus computes `qtc_pre_hash` over header fields including `extrinsics_root` (excluding `Seal`), and `qpow_math::is_valid_nonce(block_hash, nonce, difficulty)` is stateless.

## Activation Policy

`ConsensusParams::auxpow_activation_height` is a network-specific consensus
configuration:

- Regtest activates Hybrid AuxPoW at height 1 for local and integration testing.
- Testnet remains disabled (`None`) until its activation height is coordinated
  and documented for all testnet operators.
- Mainnet remains disabled (`None`) until an activation height is selected and
  coordinated with the network's full release process.

Native and AuxPoW blocks use independent LWMA target schedules. A node must
accept the configured activation height and the concrete `QuantusVerifier`
before it can validate `QtcAuxPow` blocks.

**Why Quantus's Runtime API lacks an AuxPoW argument (and why that is expected):**
In AuxPoW, the parent chain (Quantus) never knows about or validates child chains. All AuxPoW verification executes exclusively inside **TIBCOIN nodes** (`tib-consensus::pow::verify_qtc_auxpow`).

---

## 2. Three Cryptographically Independent Layers

```text
TIB Header pre_hash (32B)
   └─► AuxPoW Binary Merkle Branch (chain_id-bound slot) ─► aux_merkle_root (32B)
          └─► 48B AuxPowCommitment ("TIBAUXP1" || root || size || nonce)
                 └─► Quantus Extrinsic (e.g. System::remark)
                        └─► Substrate Patricia-Merkle Trie Proof ─► qtc_extrinsics_root
                               └─► Quantus Pre-Seal Header ─► qtc_pre_hash (32B)
                                      └─► QPoW is_valid_nonce(qtc_pre_hash, nonce[64], tib_difficulty)
```

1. **Embedding Data in QTC:** Only the 48-byte `AuxPowCommitment` is placed in a QTC block template (never the full TIB block). Shares meeting `D_TIB` but `< D_QTC` are **never broadcast to Quantus**, incurring zero QTC fees and zero QTC chain bloat.
2. **Proving Inclusion in QTC:** Verified via Substrate **Ordered Patricia-Merkle Trie Proof** against `qtc_extrinsics_root` without downloading the QTC block body or trusting any QTC node.
3. **Proving QPoW Work:** Verified statelessly inside TIBCOIN by calling audited `qpow-math::is_valid_nonce` against `tib_target` (converted to QPoW difficulty `U512`).

---

## 3. Defense Against Attacks
- **Replay Attack:** `tib_pre_hash` commits to `parent_hash`, `height`, `tx_merkle_root`, and `chain_id`. Slot index `(chain_id * 1103515245 + 12345 + merkle_nonce) % merkle_size` binds each proof to a single chain slot.
- **Double Reward / Duplicate Commitment:** `AuxPowCommitment::find_in_extrinsic` strictly rejects any extrinsic containing duplicate `TIBAUXP1` markers.
- **DoS via Bloated Proofs:** `MAX_AUXPOW_PROOF_BYTES = 16 KiB` enforced prior to cryptographic verification.
- **Reorg Amplification:** Fork choice accumulates **target work**, never achieved QTC PoW work.
- **Zero-Cost 51% Attack by Non-Participating QTC Miners:** Mitigated by activating AuxPoW strictly in **Hybrid Dual-PoW Mode** (maintaining independent Native PoW difficulty alongside AuxPoW difficulty with capped AuxPoW weight share) rather than 100% pure AuxPoW.

---

## 4. Mandatory 6-File Quantus Source Audit Checklist (Before Phase-2 Activation)
Before plugging the concrete `QtcExternalVerifier` implementation into `tib-consensus`:
1. `primitives/header/src/lib.rs` — Confirm exact `Header` SCALE layout, hasher (`BlakeTwo256` vs `Poseidon`), and `pre_hash` excluding `Seal`.
2. `qpow-math/src/lib.rs` — Confirm `is_valid_nonce` is 100% stateless and extract exact Poseidon2 parameters and `U512` difficulty conversion.
3. `client/consensus/qpow/src/lib.rs` & `primitives/consensus/qpow/src/lib.rs` — Confirm exact `Seal` encoding and exact hash fed as `block_hash`.
4. `pallets/qpow/src/lib.rs` & `runtime/src/apis.rs` (+ `runtime/src/lib.rs`) — Confirm `System::remark` (or memo call) is allowed by `BaseCallFilter` and confirm `StateVersion` (`V0`/`V1`) of `extrinsics_root`.
5. `quantus-miner` — Inspect job polling & share submission protocol to wire `crates/tib-miner/src/auxpow_coordinator.rs`.
