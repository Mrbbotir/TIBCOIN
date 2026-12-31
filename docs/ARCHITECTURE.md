# TIBCOIN Technical Architecture (Model C — Modular Rust)

## 1. Ledger Model: UTXO with SegWit-Style Detached Witnesses
TIBCOIN intentionally uses a **UTXO ledger** rather than an Account-based state machine:
1. **Post-Quantum Signature Overhead Management:** NIST FIPS 204 **ML-DSA-65** signatures are `3,309` bytes and public keys are `1,952` bytes. Detaching witnesses from the transaction core (`TxCoreRef`):
   - Eliminates transaction malleability (`txid` commits strictly to inputs, outputs, version, lock_time, and future `shielded_bundle`).
   - Enables weighted block limits (`weight = core_bytes * 4 + witness_bytes * 1`, `max_block_weight = 8,000,000` WU).
   - Allows future witness pruning for light/pruned nodes.
2. **STARK Privacy Readiness (Phase 3):** Post-quantum zero-knowledge privacy requires transparent-setup **STARKs** operating over a **Note Commitment Tree** and **Nullifier Set** — a model natively isomorphic to UTXOs (`Transaction.shielded_bundle: Option<ShieldedBundleV2>` and `BlockHeader.state_root`).

## 2. Cryptography Policy (Zero Custom Crypto)
- **Digital Signatures:** `fips204::ml_dsa_65` (NIST FIPS 204, Security Level 3) with explicit domain separation context `b"TIBCOIN-TX-V1"`.
- **Hashing & Merkle Trees:** `blake3` (256-bit) with explicit length-prefixed domain separation for every structure (`TIBCOIN-TXID-V1`, `TIBCOIN-SIGHASH-ALL-V1`, `TIBCOIN-HEADER-PREHASH-V1`, `TIBCOIN-BLOCK-HASH-V1`, `TIBCOIN-MERKLE-LEAF`, `TIBCOIN-MERKLE-NODE`).
- **Addresses:** BIP-350 **Bech32m** over 32-byte domain-hashed ML-DSA public keys (`tib1...` mainnet, `ttib1...` testnet, `rtib1...` regtest), keeping addresses compact despite 1.95 KB raw public keys.

## 3. Consensus & Monetary Policy
- **Zero Premine:** `genesis_block()` creates a height-0 coinbase with `outputs = []` (0 TIB issued at genesis).
- **Emission:** `50 TIB` initial subsidy per block (1 TIB = `10^8` tiboshis), halving every `210,000` blocks (~21,000,000 TIB cap).
- **Difficulty Adjustment:** **LWMA (Linearly Weighted Moving Average)** per block with solve-time clamping `[1, 6*T]` and per-step ratio clamping `[0.5x, 2.0x]`.
- **Fork Choice Rule:** Strict heaviest cumulative **target work** (`sum(floor(2^256 / (target + 1)))`). Raw lucky PoW difficulty is **never** added to chain work (critical defense against AuxPoW reorg amplification).

## 4. Storage & Atomic Reorganization (`tib-storage`)
- Backed by pure-Rust ACID `redb` (`blocks`, `cumulative_work`, `height_to_hash`, `utxos`, `block_undo`, `meta`).
- Every canonical block stores a `BlockUndo` snapshot of all UTXOs it spent.
- When a side branch exceeds the canonical tip's cumulative target work:
  1. The rollback and full re-validation of the new branch are simulated in memory first.
  2. Only if every block and ML-DSA signature on the heavier fork is valid is the entire Reorg committed inside a **single atomic `redb` write transaction**.
