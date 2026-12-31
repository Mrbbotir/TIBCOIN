# TIBCOIN (TIB) — Independent Post-Quantum Blockchain (MVP)

**TIBCOIN (TIB)** is an independent, fair-launch, post-quantum Layer-1 blockchain written in Rust.

## Core Principles
- **True Independence:** Dedicated P2P network, ledger, consensus engine, RPC server, miner, and wallet (not a token or smart contract).
- **Fair Public Launch:** Zero premine, zero founder share, zero hidden allocations (Genesis coinbase output value = `0`).
- **Post-Quantum Cryptography:** Standardized **NIST FIPS 204 ML-DSA-65** (`fips204`) transaction signatures with SegWit-style detached witnesses and domain-separated **BLAKE3-256** hashing.
- **Upgrade-Ready Architecture:**
  - **UTXO + Detached Witness (`Transaction.shielded_bundle`):** Ready for Phase-3 post-quantum **STARK** private transactions (Note Commitments + Nullifiers).
  - **Pluggable `ConsensusProof`:** Active `NativePow` in MVP, with typed `QtcAuxPowProof` and `QtcExternalVerifier` trait ready for Phase-2 **Hybrid Quantus (QTC) AuxPoW** merge mining.

---

## Workspace Structure

| Crate | Purpose |
|---|---|
| `crates/tib-crypto` | NIST FIPS 204 ML-DSA-65 signatures, BLAKE3-256 hashing, Merkle trees, BIP-350 Bech32m (`tib1...`, `ttib1...`, `rtib1...`) addresses |
| `crates/tib-primitives` | `Block`, `BlockHeader`, `ConsensusProof` (`NativePow` / `QtcAuxPow`), `Transaction` (UTXO + detached witness + `ShieldedBundleV2` hook), `U256`, zero-premine `genesis_block` |
| `crates/tib-consensus` | Fair-launch emission schedule, LWMA per-block difficulty adjustment, Native PoW, AuxPoW structural verification, full block/UTXO/ML-DSA validator |
| `crates/tib-storage` | ACID `redb` persistent store, UTXO index, `BlockUndo` records, atomic chain reorganization (Reorg) |
| `crates/tib-mempool` | ML-DSA validating transaction pool, double-spend conflict prevention, fee-rate ordering, reorg revalidation |
| `crates/tib-network` | Async Tokio TCP P2P layer: Network Magic/Chain-ID handshake, peer discovery, block/tx gossip, IBD block sync |
| `crates/tib-node` | Full node binary (`tib-node`), `NodeEngine`, HTTP JSON-RPC 2.0 server & client, end-to-end integration tests |
| `crates/tib-miner` | Standalone multi-threaded CPU miner (`tib-miner`) + Phase-2 Quantus Merge-Mining Coordinator module |
| `crates/tib-wallet` | Experimental post-quantum ML-DSA-65 CLI wallet (`tib-wallet`): `init`, `info`, `balance`, `send` |

---

## Quickstart (Build, Test & Run Local Testnet)

### Prerequisites
- Rust stable toolchain (`rustc >= 1.78`, `cargo`): https://rustup.rs

### 1. Build & Run Full Unit + Integration Test Suite
```bash
cargo test --workspace
```

### 2. Create Two Post-Quantum ML-DSA-65 Wallets (Regtest)
```bash
export TIB_WALLET_PASSPHRASE='replace-with-a-private-passphrase'
export TIB_RPC_TOKEN='replace-with-a-long-random-token'
cargo run --bin tib-wallet -- init --wallet alice.json --network regtest
cargo run --bin tib-wallet -- init --wallet bob.json --network regtest
```
Wallet files are encrypted with Argon2id and XChaCha20-Poly1305. Prefer an environment
variable or secret manager over `--passphrase`, which can be visible in process listings.

### 3. Start Two Connected Full Nodes (Local P2P Network)
Terminal 1 (Node A):
```bash
cargo run --bin tib-node -- --network regtest --data-path ./data-a/chain.redb --p2p-addr 127.0.0.1:29333 --rpc-addr 127.0.0.1:29332 --rpc-token "$TIB_RPC_TOKEN"
```

Terminal 2 (Node B connected to Node A):
```bash
cargo run --bin tib-node -- --network regtest --data-path ./data-b/chain.redb --p2p-addr 127.0.0.1:29343 --rpc-addr 127.0.0.1:29342 --rpc-token "$TIB_RPC_TOKEN" --peer 127.0.0.1:29333
```

### 4. Mine Blocks Publicly to Alice's Address
```bash
cargo run --bin tib-miner -- --rpc-url 127.0.0.1:29332 --rpc-token "$TIB_RPC_TOKEN" --address <ALICE_RTIB1_ADDRESS> --threads 2 --max-blocks 5
```

### 5. Check Balances & Send an ML-DSA-65 Signed Transaction
```bash
cargo run --bin tib-wallet -- balance --wallet alice.json --rpc-url 127.0.0.1:29332
cargo run --bin tib-wallet -- send --wallet alice.json --to <BOB_RTIB1_ADDRESS> --amount 10.0 --fee 0.05 --rpc-url 127.0.0.1:29332
```
The optional `--rpc-token` (or `TIB_RPC_TOKEN`) enables HTTP Bearer authentication on the
node and is supported by both miner and wallet clients. RPC requests have read timeouts and
a 2 MiB body limit; P2P limits connections to 32 peers by default and applies per-peer
message rate limiting.
Mine 1 more block to confirm Alice's transaction, then check Bob's balance on **Node B** (`127.0.0.1:29342`) to verify P2P propagation!

---

## Engineering Documentation
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Detailed protocol & crate architecture
- [`docs/AUXPOW_QUANTUS_SPEC.md`](docs/AUXPOW_QUANTUS_SPEC.md) — Quantus (QTC) Hybrid AuxPoW feasibility, 3-layer commitment chain, 6-file audit checklist, and security model
- [`docs/PRIVACY_STARK_SPEC.md`](docs/PRIVACY_STARK_SPEC.md) — V2 shielded state, exact circuit boundary, nullifier derivation, and verifier integration requirements
- [`docs/ROADMAP_AND_ACCEPTANCE.md`](docs/ROADMAP_AND_ACCEPTANCE.md) — Phased milestones and MVP acceptance criteria verification
