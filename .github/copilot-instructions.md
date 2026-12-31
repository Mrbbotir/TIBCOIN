# TIBCOIN Engineering Guardrails for Coding Agents

You are working on **TIBCOIN (TIB)**, an independent, fair-launch, post-quantum Layer-1 blockchain written in Rust.

## Non-Negotiable Constraints
1. **No Custom Cryptography:** Never invent or roll custom cryptographic primitives. Use only audited/standard Rust crates (`fips204` for NIST FIPS 204 ML-DSA-65, `blake3`, and audited Poseidon2/trie crates when integrating Quantus).
2. **Fair Launch / Zero Premine:** Never add premine outputs, founder taxes, developer fees, or privileged keys in Genesis or consensus rules. Genesis block coinbase outputs MUST remain empty (`value == 0`).
3. **Architecture Preservation:** Keep the modular 9-crate Rust workspace (`tib-crypto`, `tib-primitives`, `tib-consensus`, `tib-storage`, `tib-mempool`, `tib-network`, `tib-node`, `tib-miner`, `tib-wallet`), UTXO + SegWit-style detached witness model, and pluggable `ConsensusProof` enum.
4. **Honesty & Verification:** Never make unverified security claims. Every consensus rule, storage transition, and cryptographic check must be backed by passing unit and integration tests.
5. **Mandatory Checks Before Finishing:** Always run and ensure zero errors on:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
