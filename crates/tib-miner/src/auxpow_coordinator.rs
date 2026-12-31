#![allow(dead_code)]
//! Phase-2 Quantus (QTC) Hybrid Merge-Mining Coordinator architecture.
//!
//! This module prepares the exact data structures and commitment assembly flow
//! required to merge-mine TIBCOIN alongside Quantus QPoW without modifying Quantus consensus:
//!
//! 1. Poll `getblocktemplate` from `tib-node` -> obtain `tib_pre_hash` & `tib_target`.
//! 2. Compute `AuxPowCommitment` (`MAGIC || aux_merkle_root || merkle_size || merkle_nonce`).
//! 3. Inject commitment into Quantus block template (`System::remark(commitment.encode())`).
//! 4. Run `quantus-miner` QPoW search on `qtc_pre_hash` with a single QPoW pass:
//!    - If `achieved_difficulty >= D_QTC`: submit full block to Quantus network.
//!    - If `achieved_difficulty >= D_TIB`: assemble `QtcAuxPowProof` (with Substrate Patricia
//!      Trie proof for the `remark` extrinsic) and submit to `tib-node` via `submitblock`.

use tib_consensus::{aux_merkle_slot_index, compute_aux_merkle_root_from_branch, AuxPowCommitment};
use tib_crypto::Hash256;
use tib_primitives::{Block, Nonce64, QtcAuxPowProof};

/// Assembles a single-chain (`merkle_size = 1`) Quantus `System::remark` commitment payload
/// for a candidate TIBCOIN block.
pub fn build_single_chain_commitment(
    tib_block: &Block,
    merkle_nonce: u32,
) -> (AuxPowCommitment, [u8; 48]) {
    let pre_hash = tib_block.header.pre_hash();
    let slot = aux_merkle_slot_index(tib_block.header.chain_id, merkle_nonce, 1);
    let aux_merkle_root = compute_aux_merkle_root_from_branch(pre_hash, &[], slot);
    let commitment = AuxPowCommitment {
        aux_merkle_root,
        aux_merkle_size: 1,
        aux_merkle_nonce: merkle_nonce,
    };
    let encoded = commitment.encode();
    (commitment, encoded)
}

/// Packages verified Quantus parent header + Patricia Trie proof + QPoW nonce into a `QtcAuxPowProof`.
pub fn assemble_auxpow_proof(
    qtc_pre_header_bytes: Vec<u8>,
    qtc_extrinsics_root: Hash256,
    qtc_nonce: Nonce64,
    qtc_commitment_extrinsic: Vec<u8>,
    qtc_extrinsic_trie_proof: Vec<Vec<u8>>,
    qtc_extrinsic_index: u32,
    merkle_nonce: u32,
) -> QtcAuxPowProof {
    QtcAuxPowProof {
        qtc_pre_header_bytes,
        qtc_extrinsics_root,
        qtc_nonce,
        qtc_commitment_extrinsic,
        qtc_extrinsic_trie_proof,
        qtc_extrinsic_index,
        aux_merkle_branch: vec![],
        aux_merkle_size: 1,
        aux_merkle_nonce: merkle_nonce,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tib_consensus::AuxPowCommitment;
    use tib_primitives::{genesis_block, Network, U256};

    #[test]
    fn builds_decodable_single_chain_auxpow_commitment() {
        let blk = genesis_block(Network::Regtest, U256::target_with_leading_zero_bits(4));
        let (commitment, encoded) = build_single_chain_commitment(&blk, 123);
        let mut fake_remark = vec![0x00, 0x07, 0xc0];
        fake_remark.extend_from_slice(&encoded);
        let parsed = AuxPowCommitment::find_in_extrinsic(&fake_remark).expect("commitment found");
        assert_eq!(parsed, commitment);
    }
}
