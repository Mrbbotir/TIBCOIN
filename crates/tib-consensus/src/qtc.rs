use crate::error::ConsensusError;
use crate::pow::QtcExternalVerifier;
use parity_scale_codec::{Compact, Decode, Encode};
use primitive_types::{H256, U512};
use qp_header::Header;
use sp_core::Blake2Hasher;
use sp_runtime::traits::{BlakeTwo256, Header as _};
use sp_trie::{verify_trie_proof, LayoutV0};
use tib_primitives::{Nonce64, U256};

/// Concrete Quantus QPoW and Substrate trie verifier using the audited live
/// Quantus header and qpow-math implementations.
#[derive(Debug, Clone, Copy, Default)]
pub struct QuantusVerifier;

impl QtcExternalVerifier for QuantusVerifier {
    fn verify_and_hash_qtc_pre_header(
        &self,
        qtc_pre_header_bytes: &[u8],
        expected_extrinsics_root: &tib_crypto::Hash256,
    ) -> Result<[u8; 32], ConsensusError> {
        let header = <Header<u32, BlakeTwo256> as Decode>::decode(&mut &*qtc_pre_header_bytes)
            .map_err(|error| {
                ConsensusError::InvalidAuxPow(format!("invalid QTC header: {error}"))
            })?;

        let actual_root = header.extrinsics_root();
        let expected = H256::from_slice(expected_extrinsics_root.as_bytes());
        if actual_root != &expected {
            return Err(ConsensusError::InvalidAuxPow(
                "QTC extrinsics_root mismatch".into(),
            ));
        }

        if header
            .digest()
            .logs
            .iter()
            .any(|item| matches!(item, sp_runtime::generic::DigestItem::Seal(_, _)))
        {
            return Err(ConsensusError::InvalidAuxPow(
                "QTC pre-header must not contain a PoW seal".into(),
            ));
        }

        let hash = header.hash();
        Ok(hash.0)
    }

    fn verify_qtc_extrinsic_trie_proof(
        &self,
        extrinsics_root: &tib_crypto::Hash256,
        extrinsic_index: u32,
        extrinsic_bytes: &[u8],
        trie_proof: &[Vec<u8>],
    ) -> Result<(), ConsensusError> {
        let root = H256::from_slice(extrinsics_root.as_bytes());
        let key = Compact(extrinsic_index).encode();
        let item = (key, Some(extrinsic_bytes));

        verify_trie_proof::<LayoutV0<Blake2Hasher>, _, _, _>(
            &root,
            trie_proof,
            core::iter::once(&item),
        )
        .map_err(|error| {
            ConsensusError::InvalidAuxPow(format!("invalid QTC extrinsic trie proof: {error}"))
        })
    }

    fn verify_qtc_qpow(
        &self,
        qtc_pre_hash: [u8; 32],
        qtc_nonce: &Nonce64,
        tib_target: U256,
    ) -> Result<(), ConsensusError> {
        let target = tib_target.to_be_bytes();
        let mut target512 = [0u8; 64];
        target512[..32].copy_from_slice(&target);
        let target = U512::from_big_endian(&target512);
        if target.is_zero() {
            return Err(ConsensusError::InvalidAuxPow(
                "QTC difficulty target cannot be zero".into(),
            ));
        }

        let difficulty = U512::MAX / target;
        let (valid, _) = qpow_math::is_valid_nonce(qtc_pre_hash, *qtc_nonce.as_bytes(), difficulty);
        if valid {
            Ok(())
        } else {
            Err(ConsensusError::InvalidPow)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_db::{HashKey, MemoryDB};
    use sp_runtime::generic::Digest;
    use sp_trie::{generate_trie_proof, DBValue, TrieDBMutBuilder, TrieMut};

    #[test]
    fn verifies_real_quantus_header_and_v0_extrinsic_trie_proof() {
        let extrinsic = vec![0x00, 0x07, 0xc0];
        let extrinsic_index = 3u32;
        let key = Compact(extrinsic_index).encode();

        let mut db = MemoryDB::<Blake2Hasher, HashKey<Blake2Hasher>, DBValue>::default();
        let mut root = H256::zero();
        {
            let mut trie =
                TrieDBMutBuilder::<LayoutV0<Blake2Hasher>>::new(&mut db, &mut root).build();
            trie.insert(&key, &extrinsic).unwrap();
        }
        let proof =
            generate_trie_proof::<LayoutV0<Blake2Hasher>, _, _, _>(&db, root, &[&key]).unwrap();

        let header = Header::<u32, BlakeTwo256>::new_with_zk_root(
            10,
            root,
            H256::zero(),
            H256::zero(),
            H256::zero(),
            Digest::default(),
        );
        let pre_header = header.encode();
        let expected_root = tib_crypto::Hash256::from_slice(root.as_bytes()).unwrap();
        let verifier = QuantusVerifier;

        let pre_hash = verifier
            .verify_and_hash_qtc_pre_header(&pre_header, &expected_root)
            .unwrap();
        assert_eq!(pre_hash, header.hash().0);
        verifier
            .verify_qtc_extrinsic_trie_proof(&expected_root, extrinsic_index, &extrinsic, &proof)
            .unwrap();

        let wrong = [0u8; 32];
        let wrong = tib_crypto::Hash256::new(wrong);
        assert!(verifier
            .verify_qtc_extrinsic_trie_proof(&wrong, extrinsic_index, &extrinsic, &proof)
            .is_err());
    }

    #[test]
    fn verifies_real_qpow_math_against_tib_target() {
        let target = U256::MAX;
        let block_hash = [0x42u8; 32];
        let nonce = (0u64..)
            .map(Nonce64::from_u64)
            .find(|nonce| qpow_math::is_valid_nonce(block_hash, *nonce.as_bytes(), U512::one()).0)
            .expect("an easy real QPoW nonce should exist");

        QuantusVerifier
            .verify_qtc_qpow(block_hash, &nonce, target)
            .unwrap();
    }

    #[test]
    fn rejects_duplicate_commitments_invalid_trie_and_insufficient_qpow() {
        let commitment = crate::pow::AuxPowCommitment {
            aux_merkle_root: tib_crypto::Hash256::new([1u8; 32]),
            aux_merkle_size: 1,
            aux_merkle_nonce: 7,
        };
        let mut duplicate = commitment.encode().to_vec();
        duplicate.extend_from_slice(&commitment.encode());
        assert!(crate::pow::AuxPowCommitment::find_in_extrinsic(&duplicate).is_none());

        let verifier = QuantusVerifier;
        let block_hash = [0x42u8; 32];
        let nonce = Nonce64::ZERO;
        assert!(verifier
            .verify_qtc_qpow(block_hash, &nonce, U256::ONE)
            .is_err());
    }

    #[test]
    fn rejects_oversized_auxpow_proof_before_verification() {
        let header = tib_primitives::BlockHeader {
            version: 1,
            chain_id: 1,
            height: 1,
            parent_hash: tib_crypto::Hash256::ZERO,
            tx_merkle_root: tib_crypto::Hash256::ZERO,
            state_root: tib_crypto::Hash256::ZERO,
            timestamp: 1,
            target: U256::MAX,
            consensus_proof: tib_primitives::ConsensusProof::NativePow {
                nonce: Nonce64::ZERO,
            },
        };
        let proof = tib_primitives::QtcAuxPowProof {
            qtc_pre_header_bytes: vec![],
            qtc_extrinsics_root: tib_crypto::Hash256::ZERO,
            qtc_nonce: Nonce64::ZERO,
            qtc_commitment_extrinsic: vec![0; crate::pow::MAX_AUXPOW_PROOF_BYTES],
            qtc_extrinsic_trie_proof: vec![],
            qtc_extrinsic_index: 0,
            aux_merkle_branch: vec![],
            aux_merkle_size: 1,
            aux_merkle_nonce: 0,
        };

        assert!(matches!(
            crate::pow::verify_qtc_auxpow(&header, &proof, &QuantusVerifier),
            Err(crate::ConsensusError::InvalidAuxPow(_))
        ));
    }
}
