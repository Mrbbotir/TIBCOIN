use crate::error::ConsensusError;
use crate::pow::{AuxPowCommitment, QtcExternalVerifier};
use parity_scale_codec::{Compact, Decode, Encode};
use primitive_types::{H256, U512};
use qp_header::Header;
use sp_core::Blake2Hasher;
use sp_runtime::{
    generic::DigestItem,
    generic::Era,
    traits::{BlakeTwo256, Header as _},
};
use sp_trie::{verify_trie_proof, LayoutV0};
use tib_primitives::{Nonce64, U256};

const POW_ENGINE_ID: [u8; 4] = *b"pow_";
const PRE_SEAL_POW_DIGEST_ENCODED_LEN: usize = 39;
const SYSTEM_PALLET_INDEX: u8 = 0;
const SYSTEM_REMARK_CALL_INDEX: u8 = 7;
const SIGNED_EXTRINSIC_FORMAT: u8 = 0x84;
const ML_DSA_87_SIGNATURE_WITH_PUBLIC_LEN: usize = 4627 + 2592;
const ML_DSA_65_SIGNATURE_WITH_PUBLIC_LEN: usize = 3309 + 1952;
const SLH_DSA_SHA2_256S_SIGNATURE_WITH_PUBLIC_LEN: usize = 29_856;

/// Concrete Quantus QPoW and Substrate trie verifier using the audited live
/// Quantus header and qpow-math implementations.
#[derive(Debug, Clone, Copy, Default)]
pub struct QuantusVerifier;

fn decode_system_remark_payload(extrinsic_bytes: &[u8]) -> Result<&[u8], ConsensusError> {
    let mut cursor = extrinsic_bytes;
    let outer_len = Compact::<u32>::decode(&mut cursor)
        .map_err(|error| invalid_extrinsic(format!("invalid outer length: {error}")))?;
    if outer_len.0 as usize != cursor.len() {
        return Err(invalid_extrinsic("extrinsic outer length mismatch"));
    }

    let format = read_u8(&mut cursor)?;
    if format != SIGNED_EXTRINSIC_FORMAT {
        return Err(invalid_extrinsic(
            "extrinsic is not a signed Quantus extrinsic",
        ));
    }

    // Quantus uses MultiAddress<AccountId, ()> with an AccountId32 address.
    if read_u8(&mut cursor)? != 0 {
        return Err(invalid_extrinsic("unsupported Quantus extrinsic address"));
    }
    take_bytes(&mut cursor, 32)?;

    let signature_variant = read_u8(&mut cursor)?;
    let signature_len = match signature_variant {
        0 => ML_DSA_87_SIGNATURE_WITH_PUBLIC_LEN,
        1 => ML_DSA_65_SIGNATURE_WITH_PUBLIC_LEN,
        2 => SLH_DSA_SHA2_256S_SIGNATURE_WITH_PUBLIC_LEN,
        _ => return Err(invalid_extrinsic("unknown Quantus signature variant")),
    };
    take_bytes(&mut cursor, signature_len)?;

    // Decode the audited runtime's signed-extension tuple through to the call.
    let _spec_version = u32::decode(&mut cursor)
        .map_err(|error| invalid_extrinsic(format!("invalid spec version: {error}")))?;
    let _tx_version = u32::decode(&mut cursor)
        .map_err(|error| invalid_extrinsic(format!("invalid transaction version: {error}")))?;
    let _genesis_hash = H256::decode(&mut cursor)
        .map_err(|error| invalid_extrinsic(format!("invalid genesis hash: {error}")))?;
    let _era = Era::decode(&mut cursor)
        .map_err(|error| invalid_extrinsic(format!("invalid era: {error}")))?;
    let _nonce = Compact::<u32>::decode(&mut cursor)
        .map_err(|error| invalid_extrinsic(format!("invalid nonce: {error}")))?;

    // CheckWeight, ReversibleTransactionExtension, and WormholeProofRecorderExtension
    // encode no bytes. ChargeTransactionPayment encodes a compact u128.
    let _tip = Compact::<u128>::decode(&mut cursor)
        .map_err(|error| invalid_extrinsic(format!("invalid transaction tip: {error}")))?;

    let has_metadata_hash = read_u8(&mut cursor)?;
    match has_metadata_hash {
        0 => {}
        1 => {
            take_bytes(&mut cursor, 32)?;
        }
        _ => return Err(invalid_extrinsic("invalid metadata hash option")),
    }

    if read_u8(&mut cursor)? != SYSTEM_PALLET_INDEX
        || read_u8(&mut cursor)? != SYSTEM_REMARK_CALL_INDEX
    {
        return Err(invalid_extrinsic(
            "commitment extrinsic is not frame_system::remark",
        ));
    }

    let payload_len = Compact::<u32>::decode(&mut cursor)
        .map_err(|error| invalid_extrinsic(format!("invalid remark payload length: {error}")))?;
    if payload_len.0 as usize != AuxPowCommitment::ENCODED_LEN {
        return Err(invalid_extrinsic(
            "remark payload is not one canonical TIBAUXP1 commitment",
        ));
    }
    let payload = take_bytes(&mut cursor, payload_len.0 as usize)?;

    if !cursor.is_empty() {
        return Err(invalid_extrinsic(
            "trailing bytes after System::remark call",
        ));
    }
    if AuxPowCommitment::find_in_extrinsic(payload).is_none() {
        return Err(invalid_extrinsic(
            "remark payload does not contain one canonical TIBAUXP1 commitment",
        ));
    }

    Ok(payload)
}

fn read_u8(cursor: &mut &[u8]) -> Result<u8, ConsensusError> {
    let (&value, rest) = cursor
        .split_first()
        .ok_or_else(|| invalid_extrinsic("unexpected end of Quantus extrinsic"))?;
    *cursor = rest;
    Ok(value)
}

fn take_bytes<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], ConsensusError> {
    let (taken, rest) = cursor
        .split_at_checked(len)
        .ok_or_else(|| invalid_extrinsic("unexpected end of Quantus extrinsic"))?;
    *cursor = rest;
    Ok(taken)
}

fn invalid_extrinsic(message: impl Into<String>) -> ConsensusError {
    ConsensusError::InvalidAuxPow(message.into())
}

impl QtcExternalVerifier for QuantusVerifier {
    fn verify_and_hash_qtc_pre_header(
        &self,
        qtc_pre_header_bytes: &[u8],
        expected_extrinsics_root: &tib_crypto::Hash256,
    ) -> Result<[u8; 32], ConsensusError> {
        let mut header_bytes = qtc_pre_header_bytes;
        let header =
            <Header<u32, BlakeTwo256> as Decode>::decode(&mut header_bytes).map_err(|error| {
                ConsensusError::InvalidAuxPow(format!("invalid QTC header: {error}"))
            })?;
        if !header_bytes.is_empty() {
            return Err(ConsensusError::InvalidAuxPow(
                "trailing bytes in QTC pre-seal header".into(),
            ));
        }

        let actual_root = header.extrinsics_root();
        let expected = H256::from_slice(expected_extrinsics_root.as_bytes());
        if actual_root != &expected {
            return Err(ConsensusError::InvalidAuxPow(
                "QTC extrinsics_root mismatch".into(),
            ));
        }

        let digest = header.digest();
        if digest.encode().len() != PRE_SEAL_POW_DIGEST_ENCODED_LEN
            || digest.logs.len() != 1
            || !matches!(
                &digest.logs[0],
                DigestItem::PreRuntime(engine, data)
                    if *engine == POW_ENGINE_ID && data.len() == 32
            )
        {
            return Err(ConsensusError::InvalidAuxPow(
                "QTC pre-header has a malformed pre-seal digest".into(),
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
        decode_system_remark_payload(extrinsic_bytes)?;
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

    fn commitment_extrinsic(commitment: &AuxPowCommitment) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.push(SIGNED_EXTRINSIC_FORMAT);
        inner.push(0);
        inner.extend_from_slice(&[0u8; 32]);
        inner.push(0);
        inner.extend_from_slice(&vec![0u8; ML_DSA_87_SIGNATURE_WITH_PUBLIC_LEN]);
        inner.extend_from_slice(&153u32.encode());
        inner.extend_from_slice(&6u32.encode());
        inner.extend_from_slice(&[0u8; 32]);
        inner.push(0);
        inner.extend_from_slice(&Compact(0u32).encode());
        inner.extend_from_slice(&Compact(0u128).encode());
        inner.push(0);
        inner.push(SYSTEM_PALLET_INDEX);
        inner.push(SYSTEM_REMARK_CALL_INDEX);
        inner.extend_from_slice(&Compact(AuxPowCommitment::ENCODED_LEN as u32).encode());
        inner.extend_from_slice(&commitment.encode());
        let mut extrinsic = Compact(inner.len() as u32).encode();
        extrinsic.extend_from_slice(&inner);
        extrinsic
    }

    fn quantus_header(root: H256, digest: Digest) -> Header<u32, BlakeTwo256> {
        Header::<u32, BlakeTwo256>::new_with_zk_root(
            10,
            root,
            H256::zero(),
            H256::zero(),
            H256::zero(),
            digest,
        )
    }

    fn pre_seal_digest() -> Digest {
        Digest {
            logs: vec![DigestItem::PreRuntime(POW_ENGINE_ID, vec![0x42; 32])],
        }
    }

    #[test]
    fn verifies_real_quantus_header_and_v0_extrinsic_trie_proof() {
        let commitment = AuxPowCommitment {
            aux_merkle_root: tib_crypto::Hash256::new([0x11; 32]),
            aux_merkle_size: 1,
            aux_merkle_nonce: 7,
        };
        let extrinsic = commitment_extrinsic(&commitment);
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

        let header = quantus_header(root, pre_seal_digest());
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
        let target = U256::target_with_leading_zero_bits(4);
        let nonce = (0u64..)
            .map(Nonce64::from_u64)
            .find(|nonce| {
                let target512 = U512::from_big_endian(&{
                    let mut out = [0u8; 64];
                    out[..32].copy_from_slice(&target.to_be_bytes());
                    out
                });
                let difficulty = U512::MAX / target512;
                qpow_math::is_valid_nonce(pre_hash, *nonce.as_bytes(), difficulty).0
            })
            .expect("realistic regtest target should have a valid nonce");
        verifier.verify_qtc_qpow(pre_hash, &nonce, target).unwrap();

        let wrong = [0u8; 32];
        let wrong = tib_crypto::Hash256::new(wrong);
        assert!(verifier
            .verify_qtc_extrinsic_trie_proof(&wrong, extrinsic_index, &extrinsic, &proof)
            .is_err());
    }

    #[test]
    fn verifies_real_qpow_math_against_tib_target() {
        let target = U256::target_with_leading_zero_bits(4);
        let block_hash = [0x42u8; 32];
        let nonce = (0u64..)
            .map(Nonce64::from_u64)
            .find(|nonce| {
                let target512 = U512::from_big_endian(&{
                    let mut out = [0u8; 64];
                    out[..32].copy_from_slice(&target.to_be_bytes());
                    out
                });
                let difficulty = U512::MAX / target512;
                qpow_math::is_valid_nonce(block_hash, *nonce.as_bytes(), difficulty).0
            })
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
    fn rejects_trailing_header_bytes_and_malformed_digest_shapes() {
        let header = quantus_header(H256::zero(), pre_seal_digest());
        let mut bytes = header.encode();
        bytes.push(0);
        let verifier = QuantusVerifier;
        assert!(verifier
            .verify_and_hash_qtc_pre_header(
                &bytes,
                &tib_crypto::Hash256::new(H256::zero().to_fixed_bytes()),
            )
            .is_err());

        let malformed = quantus_header(H256::zero(), Digest::default());
        assert!(verifier
            .verify_and_hash_qtc_pre_header(
                &malformed.encode(),
                &tib_crypto::Hash256::new(H256::zero().to_fixed_bytes()),
            )
            .is_err());
    }

    #[test]
    fn rejects_non_remark_and_malformed_extrinsics() {
        let commitment = AuxPowCommitment {
            aux_merkle_root: tib_crypto::Hash256::new([0x22; 32]),
            aux_merkle_size: 1,
            aux_merkle_nonce: 9,
        };
        let mut extrinsic = commitment_extrinsic(&commitment);
        let call_index = extrinsic.len() - AuxPowCommitment::ENCODED_LEN - 2;
        extrinsic[call_index] = 8;
        assert!(decode_system_remark_payload(&extrinsic).is_err());

        let mut duplicate = commitment_extrinsic(&commitment);
        duplicate.extend_from_slice(&commitment.encode());
        assert!(decode_system_remark_payload(&duplicate).is_err());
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
