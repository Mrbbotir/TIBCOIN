use crate::error::ConsensusError;
use tib_crypto::{domain_hash, Hash256};
use tib_primitives::{BlockHeader, ConsensusProof, Nonce64, QtcAuxPowProof, U256};

/// Magic tag embedded at offset 0 of the AuxPoW commitment payload inside Quantus `System::remark`.
pub const TIB_AUXPOW_MAGIC: [u8; 8] = *b"TIBAUXP1";

/// Maximum allowed serialized byte length of an AuxPoW proof (DoS protection).
pub const MAX_AUXPOW_PROOF_BYTES: usize = 16 * 1024;

/// Computes Native TIBCOIN PoW hash for a header `pre_hash` and 64-byte `nonce`.
/// Uses domain-separated BLAKE3-256 (two-round hardened mix) in MVP; pluggable via `PowVerifier`.
pub fn native_pow_hash(pre_hash: &Hash256, nonce: &Nonce64) -> Hash256 {
    let mut input = [0u8; 96];
    input[..32].copy_from_slice(pre_hash.as_bytes());
    input[32..96].copy_from_slice(nonce.as_bytes());
    let round1 = domain_hash(b"TIBCOIN-POW-R1", &input);
    domain_hash(b"TIBCOIN-POW-R2", round1.as_bytes())
}

/// Checks if a native PoW hash satisfies `pow_hash <= target`.
pub fn verify_native_pow(pre_hash: &Hash256, nonce: &Nonce64, target: U256) -> bool {
    let h = native_pow_hash(pre_hash, nonce);
    U256::from_hash(&h) <= target
}

/// Deterministic AuxPoW Merkle slot index preventing multiple TIB blocks per QTC block.
pub fn aux_merkle_slot_index(chain_id: u32, merkle_nonce: u32, merkle_size: u32) -> u32 {
    if merkle_size == 0 {
        return 0;
    }
    let mixed = chain_id
        .wrapping_mul(1_103_515_245)
        .wrapping_add(12_345)
        .wrapping_add(merkle_nonce);
    mixed % merkle_size
}

/// Structured AuxPoW commitment serialized inside a Quantus extrinsic (e.g. `System::remark`).
/// Exact layout (48 bytes):
/// `[0..8]   TIB_AUXPOW_MAGIC ("TIBAUXP1")`
/// `[8..40]  aux_merkle_root (32 bytes)`
/// `[40..44] aux_merkle_size (u32 LE, power of two)`
/// `[44..48] aux_merkle_nonce (u32 LE)`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxPowCommitment {
    pub aux_merkle_root: Hash256,
    pub aux_merkle_size: u32,
    pub aux_merkle_nonce: u32,
}

impl AuxPowCommitment {
    pub const ENCODED_LEN: usize = 48;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..8].copy_from_slice(&TIB_AUXPOW_MAGIC);
        out[8..40].copy_from_slice(self.aux_merkle_root.as_bytes());
        out[40..44].copy_from_slice(&self.aux_merkle_size.to_le_bytes());
        out[44..48].copy_from_slice(&self.aux_merkle_nonce.to_le_bytes());
        out
    }

    pub fn find_in_extrinsic(extrinsic_bytes: &[u8]) -> Option<Self> {
        let pos = extrinsic_bytes
            .windows(TIB_AUXPOW_MAGIC.len())
            .position(|w| w == TIB_AUXPOW_MAGIC)?;
        if pos + Self::ENCODED_LEN > extrinsic_bytes.len() {
            return None;
        }
        // Reject duplicate magic occurrences to enforce canonical commitment uniqueness.
        if extrinsic_bytes[pos + 1..]
            .windows(TIB_AUXPOW_MAGIC.len())
            .any(|w| w == TIB_AUXPOW_MAGIC)
        {
            return None;
        }
        let slice = &extrinsic_bytes[pos..pos + Self::ENCODED_LEN];
        let aux_merkle_root = Hash256::from_slice(&slice[8..40])?;
        let aux_merkle_size = u32::from_le_bytes(slice[40..44].try_into().ok()?);
        let aux_merkle_nonce = u32::from_le_bytes(slice[44..48].try_into().ok()?);
        Some(Self {
            aux_merkle_root,
            aux_merkle_size,
            aux_merkle_nonce,
        })
    }
}

/// Recomputes the AuxPoW Merkle root from `leaf` (`tib_pre_hash`), `branch`, and `index`.
pub fn compute_aux_merkle_root_from_branch(
    leaf: Hash256,
    branch: &[Hash256],
    mut index: u32,
) -> Hash256 {
    let mut current = domain_hash(b"TIBCOIN-AUXPOW-LEAF", leaf.as_bytes());
    for sibling in branch {
        let mut buf = [0u8; 64];
        if index & 1 == 0 {
            buf[..32].copy_from_slice(current.as_bytes());
            buf[32..].copy_from_slice(sibling.as_bytes());
        } else {
            buf[..32].copy_from_slice(sibling.as_bytes());
            buf[32..].copy_from_slice(current.as_bytes());
        }
        current = domain_hash(b"TIBCOIN-AUXPOW-NODE", &buf);
        index >>= 1;
    }
    current
}

/// Pluggable verifier trait for external Quantus (QTC) QPoW math and Substrate Trie verification.
/// Once `qpow-math` and `primitives/header` from Quantus are audited, a concrete implementation
/// plugs in here without changing core TIBCOIN consensus logic.
pub trait QtcExternalVerifier: Send + Sync {
    /// Verifies that `qtc_pre_header_bytes` decodes cleanly, contains `qtc_extrinsics_root`,
    /// and returns the canonical `qtc_pre_hash: [u8; 32]`.
    fn verify_and_hash_qtc_pre_header(
        &self,
        qtc_pre_header_bytes: &[u8],
        expected_extrinsics_root: &Hash256,
    ) -> Result<[u8; 32], ConsensusError>;

    /// Verifies Substrate Patricia-Merkle Trie inclusion proof for `extrinsic_bytes` at `index`.
    fn verify_qtc_extrinsic_trie_proof(
        &self,
        extrinsics_root: &Hash256,
        extrinsic_index: u32,
        extrinsic_bytes: &[u8],
        trie_proof: &[Vec<u8>],
    ) -> Result<(), ConsensusError>;

    /// Executes Quantus QPoW (`is_valid_nonce(qtc_pre_hash, nonce, tib_difficulty)`).
    fn verify_qtc_qpow(
        &self,
        qtc_pre_hash: [u8; 32],
        qtc_nonce: &Nonce64,
        tib_target: U256,
    ) -> Result<(), ConsensusError>;
}

/// Validates all TIB-side structural invariants of a `QtcAuxPowProof` and delegates QTC-specific
/// header/trie/QPoW verification to `external`.
pub fn verify_qtc_auxpow(
    header: &BlockHeader,
    proof: &QtcAuxPowProof,
    external: &dyn QtcExternalVerifier,
) -> Result<(), ConsensusError> {
    let approx_size = proof.qtc_pre_header_bytes.len()
        + proof.qtc_commitment_extrinsic.len()
        + proof
            .qtc_extrinsic_trie_proof
            .iter()
            .map(Vec::len)
            .sum::<usize>()
        + proof.aux_merkle_branch.len() * 32;
    if approx_size > MAX_AUXPOW_PROOF_BYTES {
        return Err(ConsensusError::InvalidAuxPow(
            "proof size exceeds DoS limit".into(),
        ));
    }

    if proof.aux_merkle_size == 0 || !proof.aux_merkle_size.is_power_of_two() {
        return Err(ConsensusError::InvalidAuxPow(
            "aux_merkle_size must be a power of two".into(),
        ));
    }
    let expected_depth = proof.aux_merkle_size.trailing_zeros() as usize;
    if proof.aux_merkle_branch.len() != expected_depth {
        return Err(ConsensusError::InvalidAuxPow(
            "aux_merkle_branch depth mismatch".into(),
        ));
    }

    // 1. Extract canonical commitment from Quantus extrinsic bytes.
    let commitment = AuxPowCommitment::find_in_extrinsic(&proof.qtc_commitment_extrinsic)
        .ok_or_else(|| {
            ConsensusError::InvalidAuxPow("missing or duplicate TIBAUXP1 commitment".into())
        })?;
    if commitment.aux_merkle_size != proof.aux_merkle_size
        || commitment.aux_merkle_nonce != proof.aux_merkle_nonce
    {
        return Err(ConsensusError::InvalidAuxPow(
            "commitment metadata mismatch".into(),
        ));
    }

    // 2. Verify TIB header pre_hash is committed at the deterministic slot for TIB chain_id.
    let slot = aux_merkle_slot_index(
        header.chain_id,
        proof.aux_merkle_nonce,
        proof.aux_merkle_size,
    );
    let recomputed_aux_root =
        compute_aux_merkle_root_from_branch(header.pre_hash(), &proof.aux_merkle_branch, slot);
    if recomputed_aux_root != commitment.aux_merkle_root {
        return Err(ConsensusError::InvalidAuxPow(
            "aux merkle root mismatch".into(),
        ));
    }

    // 3. Verify QTC extrinsic inclusion under QTC extrinsics_root.
    external.verify_qtc_extrinsic_trie_proof(
        &proof.qtc_extrinsics_root,
        proof.qtc_extrinsic_index,
        &proof.qtc_commitment_extrinsic,
        &proof.qtc_extrinsic_trie_proof,
    )?;

    // 4. Verify QTC pre-seal header and derive qtc_pre_hash.
    let qtc_pre_hash = external.verify_and_hash_qtc_pre_header(
        &proof.qtc_pre_header_bytes,
        &proof.qtc_extrinsics_root,
    )?;

    // 5. Verify QPoW satisfies TIBCOIN's target difficulty (independent of QTC's target).
    external.verify_qtc_qpow(qtc_pre_hash, &proof.qtc_nonce, header.target)
}

/// Validates proof-of-work for a block header according to consensus activation rules.
pub fn verify_header_pow(
    header: &BlockHeader,
    auxpow_activation_height: Option<u64>,
    external_qtc: Option<&dyn QtcExternalVerifier>,
) -> Result<(), ConsensusError> {
    if header.height == 0 {
        // Genesis block is anchored by exact hash / chain configuration.
        return Ok(());
    }
    match &header.consensus_proof {
        ConsensusProof::NativePow { nonce } => {
            if verify_native_pow(&header.pre_hash(), nonce, header.target) {
                Ok(())
            } else {
                Err(ConsensusError::InvalidPow)
            }
        }
        ConsensusProof::QtcAuxPow(proof) => {
            let active = auxpow_activation_height
                .map(|h| header.height >= h)
                .unwrap_or(false);
            if !active {
                return Err(ConsensusError::AuxPowNotActive(header.height));
            }
            let verifier = external_qtc.ok_or_else(|| {
                ConsensusError::InvalidAuxPow("no QTC external verifier configured".into())
            })?;
            verify_qtc_auxpow(header, proof, verifier)
        }
    }
}
