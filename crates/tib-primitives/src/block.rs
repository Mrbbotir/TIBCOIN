use crate::network::Network;
use crate::transaction::Transaction;
use crate::uint256::U256;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use tib_crypto::{compute_merkle_root, domain_hash, Hash256};

/// Current block header version.
pub const BLOCK_VERSION_V1: u32 = 1;

/// Fixed 64-byte nonce matching Quantus QPoW's `[u8; 64]` nonce layout for miner compatibility.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nonce64(pub [u8; 64]);

impl Default for Nonce64 {
    fn default() -> Self {
        Self([0u8; 64])
    }
}

impl Nonce64 {
    pub const ZERO: Self = Self([0u8; 64]);

    pub fn from_u64(v: u64) -> Self {
        let mut bytes = [0u8; 64];
        bytes[..8].copy_from_slice(&v.to_le_bytes());
        Self(bytes)
    }

    pub fn set_u64_prefix(&mut self, v: u64) {
        self.0[..8].copy_from_slice(&v.to_le_bytes());
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl fmt::Debug for Nonce64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Nonce64({})", hex::encode(&self.0[..16]))
    }
}

impl Serialize for Nonce64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(self.0))
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for Nonce64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            let bytes = hex::decode(&s).map_err(de::Error::custom)?;
            if bytes.len() != 64 {
                return Err(de::Error::custom("Nonce64 requires exactly 64 bytes"));
            }
            let mut arr = [0u8; 64];
            arr.copy_from_slice(&bytes);
            Ok(Self(arr))
        } else {
            struct NonceVisitor;
            impl<'de> de::Visitor<'de> for NonceVisitor {
                type Value = Nonce64;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("64 bytes")
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    if v.len() != 64 {
                        return Err(E::invalid_length(v.len(), &self));
                    }
                    let mut out = [0u8; 64];
                    out.copy_from_slice(v);
                    Ok(Nonce64(out))
                }
                fn visit_seq<A: de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut out = [0u8; 64];
                    for (i, slot) in out.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                    }
                    Ok(Nonce64(out))
                }
            }
            deserializer.deserialize_bytes(NonceVisitor)
        }
    }
}

/// Phase-2 Merge-Mining (AuxPoW) proof tying a Quantus (QTC) block's QPoW work to a TIBCOIN header.
///
/// Cryptographic commitment chain:
/// `tib_pre_hash` -> `aux_merkle_root` -> `qtc_extrinsic_bytes` -> `qtc_extrinsics_root`
/// -> `qtc_pre_header` -> `qtc_pre_hash` -> `is_valid_nonce(qtc_pre_hash, qtc_nonce, tib_difficulty)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QtcAuxPowProof {
    /// SCALE-encoded Quantus pre-seal header bytes (used to compute `qtc_pre_hash`).
    pub qtc_pre_header_bytes: Vec<u8>,
    /// Extracted `extrinsics_root` from the Quantus pre-seal header.
    pub qtc_extrinsics_root: Hash256,
    /// 64-byte QPoW nonce sealed on the Quantus block.
    pub qtc_nonce: Nonce64,
    /// Raw SCALE-encoded Quantus extrinsic (e.g. `System::remark(commitment)`) containing TIB commitment.
    pub qtc_commitment_extrinsic: Vec<u8>,
    /// Compact Patricia-Merkle Trie proof proving `qtc_commitment_extrinsic` is under `qtc_extrinsics_root`.
    pub qtc_extrinsic_trie_proof: Vec<Vec<u8>>,
    /// Index of the commitment extrinsic within the Quantus block.
    pub qtc_extrinsic_index: u32,
    /// Binary Merkle branch proving `tib_pre_hash` is inside `aux_merkle_root`.
    pub aux_merkle_branch: Vec<Hash256>,
    /// Power-of-two size of the AuxPoW Merkle tree (`>= 1`).
    pub aux_merkle_size: u32,
    /// Nonce used with `chain_id` to deterministically fix the slot index: `(chain_id * merkle_nonce) % merkle_size`.
    pub aux_merkle_nonce: u32,
}

/// Pluggable consensus proof enum.
/// MVP activates `NativePow`; Phase 2 activates `QtcAuxPow` in Hybrid PoW mode without header redesign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsensusProof {
    /// Independent TIBCOIN public mining proof-of-work.
    NativePow { nonce: Nonce64 },
    /// Quantus (QTC) QPoW Merge-Mining proof (Hybrid AuxPoW, Phase 2).
    QtcAuxPow(QtcAuxPowProof),
}

/// Canonical TIBCOIN block header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub chain_id: u32,
    pub height: u64,
    pub parent_hash: Hash256,
    pub tx_merkle_root: Hash256,
    /// Reserved root for future UTXO / STARK Note Commitment Tree root (`Hash256::ZERO` in MVP).
    pub state_root: Hash256,
    /// Unix timestamp in seconds.
    pub timestamp: u64,
    /// Target threshold: valid PoW hash must satisfy `pow_hash <= target`.
    pub target: U256,
    /// Pluggable consensus proof (excluded from `pre_hash`).
    pub consensus_proof: ConsensusProof,
}

#[derive(Serialize)]
struct HeaderPreHashRef {
    version: u32,
    chain_id: u32,
    height: u64,
    parent_hash: Hash256,
    tx_merkle_root: Hash256,
    state_root: Hash256,
    timestamp: u64,
    target: U256,
}

impl BlockHeader {
    /// Hash of all consensus-committed header fields *prior* to attaching `consensus_proof`.
    /// This exact 32-byte digest is the PoW challenge (for NativePoW) and the leaf committed in AuxPoW.
    pub fn pre_hash(&self) -> Hash256 {
        let pre = HeaderPreHashRef {
            version: self.version,
            chain_id: self.chain_id,
            height: self.height,
            parent_hash: self.parent_hash,
            tx_merkle_root: self.tx_merkle_root,
            state_root: self.state_root,
            timestamp: self.timestamp,
            target: self.target,
        };
        let bytes = bincode::serialize(&pre).expect("canonical header pre_hash serialization");
        domain_hash(b"TIBCOIN-HEADER-PREHASH-V1", &bytes)
    }

    /// Full canonical block hash committing to both the pre-header and the consensus proof.
    pub fn block_hash(&self) -> Hash256 {
        let bytes = bincode::serialize(self).expect("canonical block header serialization");
        domain_hash(b"TIBCOIN-BLOCK-HASH-V1", &bytes)
    }

    /// Canonical chain work contributed by this block (strictly derived from `target`, never lucky PoW).
    pub fn work(&self) -> U256 {
        U256::work_from_target(self.target)
    }
}

/// Complete TIBCOIN block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Hash256 {
        self.header.block_hash()
    }

    pub fn compute_tx_merkle_root(&self) -> Hash256 {
        let txids: Vec<Hash256> = self.transactions.iter().map(Transaction::txid).collect();
        compute_merkle_root(&txids)
    }

    pub fn total_weight(&self) -> usize {
        self.transactions.iter().map(Transaction::weight).sum()
    }
}

/// Builds the deterministic, transparent, ZERO-PREMINE Genesis block for `network`.
///
/// Guarantees:
/// - Zero premine (`reward == 0`, zero spendable outputs)
/// - Zero founder tax / hidden allocation
/// - Publicly auditable genesis message in `coinbase_data`
pub fn genesis_block(network: Network, initial_target: U256) -> Block {
    let genesis_msg = match network {
        Network::Mainnet => {
            b"TIBCOIN Genesis | Fair Launch | Zero Premine | Post-Quantum ML-DSA-65".as_slice()
        }
        Network::Testnet => b"TIBCOIN Testnet Genesis | Zero Premine | ML-DSA-65".as_slice(),
        Network::Regtest => b"TIBCOIN Regtest Genesis | Zero Premine | ML-DSA-65".as_slice(),
    };

    let timestamp = match network {
        Network::Mainnet => 1_767_225_600, // 2026-01-01 00:00:00 UTC
        Network::Testnet => 1_767_225_600,
        Network::Regtest => 1_767_225_600,
    };

    let coinbase = Transaction::new_coinbase(0, 0, Hash256::ZERO, genesis_msg);
    let transactions = vec![coinbase];
    let tx_merkle_root = compute_merkle_root(&[transactions[0].txid()]);

    let header = BlockHeader {
        version: BLOCK_VERSION_V1,
        chain_id: network.chain_id(),
        height: 0,
        parent_hash: Hash256::ZERO,
        tx_merkle_root,
        state_root: Hash256::ZERO,
        timestamp,
        target: initial_target,
        consensus_proof: ConsensusProof::NativePow {
            nonce: Nonce64::ZERO,
        },
    };

    Block {
        header,
        transactions,
    }
}
