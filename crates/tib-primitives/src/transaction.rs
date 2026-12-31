use serde::{Deserialize, Serialize};
use tib_crypto::{
    domain_hash, Hash256, MlDsaKeypair, MlDsaPublicKey, MlDsaSignature, TIB_TX_SIGN_CONTEXT,
};

/// Base unit conversion: 1 TIB = 100,000,000 tiboshis.
pub const COIN: u64 = 100_000_000;

/// Current transparent UTXO transaction version.
pub const TX_VERSION_V1: u32 = 1;
pub const TX_VERSION_V2: u32 = 2;

/// Reference to a specific unspent output of a previous transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: Hash256,
    pub vout: u32,
}

impl OutPoint {
    /// Sentinel outpoint used exclusively for Coinbase transactions.
    pub const COINBASE: Self = Self {
        txid: Hash256::ZERO,
        vout: u32::MAX,
    };

    pub fn is_coinbase(&self) -> bool {
        self.txid == Hash256::ZERO && self.vout == u32::MAX
    }
}

/// Transparent UTXO input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInput {
    pub previous_output: OutPoint,
    pub sequence: u32,
    /// Optional coinbase extra data (block height + miner tag). Must be empty for normal inputs.
    pub coinbase_data: Vec<u8>,
}

/// Transparent UTXO output locked to a 32-byte ML-DSA-65 public-key hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutput {
    pub value: u64,
    pub recipient_hash: Hash256,
}

/// SegWit-style detached witness containing the spender's ML-DSA-65 public key and signature.
/// Separated from `txid` calculation to eliminate transaction malleability and isolate PQ size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxWitness {
    pub public_key: MlDsaPublicKey,
    pub signature: MlDsaSignature,
}

/// Reserved versioned container for Phase 3 post-quantum STARK shielded transactions
/// (Note Commitments + Nullifiers + STARK proof). Must be `None` in MVP `TX_VERSION_V1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedBundleV2 {
    pub note_commitments: Vec<Hash256>,
    pub nullifiers: Vec<Hash256>,
    pub value_balance: i64,
    pub stark_proof: Vec<u8>,
}

/// Core TIBCOIN transaction structure (UTXO + SegWit Witness Separation + STARK-ready).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub lock_time: u64,
    pub witnesses: Vec<TxWitness>,
    pub shielded_bundle: Option<ShieldedBundleV2>,
}

/// Canonical subset of a transaction that commits to `txid` and signing hashes (excludes witnesses).
#[derive(Serialize)]
struct TxCoreRef<'a> {
    version: u32,
    inputs: &'a [TxInput],
    outputs: &'a [TxOutput],
    lock_time: u64,
    shielded_bundle: &'a Option<ShieldedBundleV2>,
}

impl Transaction {
    /// Returns true if this is a Coinbase transaction.
    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].previous_output.is_coinbase()
    }

    /// Creates a transparent Coinbase transaction paying `reward` to `miner_pubkey_hash`.
    /// Embeds `height` inside `coinbase_data` (BIP-34 style) to guarantee unique coinbase `txid`s.
    pub fn new_coinbase(height: u64, reward: u64, miner_pubkey_hash: Hash256, tag: &[u8]) -> Self {
        let mut coinbase_data = Vec::with_capacity(8 + tag.len());
        coinbase_data.extend_from_slice(&height.to_le_bytes());
        coinbase_data.extend_from_slice(tag);

        let outputs = if reward > 0 {
            vec![TxOutput {
                value: reward,
                recipient_hash: miner_pubkey_hash,
            }]
        } else {
            // Allows zero-premine transparent Genesis block with zero spendable outputs.
            vec![]
        };

        Self {
            version: TX_VERSION_V1,
            inputs: vec![TxInput {
                previous_output: OutPoint::COINBASE,
                sequence: u32::MAX,
                coinbase_data,
            }],
            outputs,
            lock_time: 0,
            witnesses: vec![],
            shielded_bundle: None,
        }
    }

    /// Computes non-malleable Transaction ID (`txid`) excluding witness signatures.
    pub fn txid(&self) -> Hash256 {
        let core = TxCoreRef {
            version: self.version,
            inputs: &self.inputs,
            outputs: &self.outputs,
            lock_time: self.lock_time,
            shielded_bundle: &self.shielded_bundle,
        };
        let bytes = bincode::serialize(&core).expect("canonical tx core serialization");
        domain_hash(b"TIBCOIN-TXID-V1", &bytes)
    }

    /// Computes Witness Transaction ID (`wtxid`) committing to both core and witnesses.
    pub fn wtxid(&self) -> Hash256 {
        let bytes = bincode::serialize(self).expect("canonical tx serialization");
        domain_hash(b"TIBCOIN-WTXID-V1", &bytes)
    }

    /// Computes the sighash bound to `chain_id`, `input_index`, and the full transaction core.
    pub fn sighash_for_input(&self, chain_id: u32, input_index: usize) -> Hash256 {
        let mut preimage = Vec::with_capacity(4 + 4 + 32);
        preimage.extend_from_slice(&chain_id.to_le_bytes());
        preimage.extend_from_slice(&(input_index as u32).to_le_bytes());
        preimage.extend_from_slice(self.txid().as_bytes());
        domain_hash(b"TIBCOIN-SIGHASH-ALL-V1", &preimage)
    }

    /// Signs a specific input using an ML-DSA-65 keypair.
    pub fn sign_input(
        &mut self,
        chain_id: u32,
        input_index: usize,
        keypair: &MlDsaKeypair,
    ) -> Result<(), tib_crypto::CryptoError> {
        if input_index >= self.inputs.len() {
            return Err(tib_crypto::CryptoError::SigningFailed(format!(
                "input index {input_index} out of bounds (len={})",
                self.inputs.len()
            )));
        }
        let sighash = self.sighash_for_input(chain_id, input_index);
        let signature = keypair.sign(sighash.as_bytes(), TIB_TX_SIGN_CONTEXT)?;
        if self.witnesses.len() < self.inputs.len() {
            self.witnesses.resize(
                self.inputs.len(),
                TxWitness {
                    public_key: keypair.public.clone(),
                    signature: signature.clone(),
                },
            );
        }
        self.witnesses[input_index] = TxWitness {
            public_key: keypair.public.clone(),
            signature,
        };
        Ok(())
    }

    /// Computes weighted size (core bytes * 4 + witness bytes * 1) similar to SegWit weight units,
    /// keeping ML-DSA-65 signatures affordable while strictly bounding block bandwidth.
    pub fn weight(&self) -> usize {
        let core = TxCoreRef {
            version: self.version,
            inputs: &self.inputs,
            outputs: &self.outputs,
            lock_time: self.lock_time,
            shielded_bundle: &self.shielded_bundle,
        };
        let core_len = bincode::serialize(&core).map(|b| b.len()).unwrap_or(0);
        let witness_len = bincode::serialize(&self.witnesses)
            .map(|b| b.len())
            .unwrap_or(0);
        core_len * 4 + witness_len
    }

    pub fn total_output_value(&self) -> Option<u64> {
        self.outputs
            .iter()
            .try_fold(0u64, |acc, out| acc.checked_add(out.value))
    }
}

/// Entry stored in the canonical UTXO set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    pub output: TxOutput,
    pub height: u64,
    pub is_coinbase: bool,
}
