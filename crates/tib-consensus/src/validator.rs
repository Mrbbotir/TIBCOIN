use crate::difficulty::median_time_past;
use crate::error::ConsensusError;
use crate::params::ConsensusParams;
use crate::pow::{verify_header_pow, QtcExternalVerifier};
use std::collections::{HashMap, HashSet};
use tib_crypto::{compute_merkle_root, Hash256, TIB_TX_SIGN_CONTEXT};
use tib_primitives::{
    Block, BlockHeader, ConsensusProof, OutPoint, Transaction, UtxoEntry, BLOCK_VERSION_V1,
    TX_VERSION_V1, TX_VERSION_V2,
};

/// Read-only UTXO lookup abstraction used by consensus validation and mempool.
pub trait UtxoView {
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry>;

    fn contains_nullifier(&self, _nullifier: &Hash256) -> Result<bool, String> {
        Ok(false)
    }

    fn note_commitments(&self) -> Result<Vec<Hash256>, String> {
        Ok(Vec::new())
    }
}

/// Cryptographic STARK verification boundary. Implementations must validate the
/// complete public statement and proof; consensus never accepts an absent verifier.
pub trait StarkProofVerifier: Send + Sync {
    fn verify_shielded_transaction(
        &self,
        transaction: &Transaction,
        params: &ConsensusParams,
        context: &ShieldedVerificationContext,
    ) -> Result<u64, String>;
}

#[derive(Debug, Clone, Copy)]
pub struct ShieldedVerificationContext {
    pub spending_height: u64,
    pub anchor_root: Hash256,
    pub anchor_note_count: u64,
    pub transparent_input_value: u64,
    pub transparent_output_value: u64,
}

#[derive(Clone, Copy, Default)]
pub struct BlockVerifiers<'a> {
    pub external_qtc: Option<&'a dyn QtcExternalVerifier>,
    pub stark_proof: Option<&'a dyn StarkProofVerifier>,
}

impl UtxoView for HashMap<OutPoint, UtxoEntry> {
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        self.get(outpoint).cloned()
    }
}

/// Result of validating a single non-coinbase transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedTx {
    pub fee: u64,
    pub total_in: u64,
    pub total_out: u64,
}

/// Result of validating a full block against a parent chain state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedBlock {
    pub total_fees: u64,
    pub coinbase_reward: u64,
}

/// Validates a block header against `parent` and `recent_headers` (ending at `parent`).
pub fn validate_header(
    header: &BlockHeader,
    parent: &BlockHeader,
    recent_headers: &[BlockHeader],
    params: &ConsensusParams,
    now_unix_secs: u64,
    external_qtc: Option<&dyn QtcExternalVerifier>,
) -> Result<(), ConsensusError> {
    if header.version != BLOCK_VERSION_V1 {
        return Err(ConsensusError::UnsupportedVersion(header.version));
    }
    if header.chain_id != params.network.chain_id() {
        return Err(ConsensusError::ChainIdMismatch {
            expected: params.network.chain_id(),
            actual: header.chain_id,
        });
    }
    if header.height != parent.height + 1 || header.parent_hash != parent.block_hash() {
        return Err(ConsensusError::InvalidParentLink);
    }

    let mtp = median_time_past(recent_headers);
    if header.timestamp <= mtp {
        return Err(ConsensusError::TimestampTooOld {
            timestamp: header.timestamp,
            mtp,
        });
    }
    let max_allowed = now_unix_secs.saturating_add(params.max_future_drift_secs);
    if header.timestamp > max_allowed {
        return Err(ConsensusError::TimestampTooFarInFuture {
            timestamp: header.timestamp,
            max_allowed,
        });
    }

    let auxpow = matches!(header.consensus_proof, ConsensusProof::QtcAuxPow(_));
    let expected_target =
        crate::difficulty::next_target_lwma_for_proof(params, recent_headers, Some(auxpow));
    if header.target != expected_target {
        return Err(ConsensusError::InvalidTarget {
            expected: expected_target.to_hex(),
            actual: header.target.to_hex(),
        });
    }

    verify_header_pow(header, params.auxpow_activation_height, external_qtc)
}

/// Validates a standalone non-coinbase transaction against a `UtxoView` at `spending_height`.
pub fn validate_transaction<V: UtxoView>(
    tx: &Transaction,
    utxos: &V,
    spending_height: u64,
    params: &ConsensusParams,
    stark_verifier: Option<&dyn StarkProofVerifier>,
) -> Result<ValidatedTx, ConsensusError> {
    if tx.is_coinbase() {
        return Err(ConsensusError::InvalidCoinbasePosition);
    }
    let shielded_bundle = match tx.version {
        TX_VERSION_V1 if tx.shielded_bundle.is_none() => None,
        TX_VERSION_V1 => return Err(ConsensusError::UnsupportedTxFeature),
        TX_VERSION_V2 => {
            if !params
                .shielded_activation_height
                .is_some_and(|height| spending_height >= height)
            {
                return Err(ConsensusError::ShieldedNotActive(spending_height));
            }
            Some(
                tx.shielded_bundle
                    .as_ref()
                    .ok_or(ConsensusError::MissingShieldedBundle)?,
            )
        }
        _ => return Err(ConsensusError::UnsupportedTxFeature),
    };
    if shielded_bundle.is_none() && (tx.inputs.is_empty() || tx.outputs.is_empty()) {
        return Err(ConsensusError::EmptyTxInputsOrOutputs);
    }
    if let Some(bundle) = shielded_bundle {
        if bundle.note_commitments.is_empty() && bundle.nullifiers.is_empty() {
            return Err(ConsensusError::EmptyShieldedBundle);
        }
        if bundle.value_balance.unsigned_abs() > params.max_money_supply() {
            return Err(ConsensusError::ShieldedValueBalanceOutOfRange);
        }
        let mut seen = HashSet::with_capacity(bundle.nullifiers.len());
        for nullifier in &bundle.nullifiers {
            if !seen.insert(*nullifier)
                || utxos
                    .contains_nullifier(nullifier)
                    .map_err(ConsensusError::ShieldedStateUnavailable)?
            {
                return Err(ConsensusError::DuplicateNullifier(*nullifier));
            }
        }
    }
    if tx.witnesses.len() != tx.inputs.len() {
        return Err(ConsensusError::WitnessCountMismatch);
    }

    let mut seen_inputs = HashSet::with_capacity(tx.inputs.len());
    let mut total_in: u64 = 0;

    for (idx, input) in tx.inputs.iter().enumerate() {
        if !input.coinbase_data.is_empty() {
            return Err(ConsensusError::InvalidCoinbaseData);
        }
        if !seen_inputs.insert(input.previous_output) {
            return Err(ConsensusError::DuplicateInput(input.previous_output));
        }

        let utxo = utxos
            .get_utxo(&input.previous_output)
            .ok_or(ConsensusError::MissingUtxo(input.previous_output))?;

        if utxo.is_coinbase
            && spending_height < utxo.height.saturating_add(params.coinbase_maturity)
        {
            return Err(ConsensusError::ImmatureCoinbase {
                utxo_height: utxo.height,
                spending_height,
            });
        }

        let witness = &tx.witnesses[idx];
        if witness.public_key.pubkey_hash() != utxo.output.recipient_hash {
            return Err(ConsensusError::PubKeyHashMismatch);
        }

        let sighash = tx.sighash_for_input(params.network.chain_id(), idx);
        if !witness
            .public_key
            .verify(sighash.as_bytes(), &witness.signature, TIB_TX_SIGN_CONTEXT)
        {
            return Err(ConsensusError::InvalidSignature(idx));
        }

        total_in = total_in
            .checked_add(utxo.output.value)
            .ok_or(ConsensusError::ValueOverflow)?;
    }

    let total_out = tx
        .total_output_value()
        .ok_or(ConsensusError::ValueOverflow)?;
    let shielded_fee = if shielded_bundle.is_some() {
        let verifier = stark_verifier.ok_or(ConsensusError::MissingStarkVerifier)?;
        let anchor_notes = utxos
            .note_commitments()
            .map_err(ConsensusError::ShieldedStateUnavailable)?;
        let anchor_root = note_commitment_root(&anchor_notes);
        Some(
            verifier
                .verify_shielded_transaction(
                    tx,
                    params,
                    &ShieldedVerificationContext {
                        spending_height,
                        anchor_root,
                        anchor_note_count: anchor_notes.len() as u64,
                        transparent_input_value: total_in,
                        transparent_output_value: total_out,
                    },
                )
                .map_err(ConsensusError::InvalidStarkProof)?,
        )
    } else {
        None
    };
    if total_out > total_in && shielded_fee.is_none() {
        return Err(ConsensusError::InsufficientFunds {
            inputs: total_in,
            outputs: total_out,
        });
    }

    Ok(ValidatedTx {
        fee: shielded_fee.unwrap_or_else(|| total_in - total_out),
        total_in,
        total_out,
    })
}

/// Overlay view allowing intra-block UTXO creation and spending while preventing double-spends.
struct BlockUtxoOverlay<'a, V: UtxoView> {
    base: &'a V,
    spent: HashSet<OutPoint>,
    created: HashMap<OutPoint, UtxoEntry>,
    added_nullifiers: HashSet<Hash256>,
    added_note_commitments: Vec<Hash256>,
}

impl<V: UtxoView> UtxoView for BlockUtxoOverlay<'_, V> {
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        if self.spent.contains(outpoint) {
            return None;
        }
        if let Some(entry) = self.created.get(outpoint) {
            return Some(entry.clone());
        }
        self.base.get_utxo(outpoint)
    }

    fn contains_nullifier(&self, nullifier: &Hash256) -> Result<bool, String> {
        if self.added_nullifiers.contains(nullifier) {
            return Ok(true);
        }
        self.base.contains_nullifier(nullifier)
    }

    fn note_commitments(&self) -> Result<Vec<Hash256>, String> {
        self.base.note_commitments()
    }
}

/// Returns the consensus root for a note tree, including the canonical empty-tree root.
pub fn note_commitment_root(commitments: &[Hash256]) -> Hash256 {
    compute_merkle_root(commitments)
}

/// Performs complete consensus validation of a block (header + merkle root + coinbase + ML-DSA txs).
pub fn validate_block<V: UtxoView>(
    block: &Block,
    parent: &BlockHeader,
    recent_headers: &[BlockHeader],
    utxos: &V,
    params: &ConsensusParams,
    now_unix_secs: u64,
    verifiers: BlockVerifiers<'_>,
) -> Result<ValidatedBlock, ConsensusError> {
    validate_header(
        &block.header,
        parent,
        recent_headers,
        params,
        now_unix_secs,
        verifiers.external_qtc,
    )?;

    if block.transactions.is_empty() {
        return Err(ConsensusError::EmptyBlock);
    }
    let weight = block.total_weight();
    if weight > params.max_block_weight {
        return Err(ConsensusError::BlockTooHeavy {
            actual: weight,
            max: params.max_block_weight,
        });
    }

    if block.compute_tx_merkle_root() != block.header.tx_merkle_root {
        return Err(ConsensusError::InvalidMerkleRoot);
    }

    // Validate coinbase position and uniqueness.
    let coinbase = &block.transactions[0];
    if !coinbase.is_coinbase()
        || !coinbase.witnesses.is_empty()
        || coinbase.shielded_bundle.is_some()
    {
        return Err(ConsensusError::InvalidCoinbasePosition);
    }
    if coinbase.inputs[0].coinbase_data.len() < 8 || coinbase.inputs[0].coinbase_data.len() > 100 {
        return Err(ConsensusError::InvalidCoinbaseData);
    }
    let mut height_bytes = [0u8; 8];
    height_bytes.copy_from_slice(&coinbase.inputs[0].coinbase_data[..8]);
    if u64::from_le_bytes(height_bytes) != block.header.height {
        return Err(ConsensusError::InvalidCoinbaseData);
    }

    let mut overlay = BlockUtxoOverlay {
        base: utxos,
        spent: HashSet::new(),
        created: HashMap::new(),
        added_nullifiers: HashSet::new(),
        added_note_commitments: Vec::new(),
    };
    let mut total_fees: u64 = 0;

    for tx in &block.transactions[1..] {
        if tx.is_coinbase() {
            return Err(ConsensusError::InvalidCoinbasePosition);
        }
        let validated = validate_transaction(
            tx,
            &overlay,
            block.header.height,
            params,
            verifiers.stark_proof,
        )?;
        total_fees = total_fees
            .checked_add(validated.fee)
            .ok_or(ConsensusError::ValueOverflow)?;

        for input in &tx.inputs {
            overlay.spent.insert(input.previous_output);
        }
        if let Some(bundle) = &tx.shielded_bundle {
            overlay
                .added_nullifiers
                .extend(bundle.nullifiers.iter().copied());
            overlay
                .added_note_commitments
                .extend(bundle.note_commitments.iter().copied());
        }
        let txid = tx.txid();
        for (vout, out) in tx.outputs.iter().enumerate() {
            overlay.created.insert(
                OutPoint {
                    txid,
                    vout: vout as u32,
                },
                UtxoEntry {
                    output: out.clone(),
                    height: block.header.height,
                    is_coinbase: false,
                },
            );
        }
    }

    let coinbase_reward = coinbase
        .total_output_value()
        .ok_or(ConsensusError::ValueOverflow)?;
    let max_allowed = params
        .block_subsidy(block.header.height)
        .checked_add(total_fees)
        .ok_or(ConsensusError::ValueOverflow)?;
    if coinbase_reward > max_allowed {
        return Err(ConsensusError::ExcessiveCoinbaseReward {
            actual: coinbase_reward,
            max_allowed,
        });
    }

    let shielded_active = params
        .shielded_activation_height
        .is_some_and(|height| block.header.height >= height);
    let expected_state_root = if shielded_active {
        let mut commitments = overlay
            .base
            .note_commitments()
            .map_err(ConsensusError::ShieldedStateUnavailable)?;
        commitments.extend_from_slice(&overlay.added_note_commitments);
        note_commitment_root(&commitments)
    } else {
        Hash256::ZERO
    };
    if block.header.state_root != expected_state_root {
        return Err(ConsensusError::InvalidShieldedStateRoot);
    }

    Ok(ValidatedBlock {
        total_fees,
        coinbase_reward,
    })
}
