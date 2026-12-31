use crate::difficulty::median_time_past;
use crate::error::ConsensusError;
use crate::params::ConsensusParams;
use crate::pow::{verify_header_pow, QtcExternalVerifier};
use std::collections::{HashMap, HashSet};
use tib_crypto::TIB_TX_SIGN_CONTEXT;
use tib_primitives::{
    Block, BlockHeader, ConsensusProof, OutPoint, Transaction, UtxoEntry, BLOCK_VERSION_V1,
    TX_VERSION_V1,
};

/// Read-only UTXO lookup abstraction used by consensus validation and mempool.
pub trait UtxoView {
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry>;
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
) -> Result<ValidatedTx, ConsensusError> {
    if tx.version != TX_VERSION_V1 || tx.shielded_bundle.is_some() {
        return Err(ConsensusError::UnsupportedTxFeature);
    }
    if tx.is_coinbase() {
        return Err(ConsensusError::InvalidCoinbasePosition);
    }
    if tx.inputs.is_empty() || tx.outputs.is_empty() {
        return Err(ConsensusError::EmptyTxInputsOrOutputs);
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
    if total_out > total_in {
        return Err(ConsensusError::InsufficientFunds {
            inputs: total_in,
            outputs: total_out,
        });
    }

    Ok(ValidatedTx {
        fee: total_in - total_out,
        total_in,
        total_out,
    })
}

/// Overlay view allowing intra-block UTXO creation and spending while preventing double-spends.
struct BlockUtxoOverlay<'a, V: UtxoView> {
    base: &'a V,
    spent: HashSet<OutPoint>,
    created: HashMap<OutPoint, UtxoEntry>,
}

impl<'a, V: UtxoView> UtxoView for BlockUtxoOverlay<'a, V> {
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        if self.spent.contains(outpoint) {
            return None;
        }
        if let Some(entry) = self.created.get(outpoint) {
            return Some(entry.clone());
        }
        self.base.get_utxo(outpoint)
    }
}

/// Performs complete consensus validation of a block (header + merkle root + coinbase + ML-DSA txs).
pub fn validate_block<V: UtxoView>(
    block: &Block,
    parent: &BlockHeader,
    recent_headers: &[BlockHeader],
    utxos: &V,
    params: &ConsensusParams,
    now_unix_secs: u64,
    external_qtc: Option<&dyn QtcExternalVerifier>,
) -> Result<ValidatedBlock, ConsensusError> {
    validate_header(
        &block.header,
        parent,
        recent_headers,
        params,
        now_unix_secs,
        external_qtc,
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
    };
    let mut total_fees: u64 = 0;

    for tx in &block.transactions[1..] {
        if tx.is_coinbase() {
            return Err(ConsensusError::InvalidCoinbasePosition);
        }
        let validated = validate_transaction(tx, &overlay, block.header.height, params)?;
        total_fees = total_fees
            .checked_add(validated.fee)
            .ok_or(ConsensusError::ValueOverflow)?;

        for input in &tx.inputs {
            overlay.spent.insert(input.previous_output);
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

    Ok(ValidatedBlock {
        total_fees,
        coinbase_reward,
    })
}
