//! Transaction mempool with ML-DSA-65 signature validation, double-spend conflict
//! detection, fee-rate prioritization, and automatic block/reorg pruning.

use std::collections::{HashMap, HashSet};
use thiserror::Error;
use tib_consensus::{
    validate_transaction, ConsensusError, ConsensusParams, StarkProofVerifier, UtxoView,
};
use tib_crypto::Hash256;
use tib_primitives::{Block, OutPoint, Transaction};

#[derive(Debug, Error)]
pub enum MempoolError {
    #[error("transaction already in mempool")]
    AlreadyExists,

    #[error("mempool double-spend conflict on outpoint {0:?}")]
    DoubleSpendConflict(OutPoint),

    #[error("consensus validation failed: {0}")]
    Consensus(#[from] ConsensusError),
}

#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub fee: u64,
    pub weight: usize,
}

impl MempoolEntry {
    /// Fee rate scaled by 1000 (`tiboshis per 1000 weight units`) for deterministic sorting.
    pub fn fee_rate_per_kw(&self) -> u128 {
        if self.weight == 0 {
            return 0;
        }
        (self.fee as u128) * 1000 / (self.weight as u128)
    }
}

/// In-memory transaction pool enforcing UTXO validity and conflict freedom.
#[derive(Debug, Default)]
pub struct Mempool {
    entries: HashMap<Hash256, MempoolEntry>,
    spent_outpoints: HashMap<OutPoint, Hash256>,
    spent_nullifiers: HashMap<Hash256, Hash256>,
}

impl Mempool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, txid: &Hash256) -> bool {
        self.entries.contains_key(txid)
    }

    pub fn get(&self, txid: &Hash256) -> Option<&Transaction> {
        self.entries.get(txid).map(|e| &e.tx)
    }

    pub fn all_txids(&self) -> Vec<Hash256> {
        self.entries.keys().copied().collect()
    }

    /// Validates and inserts a transaction against the active chain UTXO view at `next_height`.
    pub fn add_transaction<V: UtxoView>(
        &mut self,
        tx: Transaction,
        utxos: &V,
        next_height: u64,
        params: &ConsensusParams,
        stark_verifier: Option<&dyn StarkProofVerifier>,
    ) -> Result<Hash256, MempoolError> {
        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Err(MempoolError::AlreadyExists);
        }

        for input in &tx.inputs {
            if self.spent_outpoints.contains_key(&input.previous_output) {
                return Err(MempoolError::DoubleSpendConflict(input.previous_output));
            }
        }

        if let Some(bundle) = &tx.shielded_bundle {
            if let Some(nullifier) = bundle
                .nullifiers
                .iter()
                .find(|nullifier| self.spent_nullifiers.contains_key(nullifier))
            {
                return Err(MempoolError::Consensus(ConsensusError::DuplicateNullifier(
                    *nullifier,
                )));
            }
        }

        let validated = validate_transaction(&tx, utxos, next_height, params, stark_verifier)?;
        let weight = tx.weight();

        for input in &tx.inputs {
            self.spent_outpoints.insert(input.previous_output, txid);
        }
        if let Some(bundle) = &tx.shielded_bundle {
            for nullifier in &bundle.nullifiers {
                self.spent_nullifiers.insert(*nullifier, txid);
            }
        }
        self.entries.insert(
            txid,
            MempoolEntry {
                tx,
                fee: validated.fee,
                weight,
            },
        );
        Ok(txid)
    }

    /// Selects highest-fee-rate valid transactions fitting within `max_weight` for a block template.
    pub fn select_for_block(&self, max_weight: usize) -> (Vec<Transaction>, u64) {
        let mut list: Vec<&MempoolEntry> = self.entries.values().collect();
        list.sort_by(|a, b| {
            b.fee_rate_per_kw()
                .cmp(&a.fee_rate_per_kw())
                .then_with(|| b.fee.cmp(&a.fee))
        });

        let mut selected = Vec::new();
        let mut total_fees: u64 = 0;
        let mut used_weight: usize = 0;
        let mut used_inputs: HashSet<OutPoint> = HashSet::new();
        let mut used_nullifiers: HashSet<Hash256> = HashSet::new();

        for entry in list {
            if used_weight + entry.weight > max_weight {
                continue;
            }
            if entry
                .tx
                .inputs
                .iter()
                .any(|i| used_inputs.contains(&i.previous_output))
            {
                continue;
            }
            if entry.tx.shielded_bundle.as_ref().is_some_and(|bundle| {
                bundle
                    .nullifiers
                    .iter()
                    .any(|nullifier| used_nullifiers.contains(nullifier))
            }) {
                continue;
            }
            for input in &entry.tx.inputs {
                used_inputs.insert(input.previous_output);
            }
            if let Some(bundle) = &entry.tx.shielded_bundle {
                used_nullifiers.extend(bundle.nullifiers.iter().copied());
            }
            used_weight += entry.weight;
            total_fees = total_fees.saturating_add(entry.fee);
            selected.push(entry.tx.clone());
        }

        (selected, total_fees)
    }

    /// Removes transactions confirmed in `block` and any conflicting transactions.
    pub fn remove_for_block(&mut self, block: &Block) {
        let mut to_remove = HashSet::new();
        for tx in &block.transactions {
            to_remove.insert(tx.txid());
            for input in &tx.inputs {
                if let Some(conflicting) = self.spent_outpoints.get(&input.previous_output) {
                    to_remove.insert(*conflicting);
                }
            }
            if let Some(bundle) = &tx.shielded_bundle {
                for nullifier in &bundle.nullifiers {
                    if let Some(conflicting) = self.spent_nullifiers.get(nullifier) {
                        to_remove.insert(*conflicting);
                    }
                }
            }
        }
        for txid in to_remove {
            self.remove_tx(&txid);
        }
    }

    /// Re-validates all mempool transactions after a chain reorganization and drops stale ones.
    pub fn revalidate_after_reorg<V: UtxoView>(
        &mut self,
        utxos: &V,
        next_height: u64,
        params: &ConsensusParams,
        stark_verifier: Option<&dyn StarkProofVerifier>,
    ) {
        let all: Vec<Transaction> = self.entries.values().map(|e| e.tx.clone()).collect();
        self.entries.clear();
        self.spent_outpoints.clear();
        self.spent_nullifiers.clear();
        for tx in all {
            let _ = self.add_transaction(tx, utxos, next_height, params, stark_verifier);
        }
    }

    pub fn remove_tx(&mut self, txid: &Hash256) {
        if let Some(entry) = self.entries.remove(txid) {
            for input in &entry.tx.inputs {
                self.spent_outpoints.remove(&input.previous_output);
            }
            if let Some(bundle) = &entry.tx.shielded_bundle {
                for nullifier in &bundle.nullifiers {
                    self.spent_nullifiers.remove(nullifier);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tib_crypto::MlDsaKeypair;
    use tib_primitives::{Network, TxInput, TxOutput, UtxoEntry, COIN, TX_VERSION_V1};

    #[test]
    fn mempool_accepts_valid_mldsa_tx_and_blocks_double_spend() {
        let params = ConsensusParams::for_network(Network::Regtest);
        let alice = MlDsaKeypair::generate().unwrap();
        let bob = MlDsaKeypair::generate().unwrap();
        let charlie = MlDsaKeypair::generate().unwrap();

        let op = OutPoint {
            txid: Hash256::new([9u8; 32]),
            vout: 0,
        };
        let mut utxos = HashMap::new();
        utxos.insert(
            op,
            UtxoEntry {
                output: TxOutput {
                    value: 50 * COIN,
                    recipient_hash: alice.pubkey_hash(),
                },
                height: 1,
                is_coinbase: false,
            },
        );

        let mut tx1 = Transaction {
            version: TX_VERSION_V1,
            inputs: vec![TxInput {
                previous_output: op,
                sequence: 0,
                coinbase_data: vec![],
            }],
            outputs: vec![TxOutput {
                value: 49 * COIN,
                recipient_hash: bob.pubkey_hash(),
            }],
            lock_time: 0,
            witnesses: vec![],
            shielded_bundle: None,
        };
        tx1.sign_input(Network::Regtest.chain_id(), 0, &alice)
            .unwrap();

        let mut tx2 = Transaction {
            version: TX_VERSION_V1,
            inputs: vec![TxInput {
                previous_output: op,
                sequence: 0,
                coinbase_data: vec![],
            }],
            outputs: vec![TxOutput {
                value: 48 * COIN,
                recipient_hash: charlie.pubkey_hash(),
            }],
            lock_time: 0,
            witnesses: vec![],
            shielded_bundle: None,
        };
        tx2.sign_input(Network::Regtest.chain_id(), 0, &alice)
            .unwrap();

        let mut pool = Mempool::new();
        pool.add_transaction(tx1, &utxos, 5, &params, None).unwrap();
        assert_eq!(pool.len(), 1);

        let err = pool
            .add_transaction(tx2, &utxos, 5, &params, None)
            .unwrap_err();
        assert!(matches!(err, MempoolError::DoubleSpendConflict(_)));
    }
}
