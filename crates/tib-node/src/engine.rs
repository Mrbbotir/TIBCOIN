use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tib_consensus::{
    next_target_lwma_for_proof, ConsensusParams, QuantusVerifier, StarkProofVerifier,
};
use tib_crypto::{compute_merkle_root, Hash256};
use tib_mempool::{Mempool, MempoolError};
use tib_network::{ChainService, P2pNode, PeerSummary};
use tib_primitives::{
    genesis_block, Block, BlockHeader, ConsensusProof, Network, Nonce64, OutPoint, Transaction,
    UtxoEntry, BLOCK_VERSION_V1,
};
use tib_storage::{BlockInsertOutcome, ChainStore, StorageError};
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("mempool error: {0}")]
    Mempool(#[from] MempoolError),

    #[error("network error: {0}")]
    Network(#[from] tib_network::NetworkError),

    #[error("node error: {0}")]
    Other(String),
}

/// Core stateful engine shared by P2P handlers and JSON-RPC handlers.
pub struct NodeEngine {
    pub params: ConsensusParams,
    pub store: Arc<ChainStore>,
    pub mempool: Arc<Mutex<Mempool>>,
    qtc_verifier: QuantusVerifier,
    stark_verifier: Option<Arc<dyn StarkProofVerifier>>,
    p2p: RwLock<Option<P2pNode>>,
}

impl NodeEngine {
    pub fn open<P: AsRef<Path>>(data_path: P, network: Network) -> Result<Arc<Self>, NodeError> {
        Self::open_with_options(data_path, ConsensusParams::for_network(network), None)
    }

    pub fn open_with_options<P: AsRef<Path>>(
        data_path: P,
        params: ConsensusParams,
        stark_verifier: Option<Arc<dyn StarkProofVerifier>>,
    ) -> Result<Arc<Self>, NodeError> {
        let network = params.network;
        let genesis = genesis_block(network, params.max_target);
        let store = Arc::new(ChainStore::open(data_path, &genesis)?);
        Ok(Arc::new(Self {
            params,
            store,
            mempool: Arc::new(Mutex::new(Mempool::new())),
            qtc_verifier: QuantusVerifier,
            stark_verifier,
            p2p: RwLock::new(None),
        }))
    }

    pub fn attach_p2p(&self, p2p: P2pNode) {
        *self.p2p.write().expect("p2p lock") = Some(p2p);
    }

    pub fn p2p(&self) -> Option<P2pNode> {
        self.p2p.read().expect("p2p lock").clone()
    }

    pub fn tip_info(&self) -> Result<(u64, Hash256), NodeError> {
        Ok((self.store.tip_height()?, self.store.tip_hash()?))
    }

    /// Constructs a ready-to-mine candidate block template paying subsidy + mempool fees
    /// to `miner_pubkey_hash`.
    pub fn build_block_template(&self, miner_pubkey_hash: Hash256) -> Result<Block, NodeError> {
        let tip = self.store.tip_block()?;
        let next_height = tip.header.height + 1;
        let window_needed = self.params.lwma_window.max(11) + 2;
        let recent = self
            .store
            .get_ancestor_headers(&tip.hash(), window_needed)?;
        let target = next_target_lwma_for_proof(&self.params, &recent, Some(false));

        // Reserve 10,000 weight units for coinbase transaction overhead.
        let tx_budget = self.params.max_block_weight.saturating_sub(10_000);
        let (selected_txs, total_fees) = {
            let pool = self.mempool.lock().expect("mempool lock");
            pool.select_for_block(tx_budget)
        };

        let reward = self
            .params
            .block_subsidy(next_height)
            .saturating_add(total_fees);
        let coinbase =
            Transaction::new_coinbase(next_height, reward, miner_pubkey_hash, b"tib-mvp");

        let mut transactions = Vec::with_capacity(1 + selected_txs.len());
        transactions.push(coinbase);
        transactions.extend(selected_txs);

        let txids: Vec<Hash256> = transactions.iter().map(Transaction::txid).collect();
        let tx_merkle_root = compute_merkle_root(&txids);

        let mtp = tib_consensus::median_time_past(&recent);
        let now = current_unix_secs();
        let timestamp = now.max(mtp + 1);
        let state_root = if self
            .params
            .shielded_activation_height
            .is_some_and(|height| next_height >= height)
        {
            tib_consensus::note_commitment_root(&self.store.note_commitments()?)
        } else {
            Hash256::ZERO
        };

        let header = BlockHeader {
            version: BLOCK_VERSION_V1,
            chain_id: self.params.network.chain_id(),
            height: next_height,
            parent_hash: tip.hash(),
            tx_merkle_root,
            state_root,
            timestamp,
            target,
            consensus_proof: ConsensusProof::NativePow {
                nonce: Nonce64::ZERO,
            },
        };

        Ok(Block {
            header,
            transactions,
        })
    }

    /// Validates, persists, updates mempool, and optionally broadcasts a newly submitted block.
    pub fn process_local_or_remote_block(
        &self,
        block: Block,
        broadcast: bool,
    ) -> Result<BlockInsertOutcome, NodeError> {
        let now = current_unix_secs();
        let outcome = self.store.process_block(
            block.clone(),
            &self.params,
            now,
            Some(&self.qtc_verifier),
            self.stark_verifier.as_deref(),
        )?;

        match &outcome {
            BlockInsertOutcome::ExtendedCanonical {
                new_height,
                new_tip,
            } => {
                {
                    let mut pool = self.mempool.lock().expect("mempool lock");
                    pool.remove_for_block(&block);
                }
                info!(height = new_height, tip = %new_tip, "canonical chain extended");
                if broadcast {
                    if let Some(p2p) = self.p2p() {
                        let b = block.clone();
                        tokio::spawn(async move {
                            p2p.broadcast_block(b).await;
                        });
                    }
                }
            }
            BlockInsertOutcome::Reorganized {
                old_tip,
                new_tip,
                new_height,
                disconnected_blocks,
                connected_blocks,
            } => {
                {
                    let mut pool = self.mempool.lock().expect("mempool lock");
                    for disc in disconnected_blocks {
                        for tx in disc.transactions.iter().skip(1) {
                            let _ = pool.add_transaction(
                                tx.clone(),
                                self.store.as_ref(),
                                new_height + 1,
                                &self.params,
                                self.stark_verifier.as_deref(),
                            );
                        }
                    }
                    for conn in connected_blocks {
                        pool.remove_for_block(conn);
                    }
                    pool.revalidate_after_reorg(
                        self.store.as_ref(),
                        new_height + 1,
                        &self.params,
                        self.stark_verifier.as_deref(),
                    );
                }
                warn!(
                    old_tip = %old_tip,
                    new_tip = %new_tip,
                    new_height,
                    "chain reorganized to heavier fork"
                );
                if broadcast {
                    if let Some(p2p) = self.p2p() {
                        let b = block.clone();
                        tokio::spawn(async move {
                            p2p.broadcast_block(b).await;
                        });
                    }
                }
            }
            BlockInsertOutcome::StoredSideBranch { block_hash, height } => {
                info!(hash = %block_hash, height, "stored side-branch block");
            }
            BlockInsertOutcome::Duplicate => {}
        }

        Ok(outcome)
    }

    /// Validates an ML-DSA-65 transaction, inserts it into the mempool, and optionally gossips it.
    pub fn submit_transaction(
        &self,
        tx: Transaction,
        broadcast: bool,
    ) -> Result<Hash256, NodeError> {
        let next_height = self.store.tip_height()? + 1;
        let txid = {
            let mut pool = self.mempool.lock().expect("mempool lock");
            pool.add_transaction(
                tx.clone(),
                self.store.as_ref(),
                next_height,
                &self.params,
                self.stark_verifier.as_deref(),
            )?
        };
        info!(%txid, "accepted ML-DSA transaction into mempool");
        if broadcast {
            if let Some(p2p) = self.p2p() {
                tokio::spawn(async move {
                    p2p.broadcast_tx(tx).await;
                });
            }
        }
        Ok(txid)
    }

    pub fn list_utxos(
        &self,
        recipient_hash: &Hash256,
    ) -> Result<Vec<(OutPoint, UtxoEntry)>, NodeError> {
        Ok(self.store.list_utxos_for_address(recipient_hash)?)
    }

    /// Returns `(spendable_balance, immature_balance)` for `recipient_hash` at current tip height.
    pub fn get_balance(&self, recipient_hash: &Hash256) -> Result<(u64, u64), NodeError> {
        let tip_height = self.store.tip_height()?;
        let next_height = tip_height + 1;
        let utxos = self.store.list_utxos_for_address(recipient_hash)?;
        let mut spendable = 0u64;
        let mut immature = 0u64;
        for (_, entry) in utxos {
            if entry.is_coinbase
                && next_height < entry.height.saturating_add(self.params.coinbase_maturity)
            {
                immature = immature.saturating_add(entry.output.value);
            } else {
                spendable = spendable.saturating_add(entry.output.value);
            }
        }
        Ok((spendable, immature))
    }

    pub async fn peers(&self) -> Vec<PeerSummary> {
        if let Some(p2p) = self.p2p() {
            p2p.connected_peers().await
        } else {
            vec![]
        }
    }
}

impl ChainService for NodeEngine {
    fn best_tip(&self) -> (u64, Hash256) {
        self.tip_info().unwrap_or((0, Hash256::ZERO))
    }

    fn get_block(&self, hash: &Hash256) -> Option<Block> {
        self.store.get_block(hash).ok().flatten()
    }

    fn get_blocks_from_height(&self, start_height: u64, limit: u32) -> Vec<Block> {
        let mut out = Vec::new();
        for offset in 0..limit as u64 {
            let h = start_height.saturating_add(offset);
            match self.store.get_block_by_height(h) {
                Ok(Some(b)) => out.push(b),
                _ => break,
            }
        }
        out
    }

    fn on_received_block(&self, block: Block) -> bool {
        matches!(
            self.process_local_or_remote_block(block, false),
            Ok(BlockInsertOutcome::ExtendedCanonical { .. })
                | Ok(BlockInsertOutcome::Reorganized { .. })
                | Ok(BlockInsertOutcome::StoredSideBranch { .. })
        )
    }

    fn on_received_tx(&self, tx: Transaction) -> bool {
        self.submit_transaction(tx, false).is_ok()
    }
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
