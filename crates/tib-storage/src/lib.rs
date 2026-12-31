//! ACID persistent blockchain storage backed by `redb`, supporting atomic
//! UTXO updates and full chain reorganizations via `BlockUndo` records.

pub mod error;

pub use error::StorageError;

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use tib_consensus::{validate_block, ConsensusParams, QtcExternalVerifier, UtxoView};
use tib_crypto::Hash256;
use tib_primitives::{Block, BlockHeader, OutPoint, UtxoEntry, U256};

const BLOCKS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const WORK_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("cumulative_work");
const HEIGHT_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("height_to_hash");
const UTXO_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxos");
const UNDO_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_undo");
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

const META_TIP_HASH: &str = "tip_hash";
const META_TIP_HEIGHT: &str = "tip_height";

/// Snapshot of UTXOs spent by a block so it can be cleanly rolled back during a Reorg.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockUndo {
    pub spent_utxos: Vec<(OutPoint, UtxoEntry)>,
}

/// Summary returned when a block is persisted into the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockInsertOutcome {
    /// Block was already known.
    Duplicate,
    /// Block extended the active canonical chain.
    ExtendedCanonical { new_height: u64, new_tip: Hash256 },
    /// Block triggered an atomic chain reorganization to a heavier fork.
    Reorganized {
        old_tip: Hash256,
        new_tip: Hash256,
        new_height: u64,
        disconnected_blocks: Vec<Block>,
        connected_blocks: Vec<Block>,
    },
    /// Block stored as a valid side-branch (not heavier than active tip).
    StoredSideBranch { block_hash: Hash256, height: u64 },
}

/// Persistent ACID blockchain store using `redb`.
pub struct ChainStore {
    db: Database,
}

impl ChainStore {
    /// Opens or creates a `redb` database at `path` and ensures Genesis is initialized.
    pub fn open<P: AsRef<Path>>(path: P, genesis: &Block) -> Result<Self, StorageError> {
        let db = Database::create(path)?;
        let store = Self { db };
        store.init_tables_and_genesis(genesis)?;
        Ok(store)
    }

    fn init_tables_and_genesis(&self, genesis: &Block) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut blocks = write_txn.open_table(BLOCKS_TABLE)?;
            let mut work = write_txn.open_table(WORK_TABLE)?;
            let mut heights = write_txn.open_table(HEIGHT_TABLE)?;
            let mut utxos = write_txn.open_table(UTXO_TABLE)?;
            let mut undo = write_txn.open_table(UNDO_TABLE)?;
            let mut meta = write_txn.open_table(META_TABLE)?;

            if meta.get(META_TIP_HASH)?.is_none() {
                let ghash = genesis.hash();
                let gbytes = bincode::serialize(genesis)?;
                let gwork = genesis.header.work();
                let empty_undo = bincode::serialize(&BlockUndo {
                    spent_utxos: vec![],
                })?;

                blocks.insert(ghash.as_bytes().as_slice(), gbytes.as_slice())?;
                work.insert(ghash.as_bytes().as_slice(), gwork.to_be_bytes().as_slice())?;
                heights.insert(0u64, ghash.as_bytes().as_slice())?;
                undo.insert(ghash.as_bytes().as_slice(), empty_undo.as_slice())?;

                // Insert any genesis outputs (always 0 for fair-launch TIBCOIN).
                for tx in &genesis.transactions {
                    let txid = tx.txid();
                    for (vout, out) in tx.outputs.iter().enumerate() {
                        let op = OutPoint {
                            txid,
                            vout: vout as u32,
                        };
                        let entry = UtxoEntry {
                            output: out.clone(),
                            height: 0,
                            is_coinbase: tx.is_coinbase(),
                        };
                        let op_bytes = bincode::serialize(&op)?;
                        let entry_bytes = bincode::serialize(&entry)?;
                        utxos.insert(op_bytes.as_slice(), entry_bytes.as_slice())?;
                    }
                }

                meta.insert(META_TIP_HASH, ghash.as_bytes().as_slice())?;
                meta.insert(META_TIP_HEIGHT, 0u64.to_le_bytes().as_slice())?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn tip_hash(&self) -> Result<Hash256, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        let guard = meta
            .get(META_TIP_HASH)?
            .ok_or_else(|| StorageError::Corrupted("missing tip_hash".into()))?;
        Hash256::from_slice(guard.value())
            .ok_or_else(|| StorageError::Corrupted("invalid tip_hash length".into()))
    }

    pub fn tip_height(&self) -> Result<u64, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        let guard = meta
            .get(META_TIP_HEIGHT)?
            .ok_or_else(|| StorageError::Corrupted("missing tip_height".into()))?;
        let bytes: [u8; 8] = guard
            .value()
            .try_into()
            .map_err(|_| StorageError::Corrupted("invalid tip_height length".into()))?;
        Ok(u64::from_le_bytes(bytes))
    }

    pub fn tip_block(&self) -> Result<Block, StorageError> {
        let hash = self.tip_hash()?;
        self.get_block(&hash)?
            .ok_or_else(|| StorageError::Corrupted("tip block missing".into()))
    }

    pub fn get_block(&self, hash: &Hash256) -> Result<Option<Block>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let blocks = read_txn.open_table(BLOCKS_TABLE)?;
        if let Some(guard) = blocks.get(hash.as_bytes().as_slice())? {
            let block: Block = bincode::deserialize(guard.value())?;
            Ok(Some(block))
        } else {
            Ok(None)
        }
    }

    pub fn get_block_hash_by_height(&self, height: u64) -> Result<Option<Hash256>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let heights = read_txn.open_table(HEIGHT_TABLE)?;
        if let Some(guard) = heights.get(height)? {
            let hash = Hash256::from_slice(guard.value())
                .ok_or_else(|| StorageError::Corrupted("invalid height hash".into()))?;
            Ok(Some(hash))
        } else {
            Ok(None)
        }
    }

    pub fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        match self.get_block_hash_by_height(height)? {
            Some(h) => self.get_block(&h),
            None => Ok(None),
        }
    }

    pub fn get_cumulative_work(&self, hash: &Hash256) -> Result<Option<U256>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let work = read_txn.open_table(WORK_TABLE)?;
        if let Some(guard) = work.get(hash.as_bytes().as_slice())? {
            let arr: [u8; 32] = guard
                .value()
                .try_into()
                .map_err(|_| StorageError::Corrupted("invalid work bytes".into()))?;
            Ok(Some(U256::from_be_bytes(arr)))
        } else {
            Ok(None)
        }
    }

    pub fn get_utxo_checked(&self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let utxos = read_txn.open_table(UTXO_TABLE)?;
        let key = bincode::serialize(outpoint)?;
        if let Some(guard) = utxos.get(key.as_slice())? {
            let entry: UtxoEntry = bincode::deserialize(guard.value())?;
            Ok(Some(entry))
        } else {
            Ok(None)
        }
    }

    /// Returns all unspent outputs owned by `recipient_hash` on the active canonical chain.
    pub fn list_utxos_for_address(
        &self,
        recipient_hash: &Hash256,
    ) -> Result<Vec<(OutPoint, UtxoEntry)>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let utxos = read_txn.open_table(UTXO_TABLE)?;
        let mut out = Vec::new();
        for item in utxos.iter()? {
            let (k, v) = item?;
            let entry: UtxoEntry = bincode::deserialize(v.value())?;
            if entry.output.recipient_hash == *recipient_hash {
                let op: OutPoint = bincode::deserialize(k.value())?;
                out.push((op, entry));
            }
        }
        Ok(out)
    }

    /// Snapshot of the entire active UTXO set (used during reorg validation and testing).
    pub fn snapshot_utxos(&self) -> Result<HashMap<OutPoint, UtxoEntry>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let utxos = read_txn.open_table(UTXO_TABLE)?;
        let mut map = HashMap::new();
        for item in utxos.iter()? {
            let (k, v) = item?;
            let op: OutPoint = bincode::deserialize(k.value())?;
            let entry: UtxoEntry = bincode::deserialize(v.value())?;
            map.insert(op, entry);
        }
        Ok(map)
    }

    /// Returns up to `count` ancestor headers ending at `tip_hash`, ordered oldest -> newest.
    pub fn get_ancestor_headers(
        &self,
        tip_hash: &Hash256,
        count: usize,
    ) -> Result<Vec<BlockHeader>, StorageError> {
        let mut headers = Vec::with_capacity(count);
        let mut cursor = *tip_hash;
        for _ in 0..count {
            let Some(block) = self.get_block(&cursor)? else {
                break;
            };
            let parent = block.header.parent_hash;
            let height = block.header.height;
            headers.push(block.header);
            if height == 0 {
                break;
            }
            cursor = parent;
        }
        headers.reverse();
        Ok(headers)
    }

    /// Validates and inserts a candidate block, extending the canonical chain, storing a side
    /// branch, or performing an **atomic chain reorganization** if the candidate branch has
    /// strictly greater cumulative target work.
    pub fn process_block(
        &self,
        block: Block,
        params: &ConsensusParams,
        now_unix_secs: u64,
        external_qtc: Option<&dyn QtcExternalVerifier>,
    ) -> Result<BlockInsertOutcome, StorageError> {
        let block_hash = block.hash();
        if self.get_block(&block_hash)?.is_some() {
            return Ok(BlockInsertOutcome::Duplicate);
        }

        let parent = self
            .get_block(&block.header.parent_hash)?
            .ok_or(tib_consensus::ConsensusError::InvalidParentLink)?;
        let parent_work = self
            .get_cumulative_work(&block.header.parent_hash)?
            .ok_or_else(|| StorageError::Corrupted("parent missing cumulative work".into()))?;

        let window_needed = params.lwma_window.max(11) + 2;
        let recent_headers = self.get_ancestor_headers(&block.header.parent_hash, window_needed)?;

        // Always validate the header first (PoW, LWMA target, MTP, parent link).
        tib_consensus::validate_header(
            &block.header,
            &parent.header,
            &recent_headers,
            params,
            now_unix_secs,
            external_qtc,
        )?;

        let new_work = parent_work.saturating_add(block.header.work());
        let current_tip_hash = self.tip_hash()?;
        let current_tip_work = self
            .get_cumulative_work(&current_tip_hash)?
            .ok_or_else(|| StorageError::Corrupted("tip missing cumulative work".into()))?;

        // Case 1: Direct extension of the active canonical tip.
        if block.header.parent_hash == current_tip_hash {
            validate_block(
                &block,
                &parent.header,
                &recent_headers,
                self,
                params,
                now_unix_secs,
                external_qtc,
            )?;

            let write_txn = self.db.begin_write()?;
            {
                let mut blocks = write_txn.open_table(BLOCKS_TABLE)?;
                let mut work = write_txn.open_table(WORK_TABLE)?;
                let mut heights = write_txn.open_table(HEIGHT_TABLE)?;
                let mut utxos = write_txn.open_table(UTXO_TABLE)?;
                let mut undo = write_txn.open_table(UNDO_TABLE)?;
                let mut meta = write_txn.open_table(META_TABLE)?;

                let undo_record = apply_block_utxos_in_table(&block, &mut utxos)?;
                let block_bytes = bincode::serialize(&block)?;
                let undo_bytes = bincode::serialize(&undo_record)?;

                blocks.insert(block_hash.as_bytes().as_slice(), block_bytes.as_slice())?;
                work.insert(
                    block_hash.as_bytes().as_slice(),
                    new_work.to_be_bytes().as_slice(),
                )?;
                heights.insert(block.header.height, block_hash.as_bytes().as_slice())?;
                undo.insert(block_hash.as_bytes().as_slice(), undo_bytes.as_slice())?;
                meta.insert(META_TIP_HASH, block_hash.as_bytes().as_slice())?;
                meta.insert(
                    META_TIP_HEIGHT,
                    block.header.height.to_le_bytes().as_slice(),
                )?;
            }
            write_txn.commit()?;

            return Ok(BlockInsertOutcome::ExtendedCanonical {
                new_height: block.header.height,
                new_tip: block_hash,
            });
        }

        // Case 2: Side branch that does NOT beat current tip's cumulative work.
        if new_work <= current_tip_work {
            let write_txn = self.db.begin_write()?;
            {
                let mut blocks = write_txn.open_table(BLOCKS_TABLE)?;
                let mut work = write_txn.open_table(WORK_TABLE)?;
                let block_bytes = bincode::serialize(&block)?;
                blocks.insert(block_hash.as_bytes().as_slice(), block_bytes.as_slice())?;
                work.insert(
                    block_hash.as_bytes().as_slice(),
                    new_work.to_be_bytes().as_slice(),
                )?;
            }
            write_txn.commit()?;
            return Ok(BlockInsertOutcome::StoredSideBranch {
                block_hash,
                height: block.header.height,
            });
        }

        // Case 3: Heavier fork! Perform atomic Reorganization after validating the full fork.
        // Trace back from `block.header.parent_hash` until we meet a block on the active chain.
        let mut to_connect = vec![block.clone()];
        let mut fork_cursor = block.header.parent_hash;
        let common_ancestor_height = loop {
            let anc = self
                .get_block(&fork_cursor)?
                .ok_or_else(|| StorageError::Corrupted("broken side-branch parent chain".into()))?;
            if let Some(canon_hash) = self.get_block_hash_by_height(anc.header.height)? {
                if canon_hash == fork_cursor {
                    break anc.header.height;
                }
            }
            let next_parent = anc.header.parent_hash;
            to_connect.push(anc);
            fork_cursor = next_parent;
        };
        to_connect.reverse();

        // Collect canonical blocks to disconnect (from current tip down to common_ancestor_height + 1).
        let current_tip_height = self.tip_height()?;
        let mut to_disconnect = Vec::new();
        for h in ((common_ancestor_height + 1)..=current_tip_height).rev() {
            let h_hash = self
                .get_block_hash_by_height(h)?
                .ok_or_else(|| StorageError::Corrupted("missing canonical height entry".into()))?;
            let b = self
                .get_block(&h_hash)?
                .ok_or_else(|| StorageError::Corrupted("missing canonical block".into()))?;
            to_disconnect.push(b);
        }

        // Simulate rollback + full validation of every block on the new fork in memory first,
        // so an invalid fork NEVER corrupts the persistent database.
        let mut sim_utxos = self.snapshot_utxos()?;
        for disc in &to_disconnect {
            let disc_hash = disc.hash();
            let undo = self.get_undo(&disc_hash)?;
            revert_block_utxos_in_map(disc, &undo, &mut sim_utxos);
        }

        let mut new_undos: Vec<(Hash256, BlockUndo)> = Vec::with_capacity(to_connect.len());
        let mut anc_headers = self.get_ancestor_headers(&fork_cursor, window_needed)?;
        for conn in &to_connect {
            let conn_parent = anc_headers
                .last()
                .ok_or_else(|| StorageError::Corrupted("missing ancestor header".into()))?
                .clone();
            validate_block(
                conn,
                &conn_parent,
                &anc_headers,
                &sim_utxos,
                params,
                now_unix_secs,
                external_qtc,
            )?;
            let undo = apply_block_utxos_in_map(conn, &mut sim_utxos)?;
            new_undos.push((conn.hash(), undo));
            anc_headers.push(conn.header.clone());
            if anc_headers.len() > window_needed {
                anc_headers.remove(0);
            }
        }

        // All blocks on the heavier fork are 100% valid! Commit the Reorg atomically in one redb txn.
        let write_txn = self.db.begin_write()?;
        {
            let mut blocks = write_txn.open_table(BLOCKS_TABLE)?;
            let mut work = write_txn.open_table(WORK_TABLE)?;
            let mut heights = write_txn.open_table(HEIGHT_TABLE)?;
            let mut utxos = write_txn.open_table(UTXO_TABLE)?;
            let mut undo_table = write_txn.open_table(UNDO_TABLE)?;
            let mut meta = write_txn.open_table(META_TABLE)?;

            // Store the new tip block & its cumulative work.
            let tip_bytes = bincode::serialize(&block)?;
            blocks.insert(block_hash.as_bytes().as_slice(), tip_bytes.as_slice())?;
            work.insert(
                block_hash.as_bytes().as_slice(),
                new_work.to_be_bytes().as_slice(),
            )?;

            // Disconnect old branch UTXOs & height indices.
            for disc in &to_disconnect {
                let dhash = disc.hash();
                let undo_bytes = undo_table
                    .get(dhash.as_bytes().as_slice())?
                    .ok_or_else(|| {
                        StorageError::Corrupted("missing undo for canonical block".into())
                    })?
                    .value()
                    .to_vec();
                let undo_rec: BlockUndo = bincode::deserialize(&undo_bytes)?;
                revert_block_utxos_in_table(disc, &undo_rec, &mut utxos)?;
                heights.remove(disc.header.height)?;
            }

            // Connect new branch UTXOs, undo records & height indices.
            for (conn, (chash, undo_rec)) in to_connect.iter().zip(new_undos.iter()) {
                let _ = apply_block_utxos_in_table(conn, &mut utxos)?;
                let undo_bytes = bincode::serialize(undo_rec)?;
                undo_table.insert(chash.as_bytes().as_slice(), undo_bytes.as_slice())?;
                heights.insert(conn.header.height, chash.as_bytes().as_slice())?;
            }

            meta.insert(META_TIP_HASH, block_hash.as_bytes().as_slice())?;
            meta.insert(
                META_TIP_HEIGHT,
                block.header.height.to_le_bytes().as_slice(),
            )?;
        }
        write_txn.commit()?;

        Ok(BlockInsertOutcome::Reorganized {
            old_tip: current_tip_hash,
            new_tip: block_hash,
            new_height: block.header.height,
            disconnected_blocks: to_disconnect,
            connected_blocks: to_connect,
        })
    }

    fn get_undo(&self, hash: &Hash256) -> Result<BlockUndo, StorageError> {
        let read_txn = self.db.begin_read()?;
        let undo_table = read_txn.open_table(UNDO_TABLE)?;
        let guard = undo_table
            .get(hash.as_bytes().as_slice())?
            .ok_or_else(|| StorageError::Corrupted("missing undo record".into()))?;
        Ok(bincode::deserialize(guard.value())?)
    }
}

impl UtxoView for ChainStore {
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        self.get_utxo_checked(outpoint).ok().flatten()
    }
}

fn apply_block_utxos_in_table(
    block: &Block,
    utxos: &mut redb::Table<'_, &[u8], &[u8]>,
) -> Result<BlockUndo, StorageError> {
    let mut spent_utxos = Vec::new();
    for tx in &block.transactions {
        if !tx.is_coinbase() {
            for input in &tx.inputs {
                let key = bincode::serialize(&input.previous_output)?;
                let entry: UtxoEntry = {
                    let removed = utxos.remove(key.as_slice())?.ok_or_else(|| {
                        StorageError::Corrupted("missing UTXO during apply".into())
                    })?;
                    bincode::deserialize(removed.value())?
                };
                spent_utxos.push((input.previous_output, entry));
            }
        }
        let txid = tx.txid();
        for (vout, out) in tx.outputs.iter().enumerate() {
            let op = OutPoint {
                txid,
                vout: vout as u32,
            };
            let entry = UtxoEntry {
                output: out.clone(),
                height: block.header.height,
                is_coinbase: tx.is_coinbase(),
            };
            let key = bincode::serialize(&op)?;
            let val = bincode::serialize(&entry)?;
            utxos.insert(key.as_slice(), val.as_slice())?;
        }
    }
    Ok(BlockUndo { spent_utxos })
}

fn revert_block_utxos_in_table(
    block: &Block,
    undo: &BlockUndo,
    utxos: &mut redb::Table<'_, &[u8], &[u8]>,
) -> Result<(), StorageError> {
    for tx in block.transactions.iter().rev() {
        let txid = tx.txid();
        for vout in 0..tx.outputs.len() {
            let op = OutPoint {
                txid,
                vout: vout as u32,
            };
            let key = bincode::serialize(&op)?;
            utxos.remove(key.as_slice())?;
        }
    }
    for (op, entry) in &undo.spent_utxos {
        let key = bincode::serialize(op)?;
        let val = bincode::serialize(entry)?;
        utxos.insert(key.as_slice(), val.as_slice())?;
    }
    Ok(())
}

fn apply_block_utxos_in_map(
    block: &Block,
    utxos: &mut HashMap<OutPoint, UtxoEntry>,
) -> Result<BlockUndo, StorageError> {
    let mut spent_utxos = Vec::new();
    for tx in &block.transactions {
        if !tx.is_coinbase() {
            for input in &tx.inputs {
                let entry = utxos.remove(&input.previous_output).ok_or_else(|| {
                    StorageError::Corrupted("missing UTXO during sim apply".into())
                })?;
                spent_utxos.push((input.previous_output, entry));
            }
        }
        let txid = tx.txid();
        for (vout, out) in tx.outputs.iter().enumerate() {
            utxos.insert(
                OutPoint {
                    txid,
                    vout: vout as u32,
                },
                UtxoEntry {
                    output: out.clone(),
                    height: block.header.height,
                    is_coinbase: tx.is_coinbase(),
                },
            );
        }
    }
    Ok(BlockUndo { spent_utxos })
}

fn revert_block_utxos_in_map(
    block: &Block,
    undo: &BlockUndo,
    utxos: &mut HashMap<OutPoint, UtxoEntry>,
) {
    for tx in block.transactions.iter().rev() {
        let txid = tx.txid();
        for vout in 0..tx.outputs.len() {
            utxos.remove(&OutPoint {
                txid,
                vout: vout as u32,
            });
        }
    }
    for (op, entry) in &undo.spent_utxos {
        utxos.insert(*op, entry.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tib_consensus::{
        aux_merkle_slot_index, compute_aux_merkle_root_from_branch, next_target_lwma,
        next_target_lwma_for_proof, verify_native_pow, AuxPowCommitment, QtcExternalVerifier,
    };
    use tib_crypto::MlDsaKeypair;
    use tib_primitives::{
        genesis_block, ConsensusProof, Network, Nonce64, QtcAuxPowProof, Transaction,
        BLOCK_VERSION_V1,
    };

    struct MockQtcVerifier;

    impl QtcExternalVerifier for MockQtcVerifier {
        fn verify_and_hash_qtc_pre_header(
            &self,
            _qtc_pre_header_bytes: &[u8],
            _expected_extrinsics_root: &Hash256,
        ) -> Result<[u8; 32], tib_consensus::ConsensusError> {
            Ok([0x42; 32])
        }

        fn verify_qtc_extrinsic_trie_proof(
            &self,
            _extrinsics_root: &Hash256,
            _extrinsic_index: u32,
            _extrinsic_bytes: &[u8],
            _trie_proof: &[Vec<u8>],
        ) -> Result<(), tib_consensus::ConsensusError> {
            Ok(())
        }

        fn verify_qtc_qpow(
            &self,
            _qtc_pre_hash: [u8; 32],
            _qtc_nonce: &Nonce64,
            _tib_target: U256,
        ) -> Result<(), tib_consensus::ConsensusError> {
            Ok(())
        }
    }

    fn mine_child(
        store: &ChainStore,
        parent: &Block,
        miner: Hash256,
        params: &ConsensusParams,
        tag: &[u8],
    ) -> Block {
        let height = parent.header.height + 1;
        let recent = store
            .get_ancestor_headers(&parent.hash(), params.lwma_window + 2)
            .unwrap();
        let target = next_target_lwma(params, &recent);
        let cb = Transaction::new_coinbase(height, params.block_subsidy(height), miner, tag);
        let merkle = tib_crypto::compute_merkle_root(&[cb.txid()]);
        let mut blk = Block {
            header: BlockHeader {
                version: BLOCK_VERSION_V1,
                chain_id: params.network.chain_id(),
                height,
                parent_hash: parent.hash(),
                tx_merkle_root: merkle,
                state_root: Hash256::ZERO,
                timestamp: parent.header.timestamp + params.target_block_time_secs,
                target,
                consensus_proof: ConsensusProof::NativePow {
                    nonce: Nonce64::ZERO,
                },
            },
            transactions: vec![cb],
        };
        let pre = blk.header.pre_hash();
        for n in 0u64.. {
            let nonce = Nonce64::from_u64(n);
            if verify_native_pow(&pre, &nonce, target) {
                blk.header.consensus_proof = ConsensusProof::NativePow { nonce };
                break;
            }
        }
        blk
    }

    fn mine_auxpow_child(
        store: &ChainStore,
        parent: &Block,
        miner: Hash256,
        params: &ConsensusParams,
        tag: &[u8],
    ) -> Block {
        let height = parent.header.height + 1;
        let recent = store
            .get_ancestor_headers(&parent.hash(), params.lwma_window + 2)
            .unwrap();
        let target = next_target_lwma_for_proof(params, &recent, Some(true));
        let cb = Transaction::new_coinbase(height, params.block_subsidy(height), miner, tag);
        let merkle = tib_crypto::compute_merkle_root(&[cb.txid()]);
        let mut header = BlockHeader {
            version: BLOCK_VERSION_V1,
            chain_id: params.network.chain_id(),
            height,
            parent_hash: parent.hash(),
            tx_merkle_root: merkle,
            state_root: Hash256::ZERO,
            timestamp: parent.header.timestamp + params.target_block_time_secs,
            target,
            consensus_proof: ConsensusProof::NativePow {
                nonce: Nonce64::ZERO,
            },
        };
        let slot = aux_merkle_slot_index(header.chain_id, 9, 1);
        let aux_root = compute_aux_merkle_root_from_branch(header.pre_hash(), &[], slot);
        let commitment = AuxPowCommitment {
            aux_merkle_root: aux_root,
            aux_merkle_size: 1,
            aux_merkle_nonce: 9,
        };
        let extrinsic = commitment.encode().to_vec();
        header.consensus_proof = ConsensusProof::QtcAuxPow(QtcAuxPowProof {
            qtc_pre_header_bytes: vec![1, 2, 3],
            qtc_extrinsics_root: Hash256::new([3u8; 32]),
            qtc_nonce: Nonce64::from_u64(42),
            qtc_commitment_extrinsic: extrinsic,
            qtc_extrinsic_trie_proof: vec![vec![1, 2, 3]],
            qtc_extrinsic_index: 1,
            aux_merkle_branch: vec![],
            aux_merkle_size: 1,
            aux_merkle_nonce: 9,
        });
        Block {
            header,
            transactions: vec![cb],
        }
    }

    #[test]
    fn atomic_reorg_reverts_old_utxos_and_applies_heavier_fork() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("chain.redb");
        let params = ConsensusParams::for_network(Network::Regtest);
        let genesis = genesis_block(Network::Regtest, params.max_target);
        let store = ChainStore::open(&db_path, &genesis).unwrap();

        let miner_a = MlDsaKeypair::generate().unwrap().pubkey_hash();
        let miner_b = MlDsaKeypair::generate().unwrap().pubkey_hash();
        let now = genesis.header.timestamp + 3600;

        // Branch A: height 1
        let a1 = mine_child(&store, &genesis, miner_a, &params, b"branchA-1");
        let out_a1 = store.process_block(a1.clone(), &params, now, None).unwrap();
        assert!(matches!(
            out_a1,
            BlockInsertOutcome::ExtendedCanonical { new_height: 1, .. }
        ));
        assert_eq!(store.list_utxos_for_address(&miner_a).unwrap().len(), 1);

        // Branch B: height 1 (side branch, equal work -> stays side branch)
        let b1 = mine_child(&store, &genesis, miner_b, &params, b"branchB-1");
        let out_b1 = store.process_block(b1.clone(), &params, now, None).unwrap();
        assert!(matches!(
            out_b1,
            BlockInsertOutcome::StoredSideBranch { height: 1, .. }
        ));
        assert_eq!(store.tip_hash().unwrap(), a1.hash());

        // Branch B: height 2 (heavier -> triggers atomic Reorg!)
        let b2 = mine_child(&store, &b1, miner_b, &params, b"branchB-2");
        let out_b2 = store.process_block(b2.clone(), &params, now, None).unwrap();
        assert!(matches!(
            out_b2,
            BlockInsertOutcome::Reorganized { new_height: 2, .. }
        ));

        assert_eq!(store.tip_hash().unwrap(), b2.hash());
        assert_eq!(store.tip_height().unwrap(), 2);
        assert_eq!(store.list_utxos_for_address(&miner_a).unwrap().len(), 0);
        assert_eq!(store.list_utxos_for_address(&miner_b).unwrap().len(), 2);
    }

    #[test]
    fn reorg_chooses_heavier_fork_across_native_and_auxpow() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("chain.redb");
        let params = ConsensusParams::for_network(Network::Regtest);
        let genesis = genesis_block(Network::Regtest, params.max_target);
        let store = ChainStore::open(&db_path, &genesis).unwrap();
        let native_miner = MlDsaKeypair::generate().unwrap().pubkey_hash();
        let aux_miner = MlDsaKeypair::generate().unwrap().pubkey_hash();
        let now = genesis.header.timestamp + 3600;

        let native_a1 = mine_child(&store, &genesis, native_miner, &params, b"native");
        store.process_block(native_a1, &params, now, None).unwrap();

        let aux_b1 = mine_auxpow_child(&store, &genesis, aux_miner, &params, b"aux-1");
        let out_b1 = store
            .process_block(aux_b1.clone(), &params, now, Some(&MockQtcVerifier))
            .unwrap();
        assert!(matches!(
            out_b1,
            BlockInsertOutcome::StoredSideBranch { height: 1, .. }
        ));

        let aux_b2 = mine_auxpow_child(&store, &aux_b1, aux_miner, &params, b"aux-2");
        let out_b2 = store
            .process_block(aux_b2.clone(), &params, now, Some(&MockQtcVerifier))
            .unwrap();
        assert!(matches!(
            out_b2,
            BlockInsertOutcome::Reorganized { new_height: 2, .. }
        ));
        assert_eq!(store.tip_hash().unwrap(), aux_b2.hash());
    }
}
