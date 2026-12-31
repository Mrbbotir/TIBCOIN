//! TIBCOIN consensus engine: LWMA difficulty retargeting, Native PoW,
//! Hybrid Quantus AuxPoW verification interface, and full block/UTXO/ML-DSA validation.

pub mod difficulty;
pub mod error;
pub mod params;
pub mod pow;
mod qtc;
pub mod validator;

pub use difficulty::{median_time_past, next_target_lwma, next_target_lwma_for_proof};
pub use error::ConsensusError;
pub use params::ConsensusParams;
pub use pow::{
    aux_merkle_slot_index, compute_aux_merkle_root_from_branch, native_pow_hash, verify_header_pow,
    verify_native_pow, verify_qtc_auxpow, AuxPowCommitment, QtcExternalVerifier,
    MAX_AUXPOW_PROOF_BYTES, TIB_AUXPOW_MAGIC,
};
pub use qtc::QuantusVerifier;
pub use validator::{
    note_commitment_root, validate_block, validate_header, validate_transaction, BlockVerifiers,
    ShieldedVerificationContext, StarkProofVerifier, UtxoView, ValidatedBlock, ValidatedTx,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tib_crypto::{blake3_hash, Hash256, MlDsaKeypair};
    use tib_primitives::{
        genesis_block, Block, BlockHeader, ConsensusProof, Network, Nonce64, OutPoint,
        QtcAuxPowProof, ShieldedBundleV2, Transaction, TxInput, TxOutput, UtxoEntry,
        BLOCK_VERSION_V1, COIN, TX_VERSION_V1, TX_VERSION_V2, U256,
    };

    fn mine_native(block: &mut Block) {
        let pre = block.header.pre_hash();
        let target = block.header.target;
        for n in 0u64.. {
            let nonce = Nonce64::from_u64(n);
            if verify_native_pow(&pre, &nonce, target) {
                block.header.consensus_proof = ConsensusProof::NativePow { nonce };
                return;
            }
        }
    }

    #[test]
    fn lwma_adjusts_difficulty_for_fast_and_slow_blocks() {
        let params = ConsensusParams::for_network(Network::Regtest);
        let mut fast_headers = Vec::new();
        let mut slow_headers = Vec::new();
        let base_timestamp = 1_700_000_000u64;
        let start_target = U256::target_with_leading_zero_bits(12);

        for h in 0..=(params.lwma_window as u64) {
            fast_headers.push(BlockHeader {
                version: BLOCK_VERSION_V1,
                chain_id: Network::Regtest.chain_id(),
                height: h,
                parent_hash: Hash256::ZERO,
                tx_merkle_root: Hash256::ZERO,
                state_root: Hash256::ZERO,
                timestamp: base_timestamp + h,
                target: start_target,
                consensus_proof: ConsensusProof::NativePow {
                    nonce: Nonce64::ZERO,
                },
            });
            slow_headers.push(BlockHeader {
                version: BLOCK_VERSION_V1,
                chain_id: Network::Regtest.chain_id(),
                height: h,
                parent_hash: Hash256::ZERO,
                tx_merkle_root: Hash256::ZERO,
                state_root: Hash256::ZERO,
                timestamp: base_timestamp + (h * 6),
                target: start_target,
                consensus_proof: ConsensusProof::NativePow {
                    nonce: Nonce64::ZERO,
                },
            });
        }

        let next_fast = next_target_lwma(&params, &fast_headers);
        let next_slow = next_target_lwma(&params, &slow_headers);
        assert!(
            next_fast < start_target,
            "fast blocks should lower target (harder)"
        );
        assert!(
            next_slow > start_target,
            "slow blocks should raise target (easier)"
        );
    }

    #[test]
    fn block_validation_enforces_mldsa_and_coinbase_maturity() {
        let params = ConsensusParams::for_network(Network::Regtest);
        let genesis = genesis_block(Network::Regtest, params.max_target);
        let alice = MlDsaKeypair::generate().unwrap();
        let bob = MlDsaKeypair::generate().unwrap();

        let mut utxos = HashMap::new();
        let cb_tx = Transaction::new_coinbase(1, 50 * COIN, alice.pubkey_hash(), b"block1");
        let cb_outpoint = OutPoint {
            txid: cb_tx.txid(),
            vout: 0,
        };
        utxos.insert(
            cb_outpoint,
            UtxoEntry {
                output: cb_tx.outputs[0].clone(),
                height: 1,
                is_coinbase: true,
            },
        );

        let mut spend_tx = Transaction {
            version: TX_VERSION_V1,
            inputs: vec![TxInput {
                previous_output: cb_outpoint,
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
        spend_tx
            .sign_input(Network::Regtest.chain_id(), 0, &alice)
            .unwrap();

        // Immature at height 2 (maturity = 2 -> mature at height 3)
        let err = validate_transaction(&spend_tx, &utxos, 2, &params, None).unwrap_err();
        assert!(matches!(err, ConsensusError::ImmatureCoinbase { .. }));

        // Mature at height 3
        let valid = validate_transaction(&spend_tx, &utxos, 3, &params, None).unwrap();
        assert_eq!(valid.fee, COIN);

        // Validate full mined block at height 1
        let mut blk1 = Block {
            header: BlockHeader {
                version: BLOCK_VERSION_V1,
                chain_id: Network::Regtest.chain_id(),
                height: 1,
                parent_hash: genesis.hash(),
                tx_merkle_root: tib_crypto::compute_merkle_root(&[cb_tx.txid()]),
                state_root: note_commitment_root(&[]),
                timestamp: genesis.header.timestamp + 2,
                target: params.max_target,
                consensus_proof: ConsensusProof::NativePow {
                    nonce: Nonce64::ZERO,
                },
            },
            transactions: vec![cb_tx],
        };
        mine_native(&mut blk1);

        let res = validate_block(
            &blk1,
            &genesis.header,
            std::slice::from_ref(&genesis.header),
            &HashMap::new(),
            &params,
            genesis.header.timestamp + 100,
            BlockVerifiers::default(),
        )
        .unwrap();
        assert_eq!(res.coinbase_reward, 50 * COIN);

        let mut wrong_state_root = blk1.clone();
        wrong_state_root.header.state_root = Hash256::ZERO;
        mine_native(&mut wrong_state_root);
        assert!(matches!(
            validate_block(
                &wrong_state_root,
                &genesis.header,
                std::slice::from_ref(&genesis.header),
                &HashMap::new(),
                &params,
                genesis.header.timestamp + 100,
                BlockVerifiers::default(),
            ),
            Err(ConsensusError::InvalidShieldedStateRoot)
        ));
    }

    #[test]
    fn block_timestamp_rejects_too_old_and_too_far_in_the_future() {
        let params = ConsensusParams::for_network(Network::Regtest);
        let genesis = genesis_block(Network::Regtest, params.max_target);
        let now = genesis.header.timestamp + 1_000;
        let mut header = BlockHeader {
            version: BLOCK_VERSION_V1,
            chain_id: Network::Regtest.chain_id(),
            height: 1,
            parent_hash: genesis.hash(),
            tx_merkle_root: Hash256::ZERO,
            state_root: Hash256::ZERO,
            timestamp: genesis.header.timestamp + 1,
            target: params.max_target,
            consensus_proof: ConsensusProof::NativePow {
                nonce: Nonce64::ZERO,
            },
        };

        header.timestamp = genesis.header.timestamp;
        assert!(matches!(
            validate_header(
                &header,
                &genesis.header,
                std::slice::from_ref(&genesis.header),
                &params,
                now,
                None
            ),
            Err(ConsensusError::TimestampTooOld { .. })
        ));

        header.timestamp = now.saturating_add(params.max_future_drift_secs.saturating_add(1));
        assert!(matches!(
            validate_header(
                &header,
                &genesis.header,
                std::slice::from_ref(&genesis.header),
                &params,
                now,
                None
            ),
            Err(ConsensusError::TimestampTooFarInFuture { .. })
        ));
    }

    #[test]
    fn block_validation_rejects_excessive_coinbase_reward() {
        let params = ConsensusParams::for_network(Network::Regtest);
        let genesis = genesis_block(Network::Regtest, params.max_target);
        let miner = MlDsaKeypair::generate().unwrap();
        let excessive = Transaction::new_coinbase(
            1,
            params.block_subsidy(1).saturating_add(COIN),
            miner.pubkey_hash(),
            b"excessive",
        );
        let mut block = Block {
            header: BlockHeader {
                version: BLOCK_VERSION_V1,
                chain_id: Network::Regtest.chain_id(),
                height: 1,
                parent_hash: genesis.hash(),
                tx_merkle_root: tib_crypto::compute_merkle_root(&[excessive.txid()]),
                state_root: Hash256::ZERO,
                timestamp: genesis.header.timestamp + 2,
                target: params.max_target,
                consensus_proof: ConsensusProof::NativePow {
                    nonce: Nonce64::ZERO,
                },
            },
            transactions: vec![excessive],
        };
        mine_native(&mut block);

        assert!(matches!(
            validate_block(
                &block,
                &genesis.header,
                std::slice::from_ref(&genesis.header),
                &HashMap::new(),
                &params,
                genesis.header.timestamp + 100,
                BlockVerifiers::default()
            ),
            Err(ConsensusError::ExcessiveCoinbaseReward { .. })
        ));
    }

    #[test]
    fn v2_shielded_transactions_are_activation_gated_and_fail_closed_without_verifier() {
        let mut params = ConsensusParams::for_network(Network::Regtest);
        params.shielded_activation_height = Some(10);
        let tx = Transaction {
            version: TX_VERSION_V2,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
            witnesses: vec![],
            shielded_bundle: Some(ShieldedBundleV2 {
                note_commitments: vec![Hash256::new([1; 32])],
                nullifiers: vec![Hash256::new([2; 32])],
                value_balance: 0,
                stark_proof: vec![],
            }),
        };

        assert!(matches!(
            validate_transaction(&tx, &HashMap::new(), 9, &params, None),
            Err(ConsensusError::ShieldedNotActive(9))
        ));
        assert!(matches!(
            validate_transaction(&tx, &HashMap::new(), 10, &params, None),
            Err(ConsensusError::MissingStarkVerifier)
        ));
        assert_eq!(
            ConsensusParams::for_network(Network::Mainnet).shielded_activation_height,
            None
        );
        assert_eq!(
            ConsensusParams::for_network(Network::Testnet).shielded_activation_height,
            None
        );
    }

    #[test]
    fn duplicate_nullifiers_are_rejected_before_proof_verification() {
        struct SpentNullifier(Hash256);

        impl UtxoView for SpentNullifier {
            fn get_utxo(&self, _: &OutPoint) -> Option<UtxoEntry> {
                None
            }

            fn contains_nullifier(&self, nullifier: &Hash256) -> Result<bool, String> {
                Ok(*nullifier == self.0)
            }
        }

        let params = ConsensusParams::for_network(Network::Regtest);
        let nullifier = Hash256::new([3; 32]);
        let tx = Transaction {
            version: TX_VERSION_V2,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
            witnesses: vec![],
            shielded_bundle: Some(ShieldedBundleV2 {
                note_commitments: vec![Hash256::new([4; 32])],
                nullifiers: vec![nullifier],
                value_balance: 0,
                stark_proof: vec![],
            }),
        };
        assert!(matches!(
            validate_transaction(&tx, &SpentNullifier(nullifier), 1, &params, None),
            Err(ConsensusError::DuplicateNullifier(found)) if found == nullifier
        ));
    }

    struct MockQtcVerifier;
    impl QtcExternalVerifier for MockQtcVerifier {
        fn verify_and_hash_qtc_pre_header(
            &self,
            qtc_pre_header_bytes: &[u8],
            _expected_extrinsics_root: &Hash256,
        ) -> Result<[u8; 32], ConsensusError> {
            Ok(*blake3_hash(qtc_pre_header_bytes).as_bytes())
        }
        fn verify_qtc_extrinsic_trie_proof(
            &self,
            _extrinsics_root: &Hash256,
            _extrinsic_index: u32,
            _extrinsic_bytes: &[u8],
            _trie_proof: &[Vec<u8>],
        ) -> Result<(), ConsensusError> {
            Ok(())
        }
        fn verify_qtc_qpow(
            &self,
            _qtc_pre_hash: [u8; 32],
            _qtc_nonce: &Nonce64,
            _tib_target: U256,
        ) -> Result<(), ConsensusError> {
            Ok(())
        }
    }

    #[test]
    fn auxpow_commitment_chain_verifies_and_rejects_wrong_chain_id() {
        let mut header = BlockHeader {
            version: BLOCK_VERSION_V1,
            chain_id: Network::Regtest.chain_id(),
            height: 10,
            parent_hash: Hash256::new([1u8; 32]),
            tx_merkle_root: Hash256::new([2u8; 32]),
            state_root: Hash256::ZERO,
            timestamp: 1_770_000_000,
            target: U256::target_with_leading_zero_bits(4),
            consensus_proof: ConsensusProof::NativePow {
                nonce: Nonce64::ZERO,
            },
        };

        let merkle_size = 4u32;
        let merkle_nonce = 77u32;
        let slot = aux_merkle_slot_index(header.chain_id, merkle_nonce, merkle_size);
        let branch = vec![blake3_hash(b"sib0"), blake3_hash(b"sib1")];
        let aux_root = compute_aux_merkle_root_from_branch(header.pre_hash(), &branch, slot);
        let commitment = AuxPowCommitment {
            aux_merkle_root: aux_root,
            aux_merkle_size: merkle_size,
            aux_merkle_nonce: merkle_nonce,
        };
        let mut extrinsic = vec![0x00, 0x01]; // mock pallet/call prefix
        extrinsic.extend_from_slice(&commitment.encode());

        let proof = QtcAuxPowProof {
            qtc_pre_header_bytes: b"mock-qtc-pre-header".to_vec(),
            qtc_extrinsics_root: blake3_hash(&extrinsic),
            qtc_nonce: Nonce64::from_u64(42),
            qtc_commitment_extrinsic: extrinsic,
            qtc_extrinsic_trie_proof: vec![vec![1, 2, 3]],
            qtc_extrinsic_index: 1,
            aux_merkle_branch: branch,
            aux_merkle_size: merkle_size,
            aux_merkle_nonce: merkle_nonce,
        };
        header.consensus_proof = ConsensusProof::QtcAuxPow(proof.clone());

        assert!(verify_qtc_auxpow(&header, &proof, &MockQtcVerifier).is_ok());

        // Replay attack attempt on a different chain_id must fail!
        header.chain_id = Network::Mainnet.chain_id();
        assert!(verify_qtc_auxpow(&header, &proof, &MockQtcVerifier).is_err());
    }
}
