//! Core data structures for TIBCOIN: blocks, headers, UTXO transactions,
//! ML-DSA detached witnesses, AuxPoW proof schemas, and U256 math.

pub mod block;
pub mod network;
pub mod transaction;
pub mod uint256;

pub use block::{
    genesis_block, Block, BlockHeader, ConsensusProof, Nonce64, QtcAuxPowProof, BLOCK_VERSION_V1,
};
pub use network::Network;
pub use transaction::{
    OutPoint, ShieldedBundleV2, Transaction, TxInput, TxOutput, TxWitness, UtxoEntry, COIN,
    TX_VERSION_V1, TX_VERSION_V2,
};
pub use uint256::U256;

#[cfg(test)]
mod tests {
    use super::*;
    use tib_crypto::{Hash256, MlDsaKeypair};

    #[test]
    fn genesis_has_zero_premine_and_is_deterministic() {
        let target = U256::target_with_leading_zero_bits(8);
        let g1 = genesis_block(Network::Mainnet, target);
        let g2 = genesis_block(Network::Mainnet, target);

        assert_eq!(g1.hash(), g2.hash());
        assert_eq!(g1.header.height, 0);
        assert_eq!(g1.header.parent_hash, Hash256::ZERO);
        assert_eq!(g1.transactions.len(), 1);
        assert!(g1.transactions[0].is_coinbase());
        assert_eq!(g1.transactions[0].outputs.len(), 0);
        assert_eq!(g1.transactions[0].total_output_value(), Some(0));
    }

    #[test]
    fn txid_is_independent_of_mldsa_witness() {
        let kp = MlDsaKeypair::generate().unwrap();
        let mut tx = Transaction {
            version: TX_VERSION_V1,
            inputs: vec![TxInput {
                previous_output: OutPoint {
                    txid: Hash256::new([7u8; 32]),
                    vout: 0,
                },
                sequence: 0,
                coinbase_data: vec![],
            }],
            outputs: vec![TxOutput {
                value: 10 * COIN,
                recipient_hash: kp.pubkey_hash(),
            }],
            lock_time: 0,
            witnesses: vec![],
            shielded_bundle: None,
        };

        let txid_before = tx.txid();
        let wtxid_before = tx.wtxid();
        tx.sign_input(Network::Regtest.chain_id(), 0, &kp).unwrap();
        let txid_after = tx.txid();
        let wtxid_after = tx.wtxid();

        assert_eq!(txid_before, txid_after);
        assert_ne!(wtxid_before, wtxid_after);
    }

    #[test]
    fn u256_arithmetic_and_work() {
        let a = U256::from_u64(1_000_000);
        let b = U256::from_u64(250_000);
        assert_eq!(a.saturating_add(b), U256::from_u64(1_250_000));
        assert_eq!(a.saturating_sub(b), U256::from_u64(750_000));
        assert_eq!(a.div_u64(4), b);

        let easy = U256::target_with_leading_zero_bits(4);
        let hard = U256::target_with_leading_zero_bits(12);
        assert!(U256::work_from_target(hard) > U256::work_from_target(easy));
    }
}
