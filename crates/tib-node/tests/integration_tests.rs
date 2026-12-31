//! End-to-end integration test suite validating all TIBCOIN MVP Acceptance Criteria:
//! 1. Zero-premine transparent Genesis
//! 2. Public mining, coinbase maturity, ML-DSA-65 transaction signing & mempool validation
//! 3. Persistent storage survival across node restart
//! 4. Multi-node TCP P2P gossip (3 nodes A, B, C) + late-joining node D IBD sync

use tempfile::tempdir;
use tib_consensus::verify_native_pow;
use tib_crypto::MlDsaKeypair;
use tib_network::P2pNode;
use tib_node::{rpc_call, start_rpc_server, BalanceInfo, BlockchainInfo, NodeEngine};
use tib_primitives::{
    Block, ConsensusProof, Network, Nonce64, Transaction, TxInput, TxOutput, COIN, TX_VERSION_V1,
};
use tib_storage::BlockInsertOutcome;
use tokio::time::{sleep, Duration};

fn mine_block(mut block: Block) -> Block {
    let pre = block.header.pre_hash();
    let target = block.header.target;
    for n in 0u64.. {
        let nonce = Nonce64::from_u64(n);
        if verify_native_pow(&pre, &nonce, target) {
            block.header.consensus_proof = ConsensusProof::NativePow { nonce };
            return block;
        }
    }
    unreachable!()
}

#[test]
fn stale_native_template_is_not_the_new_canonical_tip() {
    let dir = tempdir().unwrap();
    let engine = NodeEngine::open(dir.path().join("node.redb"), Network::Regtest).unwrap();
    let alice = MlDsaKeypair::generate().unwrap();
    let bob = MlDsaKeypair::generate().unwrap();

    let stale_template = engine.build_block_template(alice.pubkey_hash()).unwrap();
    let stale_block = mine_block(stale_template);
    let canonical_template = engine.build_block_template(bob.pubkey_hash()).unwrap();
    let canonical_block = mine_block(canonical_template);

    let canonical_outcome = engine
        .process_local_or_remote_block(canonical_block.clone(), false)
        .unwrap();
    assert!(matches!(
        canonical_outcome,
        BlockInsertOutcome::ExtendedCanonical { new_height: 1, .. }
    ));

    let stale_outcome = engine
        .process_local_or_remote_block(stale_block, false)
        .unwrap();
    assert!(matches!(
        stale_outcome,
        BlockInsertOutcome::StoredSideBranch { height: 1, .. }
    ));
    assert_eq!(engine.store.tip_hash().unwrap(), canonical_block.hash());
}

#[tokio::test]
async fn test_full_mining_mldsa_transaction_and_persistence_lifecycle() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("node.redb");

    let alice = MlDsaKeypair::generate().unwrap();
    let bob = MlDsaKeypair::generate().unwrap();
    let alice_pkh = alice.pubkey_hash();
    let bob_pkh = bob.pubkey_hash();

    let final_tip_hash;
    {
        let engine = NodeEngine::open(&db_path, Network::Regtest).unwrap();

        // 1. Verify transparent zero-premine genesis.
        let genesis = engine.store.get_block_by_height(0).unwrap().unwrap();
        assert_eq!(genesis.transactions[0].outputs.len(), 0);
        assert_eq!(engine.get_balance(&alice_pkh).unwrap(), (0, 0));

        // 2. Mine 3 blocks to Alice (Regtest coinbase maturity = 2 -> block 1 coinbase matures at height 3).
        for _ in 0..3 {
            let tpl = engine.build_block_template(alice_pkh).unwrap();
            let mined = mine_block(tpl);
            let out = engine.process_local_or_remote_block(mined, false).unwrap();
            assert!(matches!(out, BlockInsertOutcome::ExtendedCanonical { .. }));
        }

        // At height 3 (next_height = 4): block 1 & 2 coinbases are mature (100 TIB), block 3 is immature (50 TIB).
        let (spendable, immature) = engine.get_balance(&alice_pkh).unwrap();
        assert_eq!(spendable, 100 * COIN);
        assert_eq!(immature, 50 * COIN);

        // 3. Build an ML-DSA-65 signed transaction from Alice -> Bob (20 TIB + 1 TIB fee + 29 TIB change).
        let utxos = engine.list_utxos(&alice_pkh).unwrap();
        let mature_op = utxos
            .iter()
            .find(|(_, e)| e.height == 1)
            .map(|(op, _)| *op)
            .expect("block 1 coinbase UTXO");

        let mut tx = Transaction {
            version: TX_VERSION_V1,
            inputs: vec![TxInput {
                previous_output: mature_op,
                sequence: 0,
                coinbase_data: vec![],
            }],
            outputs: vec![
                TxOutput {
                    value: 20 * COIN,
                    recipient_hash: bob_pkh,
                },
                TxOutput {
                    value: 29 * COIN,
                    recipient_hash: alice_pkh,
                },
            ],
            lock_time: 0,
            witnesses: vec![],
            shielded_bundle: None,
        };
        tx.sign_input(Network::Regtest.chain_id(), 0, &alice)
            .unwrap();

        let txid = engine.submit_transaction(tx, false).unwrap();
        assert_eq!(engine.mempool.lock().unwrap().len(), 1);

        // 4. Mine block 4 containing Alice->Bob transaction (miner gets 50 TIB subsidy + 1 TIB fee).
        let tpl4 = engine.build_block_template(alice_pkh).unwrap();
        assert_eq!(tpl4.transactions.len(), 2);
        assert_eq!(tpl4.transactions[1].txid(), txid);
        let blk4 = mine_block(tpl4);
        engine.process_local_or_remote_block(blk4, false).unwrap();

        assert_eq!(engine.mempool.lock().unwrap().len(), 0);
        assert_eq!(engine.get_balance(&bob_pkh).unwrap(), (20 * COIN, 0));
        // Alice total across mature+immature: 3*50 + (50+1) - 20 - 1 = 180 TIB.
        let (a_spend, a_imm) = engine.get_balance(&alice_pkh).unwrap();
        assert_eq!(a_spend + a_imm, 180 * COIN);
        final_tip_hash = engine.tip_info().unwrap().1;
    }

    // 5. Reopen database from disk and verify full persistence.
    let reopened = NodeEngine::open(&db_path, Network::Regtest).unwrap();
    let (height, tip) = reopened.tip_info().unwrap();
    assert_eq!(height, 4);
    assert_eq!(tip, final_tip_hash);
    assert_eq!(reopened.get_balance(&bob_pkh).unwrap(), (20 * COIN, 0));
}

#[tokio::test]
async fn test_multi_node_p2p_gossip_rpc_and_ibd_sync() {
    let dir = tempdir().unwrap();

    // Boot 3 live P2P nodes: A, B, C.
    let eng_a = NodeEngine::open(dir.path().join("a.redb"), Network::Regtest).unwrap();
    let eng_b = NodeEngine::open(dir.path().join("b.redb"), Network::Regtest).unwrap();
    let eng_c = NodeEngine::open(dir.path().join("c.redb"), Network::Regtest).unwrap();

    let p2p_a = P2pNode::new(Network::Regtest, String::new(), eng_a.clone());
    let p2p_b = P2pNode::new(Network::Regtest, String::new(), eng_b.clone());
    let p2p_c = P2pNode::new(Network::Regtest, String::new(), eng_c.clone());

    let addr_a = p2p_a.start_listener("127.0.0.1:0").await.unwrap();
    let addr_b = p2p_b.start_listener("127.0.0.1:0").await.unwrap();
    let _addr_c = p2p_c.start_listener("127.0.0.1:0").await.unwrap();

    eng_a.attach_p2p(p2p_a.clone());
    eng_b.attach_p2p(p2p_b.clone());
    eng_c.attach_p2p(p2p_c.clone());

    // Start JSON-RPC server on Node A.
    let rpc_a = start_rpc_server("127.0.0.1:0", eng_a.clone())
        .await
        .unwrap();

    // Connect B -> A and C -> B (multi-hop gossip A -> B -> C).
    p2p_b.connect_peer(addr_a.to_string()).await.unwrap();
    p2p_c.connect_peer(addr_b.to_string()).await.unwrap();
    sleep(Duration::from_millis(200)).await;

    let miner = MlDsaKeypair::generate().unwrap();
    let miner_pkh = miner.pubkey_hash();

    // Mine 3 blocks on Node A and broadcast across P2P network.
    for _ in 0..3 {
        let tpl = eng_a.build_block_template(miner_pkh).unwrap();
        let blk = mine_block(tpl);
        eng_a.process_local_or_remote_block(blk, true).unwrap();
        sleep(Duration::from_millis(80)).await;
    }

    sleep(Duration::from_millis(300)).await;

    let tip_a = eng_a.tip_info().unwrap();
    let tip_b = eng_b.tip_info().unwrap();
    let tip_c = eng_c.tip_info().unwrap();
    assert_eq!(tip_a.0, 3);
    assert_eq!(tip_b, tip_a);
    assert_eq!(tip_c, tip_a);

    // Boot late-joining empty Node D and connect to B -> must sync via IBD to exact tip & UTXO state!
    let eng_d = NodeEngine::open(dir.path().join("d.redb"), Network::Regtest).unwrap();
    let p2p_d = P2pNode::new(Network::Regtest, String::new(), eng_d.clone());
    let _addr_d = p2p_d.start_listener("127.0.0.1:0").await.unwrap();
    eng_d.attach_p2p(p2p_d.clone());
    p2p_d.connect_peer(addr_b.to_string()).await.unwrap();

    sleep(Duration::from_millis(400)).await;

    assert_eq!(eng_d.tip_info().unwrap(), tip_a);
    assert_eq!(
        eng_d.store.snapshot_utxos().unwrap(),
        eng_a.store.snapshot_utxos().unwrap()
    );

    // Verify JSON-RPC `getblockchaininfo` and `getbalance` on Node A.
    let info_val = rpc_call(
        &rpc_a.to_string(),
        "getblockchaininfo",
        serde_json::json!({}),
    )
    .await
    .unwrap();
    let info: BlockchainInfo = serde_json::from_value(info_val).unwrap();
    assert_eq!(info.height, 3);
    assert_eq!(info.best_block_hash, tip_a.1);

    let addr_str = tib_crypto::encode_address(Network::Regtest.address_hrp(), &miner_pkh).unwrap();
    let bal_val = rpc_call(
        &rpc_a.to_string(),
        "getbalance",
        serde_json::json!({ "address": addr_str }),
    )
    .await
    .unwrap();
    let bal: BalanceInfo = serde_json::from_value(bal_val).unwrap();
    assert_eq!(bal.total, 150 * COIN);
}
