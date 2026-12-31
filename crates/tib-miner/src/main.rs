mod auxpow_coordinator;

use clap::Parser;
use rand::RngCore;
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tib_consensus::verify_native_pow;
use tib_node::rpc_call_with_token;
use tib_primitives::{Block, ConsensusProof, Nonce64};
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "tib-miner",
    version,
    about = "TIBCOIN public multi-threaded CPU miner"
)]
struct Cli {
    /// JSON-RPC endpoint of tib-node
    #[arg(long, default_value = "127.0.0.1:19332")]
    rpc_url: String,

    /// Optional JSON-RPC bearer token (or TIB_RPC_TOKEN)
    #[arg(long)]
    rpc_token: Option<String>,

    /// Miner payout Bech32m address (e.g. ttib1... or tib1...)
    #[arg(long)]
    address: String,

    /// Number of worker mining threads
    #[arg(long, default_value_t = 2)]
    threads: usize,

    /// Optional limit on total blocks to mine before exiting (0 = run forever)
    #[arg(long, default_value_t = 0)]
    max_blocks: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let rpc_token = cli
        .rpc_token
        .or_else(|| std::env::var("TIB_RPC_TOKEN").ok());
    let threads = cli.threads.max(1);
    info!(
        rpc = %cli.rpc_url,
        address = %cli.address,
        threads,
        "Starting TIBCOIN public miner"
    );

    let mut mined_count = 0u64;
    loop {
        if cli.max_blocks > 0 && mined_count >= cli.max_blocks {
            info!(mined_count, "Reached max_blocks limit, exiting.");
            break;
        }

        let tpl_val = match rpc_call_with_token(
            &cli.rpc_url,
            "getblocktemplate",
            json!({ "miner_address": cli.address }),
            rpc_token.as_deref(),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "failed fetching block template; retrying in 2s");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
        };

        let mut block: Block = match serde_json::from_value(tpl_val) {
            Ok(b) => b,
            Err(e) => {
                error!(error = %e, "failed decoding block template");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
        };

        let pre_hash = block.header.pre_hash();
        let target = block.header.target;
        let height = block.header.height;
        info!(height, txs = block.transactions.len(), target = %target, "Mining candidate block");

        let start = Instant::now();
        let found = Arc::new(AtomicBool::new(false));
        let hashes = Arc::new(AtomicU64::new(0));
        let winning_nonce: Arc<Mutex<Option<Nonce64>>> = Arc::new(Mutex::new(None));

        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let found_c = found.clone();
            let hashes_c = hashes.clone();
            let winner_c = winning_nonce.clone();
            handles.push(std::thread::spawn(move || {
                let mut nonce = Nonce64::ZERO;
                rand::thread_rng().fill_bytes(&mut nonce.0[8..]);
                let mut counter = tid as u64;
                let stride = threads as u64;
                let mut local_count = 0u64;

                while !found_c.load(Ordering::Relaxed) {
                    nonce.set_u64_prefix(counter);
                    local_count += 1;
                    if verify_native_pow(&pre_hash, &nonce, target) {
                        if !found_c.swap(true, Ordering::SeqCst) {
                            *winner_c.lock().expect("winner lock") = Some(nonce);
                        }
                        break;
                    }
                    counter = counter.wrapping_add(stride);
                    if local_count & 0x3fff == 0 {
                        hashes_c.fetch_add(0x4000, Ordering::Relaxed);
                        local_count = 0;
                    }
                }
                hashes_c.fetch_add(local_count, Ordering::Relaxed);
            }));
        }

        for h in handles {
            let _ = h.join();
        }

        let elapsed = start.elapsed().as_secs_f64().max(0.0001);
        let total_hashes = hashes.load(Ordering::Relaxed);
        let rate = (total_hashes as f64) / elapsed;

        let winning_nonce = winning_nonce.lock().expect("winner lock").take();
        if let Some(nonce) = winning_nonce {
            block.header.consensus_proof = ConsensusProof::NativePow { nonce };
            let block_hash = block.hash();
            match rpc_call_with_token(
                &cli.rpc_url,
                "submitblock",
                serde_json::to_value(&block)?,
                rpc_token.as_deref(),
            )
            .await
            {
                Ok(resp) => {
                    mined_count += 1;
                    info!(
                        height,
                        hash = %block_hash,
                        hashes = total_hashes,
                        hashrate_hs = format!("{rate:.1}"),
                        resp = %resp,
                        "Mined and submitted valid TIBCOIN block"
                    );
                }
                Err(e) => {
                    warn!(error = %e, "submitted block rejected (stale tip or invalid)");
                }
            }
        }
    }

    Ok(())
}
