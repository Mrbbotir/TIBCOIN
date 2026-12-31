use clap::Parser;
use std::path::PathBuf;
use tib_consensus::ConsensusParams;
use tib_network::P2pNode;
use tib_node::{start_rpc_server_with_token, NodeEngine};
use tib_primitives::Network;
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    name = "tib-node",
    version,
    about = "TIBCOIN independent post-quantum full node"
)]
struct Cli {
    /// Network environment: mainnet, testnet, or regtest
    #[arg(long, default_value = "testnet")]
    network: Network,

    /// Path to persistent redb chain database file
    #[arg(long, default_value = "./tibcoin-data/chain.redb")]
    data_path: PathBuf,

    /// P2P TCP listen address
    #[arg(long)]
    p2p_addr: Option<String>,

    /// JSON-RPC HTTP listen address
    #[arg(long)]
    rpc_addr: Option<String>,

    /// Optional JSON-RPC bearer token (or TIB_RPC_TOKEN)
    #[arg(long)]
    rpc_token: Option<String>,

    /// Bootstrap P2P peer addresses (repeatable: --peer 127.0.0.1:19333)
    #[arg(long = "peer")]
    peers: Vec<String>,

    /// Activate V2 shielded consensus at this height (disabled by default on Testnet/Mainnet)
    #[arg(long)]
    shielded_activation_height: Option<u64>,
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
    if let Some(parent) = cli.data_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let p2p_bind = cli
        .p2p_addr
        .unwrap_or_else(|| format!("0.0.0.0:{}", cli.network.default_p2p_port()));
    let rpc_bind = cli
        .rpc_addr
        .unwrap_or_else(|| format!("127.0.0.1:{}", cli.network.default_rpc_port()));

    let mut params = ConsensusParams::for_network(cli.network);
    if let Some(height) = cli.shielded_activation_height {
        params.shielded_activation_height = Some(height);
    }
    let engine = NodeEngine::open_with_options(&cli.data_path, params, None)?;
    let (height, tip) = engine.tip_info()?;
    info!(
        network = %cli.network,
        chain_id = format!("{:#x}", cli.network.chain_id()),
        height,
        tip = %tip,
        "TIBCOIN node initialized (zero-premine fair launch)"
    );

    let p2p = P2pNode::new(cli.network, p2p_bind.clone(), engine.clone());
    p2p.start_listener(&p2p_bind).await?;
    engine.attach_p2p(p2p.clone());

    for peer in cli.peers {
        let p2p_c = p2p.clone();
        tokio::spawn(async move {
            let _ = p2p_c.connect_peer(peer).await;
        });
    }

    let rpc_token = cli
        .rpc_token
        .or_else(|| std::env::var("TIB_RPC_TOKEN").ok());
    start_rpc_server_with_token(&rpc_bind, engine, rpc_token).await?;

    info!("TIBCOIN node running. Press Ctrl+C to shut down cleanly.");
    tokio::signal::ctrl_c().await?;
    info!("Shutting down TIBCOIN node.");
    Ok(())
}
