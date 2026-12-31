use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use tib_crypto::{
    decode_address, encode_address, MlDsaKeypair, MlDsaPublicKey, MlDsaSecretKey, ML_DSA_PK_LEN,
    ML_DSA_SIG_LEN, ML_DSA_SK_LEN,
};
use tib_node::{rpc_call, BalanceInfo, BlockchainInfo, UtxoItem};
use tib_primitives::{Network, Transaction, TxInput, TxOutput, COIN, TX_VERSION_V1};

#[derive(Debug, Parser)]
#[command(
    name = "tib-wallet",
    version,
    about = "TIBCOIN experimental post-quantum ML-DSA-65 CLI wallet"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a fresh post-quantum ML-DSA-65 wallet file
    Init {
        #[arg(long, default_value = "wallet.json")]
        wallet: PathBuf,
        #[arg(long, default_value = "testnet")]
        network: Network,
    },
    /// Show address and ML-DSA-65 key metadata
    Info {
        #[arg(long, default_value = "wallet.json")]
        wallet: PathBuf,
    },
    /// Query confirmed spendable & immature balances from tib-node
    Balance {
        #[arg(long, default_value = "wallet.json")]
        wallet: PathBuf,
        #[arg(long, default_value = "127.0.0.1:19332")]
        rpc_url: String,
    },
    /// Build, ML-DSA-65 sign, and broadcast a TIBCOIN transaction
    Send {
        #[arg(long, default_value = "wallet.json")]
        wallet: PathBuf,
        #[arg(long)]
        to: String,
        /// Amount in whole or fractional TIB (e.g. 12.5)
        #[arg(long)]
        amount: f64,
        /// Miner fee in TIB (e.g. 0.01)
        #[arg(long, default_value_t = 0.01)]
        fee: f64,
        #[arg(long, default_value = "127.0.0.1:19332")]
        rpc_url: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct WalletFile {
    network: Network,
    address: String,
    public_key: MlDsaPublicKey,
    secret_key: MlDsaSecretKey,
}

impl WalletFile {
    fn load(path: &PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    fn keypair(&self) -> MlDsaKeypair {
        MlDsaKeypair {
            public: self.public_key.clone(),
            secret: self.secret_key.clone(),
        }
    }
}

fn tib_to_tiboshis(amount_tib: f64) -> Result<u64, String> {
    if !amount_tib.is_finite() || amount_tib < 0.0 {
        return Err("amount must be a non-negative finite number".into());
    }
    Ok((amount_tib * (COIN as f64)).round() as u64)
}

fn format_tib(tiboshis: u64) -> String {
    let whole = tiboshis / COIN;
    let frac = tiboshis % COIN;
    format!("{whole}.{frac:08} TIB")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Command::Init { wallet, network } => {
            if wallet.exists() {
                return Err(format!("refusing to overwrite existing wallet {:?}", wallet).into());
            }
            let kp = MlDsaKeypair::generate()?;
            let pkh = kp.pubkey_hash();
            let address = encode_address(network.address_hrp(), &pkh)?;
            let wf = WalletFile {
                network,
                address: address.clone(),
                public_key: kp.public,
                secret_key: kp.secret,
            };
            std::fs::write(&wallet, serde_json::to_string_pretty(&wf)?)?;
            println!("Created new post-quantum ML-DSA-65 wallet:");
            println!("  File:       {}", wallet.display());
            println!("  Network:    {}", network);
            println!("  Address:    {}", address);
            println!("  PubKeyHash: {}", pkh);
            println!(
                "  ML-DSA-65:  pk={}B, sk={}B, sig={}B",
                ML_DSA_PK_LEN, ML_DSA_SK_LEN, ML_DSA_SIG_LEN
            );
        }
        Command::Info { wallet } => {
            let wf = WalletFile::load(&wallet)?;
            println!("Wallet Info ({}):", wallet.display());
            println!("  Network:    {}", wf.network);
            println!("  Address:    {}", wf.address);
            println!("  PubKeyHash: {}", wf.public_key.pubkey_hash());
        }
        Command::Balance { wallet, rpc_url } => {
            let wf = WalletFile::load(&wallet)?;
            let val = rpc_call(&rpc_url, "getbalance", json!({ "address": wf.address })).await?;
            let bal: BalanceInfo = serde_json::from_value(val)?;
            println!("Address:   {}", bal.address);
            println!("Spendable: {}", format_tib(bal.spendable));
            println!("Immature:  {}", format_tib(bal.immature));
            println!("Total:     {}", format_tib(bal.total));
        }
        Command::Send {
            wallet,
            to,
            amount,
            fee,
            rpc_url,
        } => {
            let wf = WalletFile::load(&wallet)?;
            let (hrp, _, recipient_hash) = decode_address(&to)?;
            if hrp != wf.network.address_hrp() {
                return Err(format!(
                    "recipient address network mismatch: expected '{}', got '{}'",
                    wf.network.address_hrp(),
                    hrp
                )
                .into());
            }

            let send_val = tib_to_tiboshis(amount)?;
            let fee_val = tib_to_tiboshis(fee)?;
            if send_val == 0 {
                return Err("send amount must be > 0".into());
            }
            let target_total = send_val
                .checked_add(fee_val)
                .ok_or("amount + fee overflow")?;

            let info_val = rpc_call(&rpc_url, "getblockchaininfo", json!({})).await?;
            let info: BlockchainInfo = serde_json::from_value(info_val)?;
            let next_height = info.height + 1;

            let utxos_val =
                rpc_call(&rpc_url, "getutxos", json!({ "address": wf.address })).await?;
            let utxos: Vec<UtxoItem> = serde_json::from_value(utxos_val)?;

            let mut selected = Vec::new();
            let mut gathered = 0u64;
            for item in utxos {
                if item.entry.is_coinbase
                    && next_height < item.entry.height.saturating_add(info.coinbase_maturity)
                {
                    continue;
                }
                gathered = gathered.saturating_add(item.entry.output.value);
                selected.push(item.outpoint);
                if gathered >= target_total {
                    break;
                }
            }

            if gathered < target_total {
                return Err(format!(
                    "insufficient mature funds: need {}, have {}",
                    format_tib(target_total),
                    format_tib(gathered)
                )
                .into());
            }

            let inputs: Vec<TxInput> = selected
                .into_iter()
                .map(|op| TxInput {
                    previous_output: op,
                    sequence: 0,
                    coinbase_data: vec![],
                })
                .collect();

            let mut outputs = vec![TxOutput {
                value: send_val,
                recipient_hash,
            }];
            let change = gathered - target_total;
            if change > 0 {
                outputs.push(TxOutput {
                    value: change,
                    recipient_hash: wf.public_key.pubkey_hash(),
                });
            }

            let mut tx = Transaction {
                version: TX_VERSION_V1,
                inputs,
                outputs,
                lock_time: 0,
                witnesses: vec![],
                shielded_bundle: None,
            };

            let kp = wf.keypair();
            let chain_id = wf.network.chain_id();
            for i in 0..tx.inputs.len() {
                tx.sign_input(chain_id, i, &kp)?;
            }

            let resp = rpc_call(&rpc_url, "sendrawtransaction", serde_json::to_value(&tx)?).await?;
            println!("Transaction signed with ML-DSA-65 and broadcast successfully!");
            println!("  TXID:   {}", tx.txid());
            println!("  Weight: {} WU", tx.weight());
            println!("  Sent:   {} -> {}", format_tib(send_val), to);
            println!("  Fee:    {}", format_tib(fee_val));
            if change > 0 {
                println!("  Change: {} -> {}", format_tib(change), wf.address);
            }
            println!("  Node:   {}", resp);
        }
    }

    Ok(())
}
