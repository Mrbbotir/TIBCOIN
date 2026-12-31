use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use clap::{Parser, Subcommand};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use tib_crypto::{
    decode_address, encode_address, MlDsaKeypair, MlDsaPublicKey, MlDsaSecretKey, ML_DSA_PK_LEN,
    ML_DSA_SIG_LEN, ML_DSA_SK_LEN,
};
use tib_node::{rpc_call_with_token, BalanceInfo, BlockchainInfo, UtxoItem};
use tib_primitives::{Network, Transaction, TxInput, TxOutput, COIN, TX_VERSION_V1};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Parser)]
#[command(
    name = "tib-wallet",
    version,
    about = "TIBCOIN experimental post-quantum ML-DSA-65 CLI wallet"
)]
struct Cli {
    /// Wallet encryption passphrase (or TIB_WALLET_PASSPHRASE)
    #[arg(long, global = true)]
    passphrase: Option<String>,

    /// Optional JSON-RPC bearer token (or TIB_RPC_TOKEN)
    #[arg(long, global = true)]
    rpc_token: Option<String>,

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
struct EncryptedWalletFile {
    schema_version: u32,
    network: Network,
    address: String,
    public_key: MlDsaPublicKey,
    salt: String,
    nonce: String,
    ciphertext: String,
}

impl EncryptedWalletFile {
    fn encrypt(
        network: Network,
        address: String,
        public_key: MlDsaPublicKey,
        secret_key: &MlDsaSecretKey,
        passphrase: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);

        let mut key = Zeroizing::new([0u8; 32]);
        argon2::Argon2::default()
            .hash_password_into(passphrase.as_bytes(), &salt, &mut *key)
            .map_err(|e| format!("wallet key derivation failed: {e}"))?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|_| "wallet encryption key has invalid length")?;
        let mut secret = Zeroizing::new(secret_key.as_bytes().to_vec());
        let aad = wallet_aad(network, &address, &public_key);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &secret,
                    aad: &aad,
                },
            )
            .map_err(|_| "wallet encryption failed")?;
        secret.zeroize();

        Ok(Self {
            schema_version: 1,
            network,
            address,
            public_key,
            salt: hex::encode(salt),
            nonce: hex::encode(nonce),
            ciphertext: hex::encode(ciphertext),
        })
    }

    fn load(path: &PathBuf, passphrase: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let raw = std::fs::read_to_string(path)?;
        let value: serde_json::Value = serde_json::from_str(&raw)?;
        if value.get("schema_version").is_none() {
            return Err(
                "unencrypted legacy wallet files are unsupported; create a new encrypted wallet"
                    .into(),
            );
        }
        let file: Self = serde_json::from_value(value)?;
        if file.schema_version != 1 {
            return Err(
                format!("unsupported wallet schema version {}", file.schema_version).into(),
            );
        }
        file.keypair(passphrase)?;
        Ok(file)
    }

    fn keypair(&self, passphrase: &str) -> Result<MlDsaKeypair, Box<dyn std::error::Error>> {
        let salt = hex::decode(&self.salt)?;
        let nonce = hex::decode(&self.nonce)?;
        if salt.len() != 16 || nonce.len() != 24 {
            return Err("invalid wallet encryption salt or nonce".into());
        }
        let ciphertext = hex::decode(&self.ciphertext)?;
        let mut key = Zeroizing::new([0u8; 32]);
        argon2::Argon2::default()
            .hash_password_into(passphrase.as_bytes(), &salt, &mut *key)
            .map_err(|e| format!("wallet key derivation failed: {e}"))?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|_| "wallet encryption key has invalid length")?;
        let aad = wallet_aad(self.network, &self.address, &self.public_key);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| "wallet passphrase is incorrect or wallet data is corrupted")?,
        );
        let secret = MlDsaSecretKey::from_bytes(plaintext.to_vec())?;
        if secret.as_bytes().len() != ML_DSA_SK_LEN {
            return Err("invalid decrypted ML-DSA secret key length".into());
        }
        let keypair = MlDsaKeypair {
            public: self.public_key.clone(),
            secret,
        };
        if encode_address(self.network.address_hrp(), &self.public_key.pubkey_hash())?
            != self.address
        {
            return Err("wallet address does not match its public key".into());
        }
        Ok(keypair)
    }

    fn network(&self) -> Network {
        self.network
    }

    fn address(&self) -> &str {
        &self.address
    }

    fn public_key(&self) -> &MlDsaPublicKey {
        &self.public_key
    }
}

#[cfg(unix)]
fn write_encrypted_wallet(path: &PathBuf, contents: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    std::io::Write::write_all(&mut file, contents)
}

#[cfg(not(unix))]
fn write_encrypted_wallet(path: &PathBuf, contents: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    std::io::Write::write_all(&mut file, contents)
}

fn wallet_aad(network: Network, address: &str, public_key: &MlDsaPublicKey) -> Vec<u8> {
    format!(
        "TIBCOIN-WALLET-V1:{}:{address}:{}",
        network,
        hex::encode(public_key.as_bytes())
    )
    .into_bytes()
}

fn require_passphrase(passphrase: &Option<Zeroizing<String>>) -> Result<&str, &'static str> {
    passphrase
        .as_deref()
        .map(String::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("wallet passphrase required; set --passphrase or TIB_WALLET_PASSPHRASE")
}

fn rpc_token(cli_token: Option<String>) -> Option<String> {
    cli_token.or_else(|| std::env::var("TIB_RPC_TOKEN").ok())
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
    let passphrase = cli
        .passphrase
        .or_else(|| std::env::var("TIB_WALLET_PASSPHRASE").ok())
        .map(Zeroizing::new);
    let rpc_token = rpc_token(cli.rpc_token);

    match cli.command {
        Command::Init { wallet, network } => {
            let passphrase = require_passphrase(&passphrase)?;
            if wallet.exists() {
                return Err(format!("refusing to overwrite existing wallet {:?}", wallet).into());
            }
            let kp = MlDsaKeypair::generate()?;
            let pkh = kp.pubkey_hash();
            let address = encode_address(network.address_hrp(), &pkh)?;
            let wf = EncryptedWalletFile::encrypt(
                network,
                address.clone(),
                kp.public,
                &kp.secret,
                passphrase,
            )?;
            write_encrypted_wallet(&wallet, &serde_json::to_vec_pretty(&wf)?)?;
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
            let wf = EncryptedWalletFile::load(&wallet, require_passphrase(&passphrase)?)?;
            println!("Wallet Info ({}):", wallet.display());
            println!("  Network:    {}", wf.network());
            println!("  Address:    {}", wf.address());
            println!("  PubKeyHash: {}", wf.public_key().pubkey_hash());
        }
        Command::Balance { wallet, rpc_url } => {
            let wf = EncryptedWalletFile::load(&wallet, require_passphrase(&passphrase)?)?;
            let val = rpc_call_with_token(
                &rpc_url,
                "getbalance",
                json!({ "address": wf.address() }),
                rpc_token.as_deref(),
            )
            .await?;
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
            let wf = EncryptedWalletFile::load(&wallet, require_passphrase(&passphrase)?)?;
            let kp = wf.keypair(require_passphrase(&passphrase)?)?;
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

            let info_val = rpc_call_with_token(
                &rpc_url,
                "getblockchaininfo",
                json!({}),
                rpc_token.as_deref(),
            )
            .await?;
            let info: BlockchainInfo = serde_json::from_value(info_val)?;
            let next_height = info.height + 1;

            let utxos_val = rpc_call_with_token(
                &rpc_url,
                "getutxos",
                json!({ "address": wf.address() }),
                rpc_token.as_deref(),
            )
            .await?;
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
                    recipient_hash: wf.public_key().pubkey_hash(),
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

            let chain_id = wf.network().chain_id();
            for i in 0..tx.inputs.len() {
                tx.sign_input(chain_id, i, &kp)?;
            }

            let resp = rpc_call_with_token(
                &rpc_url,
                "sendrawtransaction",
                serde_json::to_value(&tx)?,
                rpc_token.as_deref(),
            )
            .await?;
            println!("Transaction signed with ML-DSA-65 and broadcast successfully!");
            println!("  TXID:   {}", tx.txid());
            println!("  Weight: {} WU", tx.weight());
            println!("  Sent:   {} -> {}", format_tib(send_val), to);
            println!("  Fee:    {}", format_tib(fee_val));
            if change > 0 {
                println!("  Change: {} -> {}", format_tib(change), wf.address());
            }
            println!("  Node:   {}", resp);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_wallet_rejects_wrong_passphrase() {
        let keypair = MlDsaKeypair::generate().expect("key generation");
        let address = encode_address(Network::Regtest.address_hrp(), &keypair.pubkey_hash())
            .expect("address");
        let wallet = EncryptedWalletFile::encrypt(
            Network::Regtest,
            address,
            keypair.public.clone(),
            &keypair.secret,
            "correct horse battery staple",
        )
        .expect("wallet encryption");
        assert!(wallet.keypair("wrong passphrase").is_err());
        assert!(wallet.keypair("correct horse battery staple").is_ok());
    }
}
