use crate::engine::NodeEngine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tib_crypto::{decode_address, Hash256};
use tib_primitives::{Block, OutPoint, Transaction, UtxoEntry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorObj>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcErrorObj {
    pub code: i32,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockchainInfo {
    pub network: String,
    pub chain_id: u32,
    pub height: u64,
    pub best_block_hash: Hash256,
    pub mempool_size: usize,
    pub peer_count: usize,
    pub coinbase_maturity: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalanceInfo {
    pub address: String,
    pub spendable: u64,
    pub immature: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UtxoItem {
    pub outpoint: OutPoint,
    pub entry: UtxoEntry,
}

/// Starts a lightweight HTTP/1.1 JSON-RPC 2.0 server and returns its bound address.
pub async fn start_rpc_server(
    bind_addr: &str,
    engine: Arc<NodeEngine>,
) -> std::io::Result<SocketAddr> {
    start_rpc_server_with_token(bind_addr, engine, None).await
}

pub async fn start_rpc_server_with_token(
    bind_addr: &str,
    engine: Arc<NodeEngine>,
    token: Option<String>,
) -> std::io::Result<SocketAddr> {
    if token
        .as_deref()
        .is_some_and(|value| !is_valid_bearer_token(value))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "RPC bearer token must contain only URL-safe token characters",
        ));
    }
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    info!(addr = %local_addr, "TIBCOIN JSON-RPC server started");

    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let eng = engine.clone();
                    let token = token.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_http_connection(stream, eng, token.as_deref()).await
                        {
                            warn!(error = %e, "RPC connection error");
                        }
                    });
                }
                Err(e) => warn!(error = %e, "RPC accept error"),
            }
        }
    });

    Ok(local_addr)
}

async fn handle_http_connection(
    mut stream: TcpStream,
    engine: Arc<NodeEngine>,
    token: Option<&str>,
) -> std::io::Result<()> {
    let (headers, body) =
        match tokio::time::timeout(Duration::from_secs(10), read_http_request(&mut stream)).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "RPC request timed out",
                ))
            }
        };
    if let Some(expected) = token {
        let authorized = headers
            .iter()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("authorization")
                    .then(|| value.trim().strip_prefix("Bearer "))
                    .flatten()
            })
            .is_some_and(|provided| {
                provided.len() == expected.len()
                    && bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
            });
        if !authorized {
            let response =
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(response).await?;
            return Ok(());
        }
    }
    if body.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "RPC request body must not be empty",
        ));
    }
    let response = match serde_json::from_slice::<RpcRequest>(&body) {
        Ok(req) => dispatch_rpc(req, &engine).await,
        Err(e) => RpcResponse {
            jsonrpc: "2.0".into(),
            id: Value::Null,
            result: None,
            error: Some(RpcErrorObj {
                code: -32700,
                message: format!("parse error: {e}"),
            }),
        },
    };

    let resp_bytes = serde_json::to_vec(&response).unwrap_or_default();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_bytes.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&resp_bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_http_request(stream: &mut TcpStream) -> std::io::Result<(Vec<String>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before HTTP headers completed",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        let header_end = if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n")
        {
            pos + 4
        } else if let Some(pos) = buf.windows(2).position(|window| window == b"\n\n") {
            pos + 2
        } else {
            0
        };
        if header_end > 0 {
            break header_end;
        }
        if buf.len() > 8 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP headers too large",
            ));
        }
    };

    let headers_str = String::from_utf8_lossy(&buf[..header_end]);
    let lines: Vec<String> = headers_str.lines().map(str::to_owned).collect();
    if lines.iter().any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("transfer-encoding"))
    }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transfer-encoded RPC bodies are unsupported",
        ));
    }
    let content_length_headers: Vec<&str> = lines
        .iter()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                Some(v.trim())
            } else {
                None
            }
        })
        .collect();
    if content_length_headers.len() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "exactly one Content-Length header is required",
        ));
    }
    let content_len = content_length_headers[0].parse::<usize>().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid Content-Length header",
        )
    })?;

    if content_len > 2 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "RPC body exceeds 2 MiB limit",
        ));
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let remaining = content_len - body.len();
        let mut chunk = vec![0u8; remaining.min(65_536)];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before HTTP body completed",
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok((lines, body))
}

async fn dispatch_rpc(req: RpcRequest, engine: &Arc<NodeEngine>) -> RpcResponse {
    let id = req.id.clone();
    let res: Result<Value, String> = match req.method.as_str() {
        "getblockchaininfo" => {
            let peers = engine.peers().await;
            let mempool_size = engine.mempool.lock().expect("mempool lock").len();
            engine
                .tip_info()
                .map_err(|e| e.to_string())
                .and_then(|(height, best_block_hash)| {
                    serde_json::to_value(BlockchainInfo {
                        network: engine.params.network.to_string(),
                        chain_id: engine.params.network.chain_id(),
                        height,
                        best_block_hash,
                        mempool_size,
                        peer_count: peers.len(),
                        coinbase_maturity: engine.params.coinbase_maturity,
                    })
                    .map_err(|e| e.to_string())
                })
        }
        "getblock" => {
            let hash_str = req.params.get("hash").and_then(Value::as_str).unwrap_or("");
            Hash256::from_hex(hash_str)
                .map_err(|e| format!("invalid hash: {e}"))
                .and_then(|h| engine.store.get_block(&h).map_err(|e| e.to_string()))
                .and_then(|opt| serde_json::to_value(opt).map_err(|e| e.to_string()))
        }
        "getblockbyheight" => {
            let height = req
                .params
                .get("height")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            engine
                .store
                .get_block_by_height(height)
                .map_err(|e| e.to_string())
                .and_then(|opt| serde_json::to_value(opt).map_err(|e| e.to_string()))
        }
        "getblocktemplate" => {
            let addr = req
                .params
                .get("miner_address")
                .and_then(Value::as_str)
                .unwrap_or("");
            parse_pubkey_hash_or_address(addr, engine.params.network.address_hrp())
                .and_then(|pkh| engine.build_block_template(pkh).map_err(|e| e.to_string()))
                .and_then(|blk| serde_json::to_value(blk).map_err(|e| e.to_string()))
        }
        "submitblock" => serde_json::from_value::<Block>(req.params.clone())
            .map_err(|e| format!("invalid block JSON: {e}"))
            .and_then(|block| {
                let hash = block.hash();
                engine
                    .process_local_or_remote_block(block, true)
                    .map(|outcome| {
                        json!({
                            "accepted": true,
                            "block_hash": hash,
                            "outcome": format!("{outcome:?}"),
                        })
                    })
                    .map_err(|e| e.to_string())
            }),
        "sendrawtransaction" => serde_json::from_value::<Transaction>(req.params.clone())
            .map_err(|e| format!("invalid transaction JSON: {e}"))
            .and_then(|tx| {
                engine
                    .submit_transaction(tx, true)
                    .map(|txid| json!({ "txid": txid }))
                    .map_err(|e| e.to_string())
            }),
        "getbalance" => {
            let addr = req
                .params
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or("");
            parse_pubkey_hash_or_address(addr, engine.params.network.address_hrp())
                .and_then(|pkh| engine.get_balance(&pkh).map_err(|e| e.to_string()))
                .and_then(|(spendable, immature)| {
                    serde_json::to_value(BalanceInfo {
                        address: addr.to_string(),
                        spendable,
                        immature,
                        total: spendable.saturating_add(immature),
                    })
                    .map_err(|e| e.to_string())
                })
        }
        "getutxos" => {
            let addr = req
                .params
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or("");
            parse_pubkey_hash_or_address(addr, engine.params.network.address_hrp())
                .and_then(|pkh| engine.list_utxos(&pkh).map_err(|e| e.to_string()))
                .and_then(|items| {
                    let out: Vec<UtxoItem> = items
                        .into_iter()
                        .map(|(outpoint, entry)| UtxoItem { outpoint, entry })
                        .collect();
                    serde_json::to_value(out).map_err(|e| e.to_string())
                })
        }
        "getmempoolinfo" => {
            let txids = engine.mempool.lock().expect("mempool lock").all_txids();
            Ok(json!({ "size": txids.len(), "txids": txids }))
        }
        "getpeerinfo" => {
            let peers = engine.peers().await;
            let list: Vec<Value> = peers
                .into_iter()
                .map(|p| json!({ "addr": p.addr, "best_height": p.best_height }))
                .collect();
            Ok(Value::Array(list))
        }
        other => Err(format!("method not found: {other}")),
    };

    match res {
        Ok(result) => RpcResponse {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        },
        Err(message) => RpcResponse {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(RpcErrorObj {
                code: -32000,
                message,
            }),
        },
    }
}

fn parse_pubkey_hash_or_address(input: &str, expected_hrp: &str) -> Result<Hash256, String> {
    if let Ok((hrp, _, pkh)) = decode_address(input) {
        if hrp != expected_hrp {
            return Err(format!(
                "address HRP mismatch: expected '{expected_hrp}', got '{hrp}'"
            ));
        }
        return Ok(pkh);
    }
    Hash256::from_hex(input)
        .map_err(|_| "invalid TIBCOIN Bech32m address or 32-byte hex pubkey hash".into())
}

/// Minimal async JSON-RPC 2.0 HTTP client shared by `tib-miner` and `tib-wallet`.
pub async fn rpc_call(host_port: &str, method: &str, params: Value) -> Result<Value, String> {
    rpc_call_with_token(host_port, method, params, None).await
}

pub async fn rpc_call_with_token(
    host_port: &str,
    method: &str,
    params: Value,
    token: Option<&str>,
) -> Result<Value, String> {
    if token.is_some_and(|value| !is_valid_bearer_token(value)) {
        return Err("RPC bearer token contains invalid characters".into());
    }
    let addr = host_port
        .strip_prefix("http://")
        .unwrap_or(host_port)
        .trim_end_matches('/');

    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: json!(1),
        method: method.into(),
        params,
    };
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let auth_header = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let http = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("failed to connect to RPC {addr}: {e}"))?;
    stream
        .write_all(http.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(&body).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let (response_headers, resp_body) =
        tokio::time::timeout(Duration::from_secs(10), read_http_request(&mut stream))
            .await
            .map_err(|_| "RPC response timed out".to_string())?
            .map_err(|e| format!("failed reading RPC response: {e}"))?;
    if let Some(status) = response_headers
        .first()
        .filter(|line| !line.contains(" 200 "))
    {
        return Err(format!("RPC HTTP error: {status}"));
    }

    let resp: RpcResponse = serde_json::from_slice(&resp_body)
        .map_err(|e| format!("invalid RPC response JSON: {e}"))?;
    if let Some(err) = resp.error {
        return Err(format!("RPC error {}: {}", err.code, err.message));
    }
    resp.result
        .ok_or_else(|| "RPC response missing result".into())
}

fn is_valid_bearer_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tib_primitives::Network;

    #[tokio::test]
    async fn rpc_rejects_requests_without_valid_bearer_token() {
        let dir = tempfile::tempdir().expect("temp directory");
        let engine =
            NodeEngine::open(dir.path().join("chain.redb"), Network::Regtest).expect("node engine");
        let addr =
            start_rpc_server_with_token("127.0.0.1:0", engine, Some("expected-token".into()))
                .await
                .expect("RPC listener");
        let endpoint = addr.to_string();

        let unauthorized =
            rpc_call_with_token(&endpoint, "getblockchaininfo", json!({}), None).await;
        assert!(unauthorized.unwrap_err().contains("401 Unauthorized"));

        let authorized = rpc_call_with_token(
            &endpoint,
            "getblockchaininfo",
            json!({}),
            Some("expected-token"),
        )
        .await
        .expect("authorized RPC call");
        assert_eq!(authorized["network"], "regtest");
    }
}
