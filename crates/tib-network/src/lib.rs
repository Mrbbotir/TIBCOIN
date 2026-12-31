//! Independent async Tokio P2P networking layer for TIBCOIN.
//!
//! Features:
//! - Network Magic & Chain ID handshake isolation
//! - Peer discovery (`GetPeers` / `Peers`)
//! - Block & Transaction gossip with deduplication
//! - Initial Block Download (IBD) sync via height-range block batches

pub mod protocol;

pub use protocol::{P2pMessage, MAX_FRAME_LEN, PROTOCOL_VERSION};

const DEFAULT_MAX_PEERS: usize = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_RATE_WINDOW: Duration = Duration::from_secs(10);
const PEER_RATE_LIMIT: u32 = 100;
const PEER_BAN_SCORE_LIMIT: u8 = 3;

fn has_peer_capacity(current: usize, maximum: usize) -> bool {
    current < maximum
}

fn peer_rate_key(remote: &str) -> String {
    remote
        .parse::<SocketAddr>()
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|_| remote.to_owned())
}

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tib_crypto::Hash256;
use tib_primitives::{Block, Network, Transaction};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("wire serialization error: {0}")]
    Codec(#[from] bincode::Error),

    #[error("frame exceeds maximum size ({0} bytes)")]
    FrameTooLarge(usize),

    #[error("handshake failed: {0}")]
    HandshakeFailed(String),
}

struct PeerRate {
    window_started: Instant,
    messages: u32,
    ban_score: u8,
}

enum RateDecision {
    Allow,
    Limit,
    Ban,
}

impl PeerRate {
    fn new(now: Instant) -> Self {
        Self {
            window_started: now,
            messages: 0,
            ban_score: 0,
        }
    }

    fn allow_message(&mut self, now: Instant) -> RateDecision {
        if now.duration_since(self.window_started) >= PEER_RATE_WINDOW {
            self.window_started = now;
            self.messages = 0;
        }
        self.messages += 1;
        if self.messages <= PEER_RATE_LIMIT {
            return RateDecision::Allow;
        }
        if self.messages == PEER_RATE_LIMIT + 1 {
            self.ban_score = self.ban_score.saturating_add(1);
        }
        if self.banned() {
            RateDecision::Ban
        } else {
            RateDecision::Limit
        }
    }

    fn banned(&self) -> bool {
        self.ban_score >= PEER_BAN_SCORE_LIMIT
    }
}

/// Callbacks provided by the node engine to handle incoming P2P events and serve chain data.
pub trait ChainService: Send + Sync + 'static {
    fn best_tip(&self) -> (u64, Hash256);
    fn get_block(&self, hash: &Hash256) -> Option<Block>;
    fn get_blocks_from_height(&self, start_height: u64, limit: u32) -> Vec<Block>;
    fn on_received_block(&self, block: Block) -> bool;
    fn on_received_tx(&self, tx: Transaction) -> bool;
}

#[derive(Debug, Clone)]
pub struct PeerSummary {
    pub addr: String,
    pub best_height: u64,
}

/// Async byte stream used by peer transports. Implementations can wrap TCP streams
/// or authenticated multiplexed substreams without changing the P2P protocol.
pub trait PeerStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> PeerStream for T {}

pub type BoxedPeerStream = Box<dyn PeerStream>;
pub type PeerAcceptFuture<'a> =
    Pin<Box<dyn Future<Output = std::io::Result<(BoxedPeerStream, SocketAddr)>> + Send + 'a>>;
pub type PeerBindFuture<'a> =
    Pin<Box<dyn Future<Output = std::io::Result<Box<dyn PeerListener>>> + Send + 'a>>;

pub trait PeerListener: Send {
    fn local_addr(&self) -> std::io::Result<SocketAddr>;
    fn accept<'a>(&'a mut self) -> PeerAcceptFuture<'a>;
}

/// Transport boundary for peer sockets. TCP is the default; alternative transports
/// can provide the same framed async stream interface.
pub trait PeerTransport: Send + Sync + 'static {
    fn bind<'a>(&'a self, address: &'a str) -> PeerBindFuture<'a>;
    fn connect<'a>(
        &'a self,
        address: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<BoxedPeerStream>> + Send + 'a>>;
}

#[derive(Default)]
pub struct TcpTransport;

struct TcpPeerListener(TcpListener);

impl PeerListener for TcpPeerListener {
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn accept<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<(BoxedPeerStream, SocketAddr)>> + Send + 'a>>
    {
        Box::pin(async move {
            let (stream, remote) = self.0.accept().await?;
            Ok((Box::new(stream) as BoxedPeerStream, remote))
        })
    }
}

impl PeerTransport for TcpTransport {
    fn bind<'a>(
        &'a self,
        address: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Box<dyn PeerListener>>> + Send + 'a>> {
        Box::pin(async move {
            let listener = TcpListener::bind(address).await?;
            Ok(Box::new(TcpPeerListener(listener)) as Box<dyn PeerListener>)
        })
    }

    fn connect<'a>(
        &'a self,
        address: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<BoxedPeerStream>> + Send + 'a>> {
        Box::pin(async move {
            let stream = TcpStream::connect(address).await?;
            Ok(Box::new(stream) as BoxedPeerStream)
        })
    }
}

struct PeerHandle {
    listen_addr: String,
    best_height: u64,
    tx: mpsc::Sender<P2pMessage>,
}

/// Thread-safe handle to the TIBCOIN P2P node.
#[derive(Clone)]
pub struct P2pNode {
    network: Network,
    listen_addr: Arc<RwLock<String>>,
    peers: Arc<RwLock<HashMap<String, PeerHandle>>>,
    seen_blocks: Arc<RwLock<HashSet<Hash256>>>,
    seen_txs: Arc<RwLock<HashSet<Hash256>>>,
    peer_rates: Arc<RwLock<HashMap<String, PeerRate>>>,
    max_peers: usize,
    transport: Arc<dyn PeerTransport>,
    chain: Arc<dyn ChainService>,
}

impl P2pNode {
    pub fn new(network: Network, listen_addr: String, chain: Arc<dyn ChainService>) -> Self {
        Self::new_with_max_peers(network, listen_addr, chain, DEFAULT_MAX_PEERS)
    }

    pub fn new_with_max_peers(
        network: Network,
        listen_addr: String,
        chain: Arc<dyn ChainService>,
        max_peers: usize,
    ) -> Self {
        Self::new_with_transport(
            network,
            listen_addr,
            chain,
            Arc::new(TcpTransport),
            max_peers,
        )
    }

    pub fn new_with_transport(
        network: Network,
        listen_addr: String,
        chain: Arc<dyn ChainService>,
        transport: Arc<dyn PeerTransport>,
        max_peers: usize,
    ) -> Self {
        Self {
            network,
            listen_addr: Arc::new(RwLock::new(listen_addr)),
            peers: Arc::new(RwLock::new(HashMap::new())),
            seen_blocks: Arc::new(RwLock::new(HashSet::new())),
            seen_txs: Arc::new(RwLock::new(HashSet::new())),
            peer_rates: Arc::new(RwLock::new(HashMap::new())),
            max_peers,
            transport,
            chain,
        }
    }

    /// Starts listening for incoming TCP P2P connections and returns the bound local `SocketAddr`.
    pub async fn start_listener(&self, bind_addr: &str) -> Result<SocketAddr, NetworkError> {
        let mut listener = self.transport.bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        *self.listen_addr.write().await = local_addr.to_string();
        info!(addr = %local_addr, "TIBCOIN P2P listener started");

        let node = self.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, remote)) => {
                        let n = node.clone();
                        tokio::spawn(async move {
                            if let Err(e) = n.handle_connection(stream, remote.to_string()).await {
                                debug!(peer = %remote, error = %e, "inbound peer closed");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "P2P accept error");
                    }
                }
            }
        });

        Ok(local_addr)
    }

    /// Initiates an outbound P2P connection to `peer_addr` (e.g. `"127.0.0.1:9333"`).
    pub async fn connect_peer(&self, peer_addr: String) -> Result<(), NetworkError> {
        let my_addr = {
            let listen_addr = self.listen_addr.read().await;
            listen_addr.clone()
        };
        if peer_addr == my_addr {
            return Ok(());
        }
        let already_connected = {
            let peers = self.peers.read().await;
            peers.contains_key(&peer_addr)
        };
        if already_connected {
            return Ok(());
        }

        let node = self.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("failed to create P2P connection runtime");
            runtime.block_on(async move {
                if let Err(error) = node.connect_peer_inner(peer_addr.clone()).await {
                    debug!(peer = %peer_addr, error = %error, "outbound P2P connection failed");
                }
            });
        });
        Ok(())
    }

    async fn connect_peer_inner(&self, peer_addr: String) -> Result<(), NetworkError> {
        let stream = self.transport.connect(&peer_addr).await?;
        self.handle_connection(stream, peer_addr.clone()).await
    }

    pub async fn connected_peers(&self) -> Vec<PeerSummary> {
        self.peers
            .read()
            .await
            .values()
            .map(|p| PeerSummary {
                addr: p.listen_addr.clone(),
                best_height: p.best_height,
            })
            .collect()
    }

    /// Broadcasts a new block to all connected peers (with gossip deduplication).
    pub async fn broadcast_block(&self, block: Block) {
        let hash = block.hash();
        {
            let mut seen = self.seen_blocks.write().await;
            seen.insert(hash);
        }
        let msg = P2pMessage::Block(Box::new(block));
        let senders: Vec<mpsc::Sender<P2pMessage>> = self
            .peers
            .read()
            .await
            .values()
            .map(|p| p.tx.clone())
            .collect();
        for tx in senders {
            let _ = tx.send(msg.clone()).await;
        }
    }

    /// Broadcasts a validated transaction to all connected peers.
    pub async fn broadcast_tx(&self, transaction: Transaction) {
        let txid = transaction.txid();
        {
            let mut seen = self.seen_txs.write().await;
            seen.insert(txid);
        }
        let msg = P2pMessage::Tx(Box::new(transaction));
        let senders: Vec<mpsc::Sender<P2pMessage>> = self
            .peers
            .read()
            .await
            .values()
            .map(|p| p.tx.clone())
            .collect();
        for tx in senders {
            let _ = tx.send(msg.clone()).await;
        }
    }

    async fn handle_connection(
        &self,
        mut stream: BoxedPeerStream,
        remote_label: String,
    ) -> Result<(), NetworkError> {
        let rate_key = peer_rate_key(&remote_label);
        {
            let rates = self.peer_rates.read().await;
            if rates.get(&rate_key).is_some_and(PeerRate::banned) {
                return Err(NetworkError::HandshakeFailed(
                    "peer exceeded the message-rate ban score".into(),
                ));
            }
        }
        {
            let peers = self.peers.read().await;
            if !has_peer_capacity(peers.len(), self.max_peers) {
                return Err(NetworkError::HandshakeFailed(
                    "maximum peer count reached".into(),
                ));
            }
        }
        let (my_height, my_hash) = self.chain.best_tip();
        let my_listen = {
            let listen_addr = self.listen_addr.read().await;
            listen_addr.clone()
        };

        // Exchange Hello handshake concurrently.
        let hello = P2pMessage::Hello {
            magic: self.network.magic_bytes(),
            chain_id: self.network.chain_id(),
            protocol_version: PROTOCOL_VERSION,
            listen_addr: my_listen.clone(),
            best_height: my_height,
            best_hash: my_hash,
        };
        let peer_hello = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            write_frame(&mut stream, &hello).await?;
            read_frame(&mut stream).await
        })
        .await
        .map_err(|_| {
            NetworkError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "P2P handshake timed out",
            ))
        })??;
        let (peer_listen, peer_height) = match peer_hello {
            P2pMessage::Hello {
                magic,
                chain_id,
                protocol_version,
                listen_addr,
                best_height,
                ..
            } => {
                if magic != self.network.magic_bytes() || chain_id != self.network.chain_id() {
                    return Err(NetworkError::HandshakeFailed(
                        "network magic or chain_id mismatch".into(),
                    ));
                }
                if protocol_version != PROTOCOL_VERSION {
                    return Err(NetworkError::HandshakeFailed(format!(
                        "unsupported protocol version {protocol_version}"
                    )));
                }
                (listen_addr, best_height)
            }
            _ => {
                return Err(NetworkError::HandshakeFailed(
                    "expected Hello as first frame".into(),
                ));
            }
        };

        let peer_key = if peer_listen.is_empty() {
            remote_label.clone()
        } else {
            peer_listen.clone()
        };

        let (tx_out, mut rx_out) = mpsc::channel::<P2pMessage>(128);
        {
            let mut peers = self.peers.write().await;
            if peers.contains_key(&peer_key) {
                return Err(NetworkError::HandshakeFailed(
                    "peer is already connected".into(),
                ));
            }
            if !has_peer_capacity(peers.len(), self.max_peers) {
                return Err(NetworkError::HandshakeFailed(
                    "maximum peer count reached".into(),
                ));
            }
            peers.insert(
                peer_key.clone(),
                PeerHandle {
                    listen_addr: peer_key.clone(),
                    best_height: peer_height,
                    tx: tx_out.clone(),
                },
            );
        }
        self.peer_rates
            .write()
            .await
            .entry(rate_key.clone())
            .or_insert_with(|| PeerRate::new(Instant::now()));
        info!(peer = %peer_key, peer_height, "P2P peer connected");

        // Trigger Initial Block Download if peer has a longer chain.
        if peer_height > my_height {
            let _ = tx_out
                .send(P2pMessage::GetBlocksFromHeight {
                    start_height: my_height + 1,
                    limit: 64,
                })
                .await;
        }
        let _ = tx_out.send(P2pMessage::GetPeers).await;

        let (mut reader, mut writer) = tokio::io::split(stream);

        let write_task = tokio::spawn(async move {
            while let Some(msg) = rx_out.recv().await {
                if write_frame(&mut writer, &msg).await.is_err() {
                    break;
                }
            }
        });

        let read_res = loop {
            match read_frame(&mut reader).await {
                Ok(msg) => {
                    let rate_decision = {
                        let mut rates = self.peer_rates.write().await;
                        rates
                            .entry(rate_key.clone())
                            .or_insert_with(|| PeerRate::new(Instant::now()))
                            .allow_message(Instant::now())
                    };
                    match rate_decision {
                        RateDecision::Allow => {}
                        RateDecision::Limit => continue,
                        RateDecision::Ban => {
                            break Err(NetworkError::HandshakeFailed(
                                "peer exceeded the message-rate ban score".into(),
                            ));
                        }
                    }
                    self.handle_message(&peer_key, &tx_out, msg).await;
                }
                Err(e) => break Err(e),
            }
        };

        write_task.abort();
        self.peers.write().await.remove(&peer_key);
        read_res
    }

    async fn handle_message(
        &self,
        peer_key: &str,
        tx_out: &mpsc::Sender<P2pMessage>,
        msg: P2pMessage,
    ) {
        match msg {
            P2pMessage::Hello { .. } => {}
            P2pMessage::Ping(nonce) => {
                let _ = tx_out.send(P2pMessage::Pong(nonce)).await;
            }
            P2pMessage::Pong(_) => {}
            P2pMessage::GetPeers => {
                let addrs: Vec<String> = {
                    let peers = self.peers.read().await;
                    peers
                        .keys()
                        .filter(|k| k.as_str() != peer_key)
                        .cloned()
                        .collect()
                };
                let _ = tx_out.send(P2pMessage::Peers(addrs)).await;
            }
            P2pMessage::Peers(addrs) => {
                for addr in addrs {
                    let node = self.clone();
                    let _ = node.connect_peer(addr).await;
                }
            }
            P2pMessage::InvBlock { hash, .. } => {
                if self.chain.get_block(&hash).is_none() {
                    let _ = tx_out.send(P2pMessage::GetBlock(hash)).await;
                }
            }
            P2pMessage::GetBlock(hash) => {
                if let Some(block) = self.chain.get_block(&hash) {
                    let _ = tx_out.send(P2pMessage::Block(Box::new(block))).await;
                }
            }
            P2pMessage::GetBlocksFromHeight {
                start_height,
                limit,
            } => {
                let capped = limit.min(128);
                let blocks = self.chain.get_blocks_from_height(start_height, capped);
                let _ = tx_out.send(P2pMessage::BlockBatch(blocks)).await;
            }
            P2pMessage::Block(block) => {
                let block = *block;
                let hash = block.hash();
                let height = block.header.height;
                let already_seen = {
                    let mut seen_blocks = self.seen_blocks.write().await;
                    !seen_blocks.insert(hash)
                };
                if already_seen && self.chain.get_block(&hash).is_some() {
                    return;
                }
                let accepted = self.chain.on_received_block(block.clone());
                if accepted {
                    // Forward to other peers (gossip).
                    let peers: Vec<(String, mpsc::Sender<P2pMessage>)> = {
                        let connected = self.peers.read().await;
                        connected
                            .iter()
                            .filter(|(k, _)| k.as_str() != peer_key)
                            .map(|(k, v)| (k.clone(), v.tx.clone()))
                            .collect()
                    };
                    for (_, sender) in peers {
                        let _ = sender
                            .send(P2pMessage::Block(Box::new(block.clone())))
                            .await;
                    }
                } else {
                    // If parent was missing, request catch-up from our current height.
                    let (my_height, _) = self.chain.best_tip();
                    if height > my_height + 1 {
                        let _ = tx_out
                            .send(P2pMessage::GetBlocksFromHeight {
                                start_height: my_height + 1,
                                limit: 64,
                            })
                            .await;
                    }
                }
            }
            P2pMessage::BlockBatch(blocks) => {
                if blocks.is_empty() {
                    return;
                }
                let count = blocks.len();
                let mut last_height = 0u64;
                for block in blocks {
                    last_height = block.header.height;
                    let hash = block.hash();
                    {
                        let mut seen_blocks = self.seen_blocks.write().await;
                        seen_blocks.insert(hash);
                    }
                    let _ = self.chain.on_received_block(block);
                }
                if count == 64 {
                    let _ = tx_out
                        .send(P2pMessage::GetBlocksFromHeight {
                            start_height: last_height + 1,
                            limit: 64,
                        })
                        .await;
                }
            }
            P2pMessage::Tx(tx) => {
                let tx = *tx;
                let txid = tx.txid();
                let is_new = {
                    let mut seen_txs = self.seen_txs.write().await;
                    seen_txs.insert(txid)
                };
                if !is_new {
                    return;
                }
                if self.chain.on_received_tx(tx.clone()) {
                    let peers: Vec<mpsc::Sender<P2pMessage>> = {
                        let connected = self.peers.read().await;
                        connected
                            .iter()
                            .filter(|(k, _)| k.as_str() != peer_key)
                            .map(|(_, v)| v.tx.clone())
                            .collect()
                    };
                    for sender in peers {
                        let _ = sender.send(P2pMessage::Tx(Box::new(tx.clone()))).await;
                    }
                }
            }
        }
    }
}

async fn write_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    msg: &P2pMessage,
) -> Result<(), NetworkError> {
    let payload = bincode::serialize(msg)?;
    if payload.len() > MAX_FRAME_LEN {
        return Err(NetworkError::FrameTooLarge(payload.len()));
    }
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<P2pMessage, NetworkError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(NetworkError::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(bincode::deserialize(&buf)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tib_crypto::Hash256;

    struct EmptyChain;

    impl ChainService for EmptyChain {
        fn best_tip(&self) -> (u64, Hash256) {
            (0, Hash256::ZERO)
        }

        fn get_block(&self, _: &Hash256) -> Option<Block> {
            None
        }

        fn get_blocks_from_height(&self, _: u64, _: u32) -> Vec<Block> {
            Vec::new()
        }

        fn on_received_block(&self, _: Block) -> bool {
            false
        }

        fn on_received_tx(&self, _: Transaction) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn max_peer_limit_rejects_additional_connections() {
        let chain: Arc<dyn ChainService> = Arc::new(EmptyChain);
        let first =
            P2pNode::new_with_max_peers(Network::Regtest, "127.0.0.1:0".into(), chain.clone(), 1);
        let first_addr = first
            .start_listener("127.0.0.1:0")
            .await
            .expect("first listener");
        let second = P2pNode::new(Network::Regtest, "127.0.0.1:0".into(), chain.clone());
        second
            .start_listener("127.0.0.1:0")
            .await
            .expect("second listener");
        second
            .connect_peer(first_addr.to_string())
            .await
            .expect("first peer connection request");

        tokio::time::timeout(Duration::from_secs(2), async {
            while first.connected_peers().await.len() != 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("first peer should connect");

        let third = P2pNode::new(Network::Regtest, "127.0.0.1:0".into(), chain);
        third
            .start_listener("127.0.0.1:0")
            .await
            .expect("third listener");
        third
            .connect_peer(first_addr.to_string())
            .await
            .expect("second peer connection request");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(first.connected_peers().await.len(), 1);
    }

    #[test]
    fn repeated_message_floods_reach_ban_score() {
        let start = Instant::now();
        let mut rate = PeerRate::new(start);
        for _ in 0..PEER_RATE_LIMIT {
            assert!(matches!(rate.allow_message(start), RateDecision::Allow));
        }
        assert!(matches!(rate.allow_message(start), RateDecision::Limit));
        assert_eq!(rate.ban_score, 1);

        let second_window = start + PEER_RATE_WINDOW;
        for _ in 0..=PEER_RATE_LIMIT {
            let decision = rate.allow_message(second_window);
            if matches!(decision, RateDecision::Ban) {
                panic!("peer was banned too early");
            }
        }
        assert_eq!(rate.ban_score, 2);

        let third_window = second_window + PEER_RATE_WINDOW;
        for _ in 0..PEER_RATE_LIMIT {
            assert!(matches!(
                rate.allow_message(third_window),
                RateDecision::Allow
            ));
        }
        assert!(matches!(
            rate.allow_message(third_window),
            RateDecision::Ban
        ));
        assert!(rate.banned());
    }

    #[test]
    fn rate_limit_key_groups_socket_ports_by_peer_ip() {
        assert_eq!(peer_rate_key("192.0.2.1:1000"), "192.0.2.1");
        assert_eq!(peer_rate_key("192.0.2.1:2000"), "192.0.2.1");
        assert_eq!(peer_rate_key("peer.example:9000"), "peer.example:9000");
    }
}
