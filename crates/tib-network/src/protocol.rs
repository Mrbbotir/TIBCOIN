use serde::{Deserialize, Serialize};
use tib_crypto::Hash256;
use tib_primitives::{Block, Transaction};

pub const PROTOCOL_VERSION: u32 = 1;
/// Hard cap on a single P2P frame (16 MiB) to prevent OOM DoS attacks.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Wire messages exchanged between TIBCOIN P2P nodes over length-prefixed TCP frames.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2pMessage {
    /// Initial handshake authenticating network isolation and advertising tip height.
    Hello {
        magic: [u8; 4],
        chain_id: u32,
        protocol_version: u32,
        listen_addr: String,
        best_height: u64,
        best_hash: Hash256,
    },
    /// Request list of known peer addresses.
    GetPeers,
    /// Response carrying known peer listen addresses.
    Peers(Vec<String>),
    /// Announce a newly mined/validated block hash and height.
    InvBlock {
        hash: Hash256,
        height: u64,
    },
    /// Request a full block by hash.
    GetBlock(Hash256),
    /// Request blocks sequentially starting from `start_height` up to `limit` (IBD sync).
    GetBlocksFromHeight {
        start_height: u64,
        limit: u32,
    },
    /// Deliver a full block.
    Block(Box<Block>),
    /// Deliver a batch of sequential blocks (response to `GetBlocksFromHeight`).
    BlockBatch(Vec<Block>),
    /// Announce/gossip a validated transaction.
    Tx(Box<Transaction>),
    /// Liveness check.
    Ping(u64),
    Pong(u64),
}
