//! TIBCOIN Full Node library exposing `NodeEngine` and the JSON-RPC 2.0 server/client.

pub mod engine;
pub mod rpc;

pub use engine::{NodeEngine, NodeError};
pub use rpc::{rpc_call, start_rpc_server, BalanceInfo, BlockchainInfo, UtxoItem};
