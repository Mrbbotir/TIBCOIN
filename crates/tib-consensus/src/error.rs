use thiserror::Error;
use tib_crypto::Hash256;
use tib_primitives::OutPoint;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("unsupported block version: {0}")]
    UnsupportedVersion(u32),

    #[error("chain id mismatch: expected {expected:#x}, got {actual:#x}")]
    ChainIdMismatch { expected: u32, actual: u32 },

    #[error("invalid parent hash or block height sequence")]
    InvalidParentLink,

    #[error("timestamp {timestamp} is not strictly greater than median time past {mtp}")]
    TimestampTooOld { timestamp: u64, mtp: u64 },

    #[error("timestamp {timestamp} exceeds max future drift {max_allowed}")]
    TimestampTooFarInFuture { timestamp: u64, max_allowed: u64 },

    #[error("block target mismatch: expected {expected}, got {actual}")]
    InvalidTarget { expected: String, actual: String },

    #[error("invalid proof-of-work")]
    InvalidPow,

    #[error("AuxPoW is not yet activated at height {0}")]
    AuxPowNotActive(u64),

    #[error("invalid AuxPoW proof: {0}")]
    InvalidAuxPow(String),

    #[error("block contains no transactions")]
    EmptyBlock,

    #[error("block weight {actual} exceeds max block weight {max}")]
    BlockTooHeavy { actual: usize, max: usize },

    #[error("transaction merkle root mismatch")]
    InvalidMerkleRoot,

    #[error("first transaction must be coinbase and no other transaction may be coinbase")]
    InvalidCoinbasePosition,

    #[error("coinbase reward {actual} exceeds allowed subsidy+fees {max_allowed}")]
    ExcessiveCoinbaseReward { actual: u64, max_allowed: u64 },

    #[error("coinbase data length invalid")]
    InvalidCoinbaseData,

    #[error("unsupported transaction version or unexpected shielded bundle in MVP")]
    UnsupportedTxFeature,

    #[error("V2 shielded transactions are not active at height {0}")]
    ShieldedNotActive(u64),

    #[error("V2 shielded transaction requires a shielded bundle")]
    MissingShieldedBundle,

    #[error("shielded bundle has no commitments or nullifiers")]
    EmptyShieldedBundle,

    #[error("duplicate shielded nullifier: {0}")]
    DuplicateNullifier(Hash256),

    #[error("shielded value balance exceeds the monetary supply bound")]
    ShieldedValueBalanceOutOfRange,

    #[error("shielded proof verifier is not configured")]
    MissingStarkVerifier,

    #[error("STARK proof verification failed: {0}")]
    InvalidStarkProof(String),

    #[error("shielded state root mismatch")]
    InvalidShieldedStateRoot,

    #[error("shielded state is unavailable: {0}")]
    ShieldedStateUnavailable(String),

    #[error("transaction has empty inputs or outputs")]
    EmptyTxInputsOrOutputs,

    #[error("duplicate input outpoint: {0:?}")]
    DuplicateInput(OutPoint),

    #[error("referenced UTXO not found: {0:?}")]
    MissingUtxo(OutPoint),

    #[error("coinbase output at height {utxo_height} not yet mature at height {spending_height}")]
    ImmatureCoinbase {
        utxo_height: u64,
        spending_height: u64,
    },

    #[error("witness count does not match input count")]
    WitnessCountMismatch,

    #[error("public key hash does not match UTXO recipient")]
    PubKeyHashMismatch,

    #[error("invalid ML-DSA-65 signature on input {0}")]
    InvalidSignature(usize),

    #[error("arithmetic overflow in transaction values")]
    ValueOverflow,

    #[error("transaction outputs ({outputs}) exceed inputs ({inputs})")]
    InsufficientFunds { inputs: u64, outputs: u64 },
}
