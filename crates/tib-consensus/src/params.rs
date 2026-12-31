use serde::{Deserialize, Serialize};
use tib_primitives::{Network, COIN, U256};

/// Consensus rules and fair-launch monetary schedule for TIBCOIN.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusParams {
    pub network: Network,
    /// Target block interval in seconds.
    pub target_block_time_secs: u64,
    /// LWMA lookback window (in blocks) for per-block difficulty retargeting.
    pub lwma_window: usize,
    /// Maximum allowed target (minimum difficulty floor).
    pub max_target: U256,
    /// Initial block reward (0 premine, 0 founder share).
    pub initial_block_subsidy: u64,
    /// Number of blocks per halving epoch.
    pub halving_interval: u64,
    /// Confirmations required before a coinbase output can be spent.
    pub coinbase_maturity: u64,
    /// Maximum allowed block weight (core*4 + witness*1).
    /// Sized generously for post-quantum ML-DSA-65 witnesses (~3.3 KB sig + ~1.95 KB pk).
    pub max_block_weight: usize,
    /// Maximum future timestamp drift allowed relative to local wall clock (seconds).
    pub max_future_drift_secs: u64,
    /// Block height at which Hybrid Quantus AuxPoW activates.
    ///
    /// Regtest enables it immediately at height 1. Testnet and Mainnet remain
    /// disabled until their respective activation heights are configured.
    /// Changing this field is a consensus/configuration change and requires
    /// coordinating all node operators before it is used on a live network.
    pub auxpow_activation_height: Option<u64>,
    /// Height at which V2 shielded transactions become valid. `None` disables
    /// shielded transactions on that network.
    pub shielded_activation_height: Option<u64>,
}

impl ConsensusParams {
    pub fn for_network(network: Network) -> Self {
        match network {
            Network::Mainnet => Self {
                network,
                target_block_time_secs: 60,
                lwma_window: 60,
                max_target: U256::target_with_leading_zero_bits(16),
                initial_block_subsidy: 50 * COIN,
                halving_interval: 210_000,
                coinbase_maturity: 100,
                max_block_weight: 8_000_000,
                max_future_drift_secs: 2 * 60 * 60,
                auxpow_activation_height: None,
                shielded_activation_height: None,
            },
            Network::Testnet => Self {
                network,
                target_block_time_secs: 15,
                lwma_window: 30,
                max_target: U256::target_with_leading_zero_bits(10),
                initial_block_subsidy: 50 * COIN,
                halving_interval: 210_000,
                coinbase_maturity: 10,
                max_block_weight: 8_000_000,
                max_future_drift_secs: 2 * 60 * 60,
                auxpow_activation_height: None,
                shielded_activation_height: None,
            },
            Network::Regtest => Self {
                network,
                target_block_time_secs: 2,
                lwma_window: 10,
                max_target: U256::target_with_leading_zero_bits(4),
                initial_block_subsidy: 50 * COIN,
                halving_interval: 150,
                coinbase_maturity: 2,
                max_block_weight: 8_000_000,
                max_future_drift_secs: 2 * 60 * 60,
                auxpow_activation_height: Some(1),
                shielded_activation_height: Some(1),
            },
        }
    }

    /// Deterministic halving emission schedule.
    /// Height 0 (Genesis) always has subsidy 0 (zero premine).
    pub fn block_subsidy(&self, height: u64) -> u64 {
        if height == 0 {
            return 0;
        }
        let halvings = (height - 1) / self.halving_interval;
        if halvings >= 64 {
            return 0;
        }
        self.initial_block_subsidy >> halvings
    }

    /// Maximum total scheduled coin supply, used to bound signed shielded balances.
    pub fn max_money_supply(&self) -> u64 {
        let mut total = 0u64;
        let mut subsidy = self.initial_block_subsidy;
        while subsidy > 0 {
            total = total.saturating_add(subsidy.saturating_mul(self.halving_interval));
            subsidy >>= 1;
        }
        total
    }
}
