use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Independent TIBCOIN network environments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
}

impl Network {
    /// Unique 4-byte P2P wire magic to isolate TIBCOIN from any other network.
    pub const fn magic_bytes(self) -> [u8; 4] {
        match self {
            Network::Mainnet => *b"TIB1",
            Network::Testnet => *b"TIBT",
            Network::Regtest => *b"TIBR",
        }
    }

    /// Canonical Chain ID used in AuxPoW slot assignment and replay protection.
    pub const fn chain_id(self) -> u32 {
        match self {
            Network::Mainnet => 0x5449_4201, // "TIB"
            Network::Testnet => 0x5449_4202,
            Network::Regtest => 0x5449_4203,
        }
    }

    /// Bech32m human-readable address prefix.
    pub const fn address_hrp(self) -> &'static str {
        match self {
            Network::Mainnet => "tib",
            Network::Testnet => "ttib",
            Network::Regtest => "rtib",
        }
    }

    /// Default P2P listening port.
    pub const fn default_p2p_port(self) -> u16 {
        match self {
            Network::Mainnet => 9333,
            Network::Testnet => 19333,
            Network::Regtest => 29333,
        }
    }

    /// Default JSON-RPC listening port.
    pub const fn default_rpc_port(self) -> u16 {
        match self {
            Network::Mainnet => 9332,
            Network::Testnet => 19332,
            Network::Regtest => 29332,
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Network::Mainnet => f.write_str("mainnet"),
            Network::Testnet => f.write_str("testnet"),
            Network::Regtest => f.write_str("regtest"),
        }
    }
}

impl FromStr for Network {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "mainnet" | "main" => Ok(Network::Mainnet),
            "testnet" | "test" => Ok(Network::Testnet),
            "regtest" | "devnet" | "reg" => Ok(Network::Regtest),
            other => Err(format!("unknown network: {other}")),
        }
    }
}
