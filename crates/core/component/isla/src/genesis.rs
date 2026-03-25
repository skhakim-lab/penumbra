//! ISLA Genesis Configuration
//!
//! Defines the initial state of the ISLA blockchain at genesis.
//! This includes funded accounts, token classes, exchange markets,
//! and chain parameters.

use serde::{Deserialize, Serialize};

use crate::amount;
use crate::types::*;

/// Complete ISLA genesis state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IslaGenesis {
    /// Chain parameters.
    pub params: IslaParams,
    /// Native token classes to register at genesis.
    pub token_classes: Vec<GenesisTokenClass>,
    /// Pre-funded accounts.
    pub allocations: Vec<GenesisAllocation>,
    /// Initial exchange markets.
    pub markets: Vec<GenesisMarket>,
    /// OFAC/sanctions initial entries.
    pub sanctions_list: Vec<String>,
    /// Insurance pool initial contribution rate (basis points of tx fees).
    pub insurance_contribution_bps: u32,
    /// Staking reward rate per block.
    pub staking_reward_per_block: u128,
    /// Chain version (for upgrade detection).
    pub chain_version: u32,
}

impl Default for IslaGenesis {
    fn default() -> Self {
        Self {
            params: IslaParams::default(),
            token_classes: vec![
                GenesisTokenClass {
                    id: "uisla".into(),
                    name: "ISLA".into(),
                    symbol: "ISLA".into(),
                    decimals: 6,
                    total_supply: 1_000_000_000_000_000,   // 1B ISLA
                    max_supply: 10_000_000_000_000_000,     // 10B ISLA max
                    issuer: "isla1governance".into(),
                    mintable: true,
                    burnable: true,
                },
                GenesisTokenClass {
                    id: "uusdc".into(),
                    name: "USD Coin".into(),
                    symbol: "USDC".into(),
                    decimals: 6,
                    total_supply: 100_000_000_000_000,     // 100M USDC (bridged)
                    max_supply: 0,                          // Unlimited (minted by bridge)
                    issuer: "isla1bridge".into(),
                    mintable: true,
                    burnable: true,
                },
            ],
            allocations: vec![
                GenesisAllocation {
                    address: "isla1governance".into(),
                    balances: vec![
                        ("uisla".into(), 500_000_000_000_000),   // 500M ISLA
                        ("uusdc".into(), 50_000_000_000_000),    // 50M USDC
                    ],
                    kyc_level: KycLevel::Institutional,
                },
                GenesisAllocation {
                    address: "isla1treasury".into(),
                    balances: vec![
                        ("uisla".into(), 300_000_000_000_000),   // 300M ISLA
                    ],
                    kyc_level: KycLevel::Institutional,
                },
                GenesisAllocation {
                    address: "isla1community".into(),
                    balances: vec![
                        ("uisla".into(), 200_000_000_000_000),   // 200M ISLA
                    ],
                    kyc_level: KycLevel::Institutional,
                },
                GenesisAllocation {
                    address: "isla1bridge".into(),
                    balances: vec![
                        ("uusdc".into(), 50_000_000_000_000),    // 50M USDC
                    ],
                    kyc_level: KycLevel::Institutional,
                },
            ],
            markets: vec![
                GenesisMarket {
                    id: "uisla/uusdc".into(),
                    base_denom: "uisla".into(),
                    quote_denom: "uusdc".into(),
                    min_order_size: 1_000_000,  // 1 ISLA minimum
                    tick_size: 1,
                    lot_size: 1_000_000,
                    maker_fee_bps: 10,          // 0.10%
                    taker_fee_bps: 25,          // 0.25%
                },
            ],
            sanctions_list: vec![],
            insurance_contribution_bps: 500, // 5% of tx fees go to insurance pool
            staking_reward_per_block: 1_000_000, // 1 ISLA per block
            chain_version: 1,
        }
    }
}

/// A token class defined at genesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisTokenClass {
    pub id: String,
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    #[serde(with = "amount")]
    pub total_supply: u128,
    #[serde(with = "amount")]
    pub max_supply: u128,
    pub issuer: String,
    pub mintable: bool,
    pub burnable: bool,
}

/// An account allocation at genesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisAllocation {
    pub address: String,
    pub balances: Vec<(String, u128)>,
    pub kyc_level: KycLevel,
}

/// An exchange market defined at genesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisMarket {
    pub id: String,
    pub base_denom: String,
    pub quote_denom: String,
    #[serde(with = "amount")]
    pub min_order_size: u128,
    #[serde(with = "amount")]
    pub tick_size: u128,
    #[serde(with = "amount")]
    pub lot_size: u128,
    pub maker_fee_bps: u32,
    pub taker_fee_bps: u32,
}

/// Generate the default genesis JSON for isla-testnet.
pub fn generate_genesis_json() -> String {
    let genesis = IslaGenesis::default();
    serde_json::to_string_pretty(&genesis).unwrap_or_else(|e| format!("{{\"error\": \"{}\"}}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_genesis_is_valid() {
        let genesis = IslaGenesis::default();

        // Must have at least ISLA and USDC tokens
        assert!(genesis.token_classes.iter().any(|t| t.symbol == "ISLA"));
        assert!(genesis.token_classes.iter().any(|t| t.symbol == "USDC"));

        // Must have governance allocation
        assert!(genesis.allocations.iter().any(|a| a.address == "isla1governance"));

        // Total ISLA supply must equal allocations
        let total_supply = genesis.token_classes.iter()
            .find(|t| t.id == "uisla").unwrap().total_supply;
        let total_allocated: u128 = genesis.allocations.iter()
            .flat_map(|a| a.balances.iter())
            .filter(|(denom, _)| denom == "uisla")
            .map(|(_, amount)| amount)
            .sum();
        assert_eq!(total_supply, total_allocated, "ISLA supply must equal allocations");
    }

    #[test]
    fn genesis_serializes_to_json() {
        let json = generate_genesis_json();
        assert!(json.contains("uisla"));
        assert!(json.contains("ISLA"));
        assert!(json.contains("isla1governance"));

        // Must roundtrip
        let parsed: IslaGenesis = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.token_classes.len(), 2);
    }

    #[test]
    fn genesis_markets_valid() {
        let genesis = IslaGenesis::default();
        for market in &genesis.markets {
            assert_ne!(market.base_denom, market.quote_denom);
            assert!(market.tick_size > 0);
            assert!(market.lot_size > 0);
        }
    }
}
