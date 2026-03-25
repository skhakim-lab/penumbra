//! Yield-Bearing Stablecoin — Protocol-Native Settlement Asset
//!
//! Instead of relying on USDC/USDT, this module implements a
//! stablecoin backed by RWA assets on the ISLA chain itself.
//!
//! # How It Works
//! 1. Users deposit collateral (RWA tokens, USDC, ISLA)
//! 2. They receive iUSD (ISLA USD) at the current collateral ratio
//! 3. The collateral earns yield from underlying RWA assets
//! 4. Yield is distributed to iUSD holders automatically
//! 5. Users can redeem iUSD for the underlying collateral at any time
//!
//! # Collateral Types
//! - RWA tokens (treasury bills, real estate → safest, lowest yield)
//! - USDC (bridged stablecoin → 1:1 backing)
//! - ISLA (native token → highest yield, highest risk, over-collateralized)
//!
//! # Over-Collateralization
//! - USDC collateral: 100% (1:1 backing)
//! - RWA collateral: 110% (10% buffer for NAV fluctuation)
//! - ISLA collateral: 150% (50% buffer for price volatility)

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::amount;

/// The iUSD stablecoin state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StablecoinState {
    /// Total iUSD in circulation.
    #[serde(with = "amount")]
    pub total_supply: u128,
    /// Total collateral locked, by denomination.
    pub collateral: HashMap<String, CollateralPool>,
    /// Current collateralization ratio (100 = 100%).
    pub collateral_ratio_pct: u32,
    /// Accumulated yield not yet distributed.
    #[serde(with = "amount")]
    pub pending_yield: u128,
    /// Total yield distributed to date.
    #[serde(with = "amount")]
    pub total_yield_distributed: u128,
    /// Last yield distribution timestamp.
    pub last_yield_at: i64,
    /// Whether minting is paused (emergency).
    pub mint_paused: bool,
}

/// A collateral pool for one denomination.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollateralPool {
    /// Denomination accepted as collateral.
    pub denom: String,
    /// Collateral type.
    pub collateral_type: CollateralType,
    /// Total amount locked.
    #[serde(with = "amount")]
    pub total_locked: u128,
    /// Required collateralization ratio (150 = 150%).
    pub required_ratio_pct: u32,
    /// Annual yield rate in basis points.
    pub yield_rate_bps: u32,
    /// Whether this collateral type is accepted.
    pub active: bool,
}

/// Types of collateral.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollateralType {
    /// Stablecoin (USDC, USDT) — 1:1 backing.
    Stablecoin,
    /// Real-world asset tokens — 110% collateralization.
    Rwa,
    /// Native ISLA tokens — 150% collateralization.
    Native,
}

/// Mint iUSD by depositing collateral.
///
/// Returns the amount of iUSD minted.
pub fn calculate_mint_amount(
    collateral_amount: u128,
    collateral_type: CollateralType,
    collateral_price_usd: u128, // Price per unit in USD micro-cents
) -> u128 {
    let collateral_value = collateral_amount * collateral_price_usd;

    let ratio = match collateral_type {
        CollateralType::Stablecoin => 100,
        CollateralType::Rwa => 110,
        CollateralType::Native => 150,
    };

    // iUSD minted = collateral_value * 100 / required_ratio
    collateral_value * 100 / ratio
}

/// Calculate the yield for a given period.
pub fn calculate_yield(
    total_supply: u128,
    annual_rate_bps: u32,
    period_secs: u64,
) -> u128 {
    if total_supply == 0 || annual_rate_bps == 0 || period_secs == 0 {
        return 0;
    }

    let annual_rate = annual_rate_bps as f64 / 10_000.0;
    let period_fraction = period_secs as f64 / (365.25 * 86400.0);
    let yield_amount = total_supply as f64 * annual_rate * period_fraction;

    yield_amount as u128
}

/// Calculate redemption amount (iUSD → collateral).
pub fn calculate_redemption(
    iusd_amount: u128,
    collateral_type: CollateralType,
    collateral_price_usd: u128,
) -> u128 {
    if collateral_price_usd == 0 {
        return 0;
    }
    iusd_amount / collateral_price_usd
}

/// Check if a collateral position is healthy (above liquidation threshold).
///
/// Returns (is_healthy, current_ratio_pct).
/// A position is unhealthy if current_ratio < required_ratio * 0.9 (90% of requirement).
pub fn check_collateral_health(
    collateral_amount: u128,
    collateral_price_usd: u128,
    iusd_minted: u128,
    collateral_type: CollateralType,
) -> (bool, u32) {
    if iusd_minted == 0 {
        return (true, u32::MAX);
    }

    let collateral_value = collateral_amount * collateral_price_usd;
    let current_ratio_pct = if iusd_minted > 0 {
        ((collateral_value as f64 / iusd_minted as f64) * 100.0) as u32
    } else {
        u32::MAX
    };

    let required = match collateral_type {
        CollateralType::Stablecoin => 100,
        CollateralType::Rwa => 110,
        CollateralType::Native => 150,
    };

    // Liquidation threshold: 90% of required ratio
    let liquidation_threshold = required * 90 / 100;
    let is_healthy = current_ratio_pct >= liquidation_threshold;

    (is_healthy, current_ratio_pct)
}

/// Calculate liquidation penalty and collateral to seize.
///
/// When a position is unhealthy, a liquidator can repay the iUSD debt
/// and receive the collateral at a discount (liquidation bonus).
pub fn calculate_liquidation(
    iusd_debt: u128,
    collateral_amount: u128,
    collateral_price_usd: u128,
    liquidation_bonus_bps: u32, // e.g., 500 = 5% bonus
) -> (u128, u128) {
    // Liquidator pays: iusd_debt
    // Liquidator receives: collateral worth (iusd_debt * (1 + bonus))
    let bonus_multiplier = 10_000 + liquidation_bonus_bps as u128;
    let collateral_value_to_seize = iusd_debt * bonus_multiplier / 10_000;

    let collateral_to_seize = if collateral_price_usd > 0 {
        (collateral_value_to_seize / collateral_price_usd).min(collateral_amount)
    } else {
        0
    };

    (iusd_debt, collateral_to_seize)
}

impl Default for StablecoinState {
    fn default() -> Self {
        let mut collateral = HashMap::new();
        collateral.insert("uusdc".to_string(), CollateralPool {
            denom: "uusdc".to_string(),
            collateral_type: CollateralType::Stablecoin,
            total_locked: 0,
            required_ratio_pct: 100,
            yield_rate_bps: 0, // USDC itself doesn't yield
            active: true,
        });
        collateral.insert("uisla".to_string(), CollateralPool {
            denom: "uisla".to_string(),
            collateral_type: CollateralType::Native,
            total_locked: 0,
            required_ratio_pct: 150,
            yield_rate_bps: 300, // 3% APY from staking
            active: true,
        });

        Self {
            total_supply: 0,
            collateral,
            collateral_ratio_pct: 0,
            pending_yield: 0,
            total_yield_distributed: 0,
            last_yield_at: 0,
            mint_paused: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_usdc_1_to_1() {
        // 1M USDC at $1 each = 1M iUSD
        let minted = calculate_mint_amount(1_000_000, CollateralType::Stablecoin, 1);
        assert_eq!(minted, 1_000_000);
    }

    #[test]
    fn mint_native_overcollateralized() {
        // 150 ISLA at $1 each → 100 iUSD (150% collateral ratio)
        let minted = calculate_mint_amount(150, CollateralType::Native, 1);
        assert_eq!(minted, 100);
    }

    #[test]
    fn mint_rwa_overcollateralized() {
        // 110 RWA at $1 each → 100 iUSD (110% collateral ratio)
        let minted = calculate_mint_amount(110, CollateralType::Rwa, 1);
        assert_eq!(minted, 100);
    }

    #[test]
    fn yield_calculation() {
        // 1M iUSD, 5% APY, 30 days
        let y = calculate_yield(1_000_000_000_000, 500, 86400 * 30);
        // Expected: 1M * 0.05 * (30/365.25) ≈ 4,109
        assert!(y > 4_000_000_000 && y < 4_200_000_000);
    }

    #[test]
    fn zero_yield_for_zero_supply() {
        assert_eq!(calculate_yield(0, 500, 86400), 0);
    }

    #[test]
    fn default_state() {
        let state = StablecoinState::default();
        assert_eq!(state.total_supply, 0);
        assert!(state.collateral.contains_key("uusdc"));
        assert!(state.collateral.contains_key("uisla"));
    }
}
