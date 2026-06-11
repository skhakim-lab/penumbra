//! ISLA Dynamic Fee Engine
//!
//! Implements EIP-1559-inspired adaptive gas pricing for Penumbra's
//! 4-dimensional gas model (block_space, compact_block_space, verification, execution).
//!
//! Each gas dimension has its own base fee that adjusts independently
//! based on utilization of that resource.
//!
//! Key features:
//! - Independent 4-dimensional EIP-1559 pricing
//! - Islamic fee discounts (Zakat, Waqf, Qard Hasan, charity)
//! - Fee burn mechanism (base fees burned, tips to validators)
//! - Priority-based fee estimation (low/medium/high/urgent)

use serde::{Deserialize, Serialize};

/// Dynamic gas prices that adjust each block based on utilization.
///
/// For EACH of the 4 gas dimensions independently:
/// `next_base = current * (1 + (used - target) / target / elasticity)`
/// clamped to `[min_base, max_base]`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicGasPrices {
    // Current base fees per dimension
    pub block_space_base: u64,
    pub compact_block_base: u64,
    pub verification_base: u64,
    pub execution_base: u64,

    // Target utilization (gas units per block, 50% of limit)
    pub block_space_target: u64,
    pub compact_block_target: u64,
    pub verification_target: u64,
    pub execution_target: u64,

    // Floor (minimum base fees)
    pub min_block_space_base: u64,
    pub min_compact_block_base: u64,
    pub min_verification_base: u64,
    pub min_execution_base: u64,

    // Ceiling (maximum base fees)
    pub max_block_space_base: u64,
    pub max_compact_block_base: u64,
    pub max_verification_base: u64,
    pub max_execution_base: u64,

    // Elasticity multiplier denominator (8 → 12.5% max change/block)
    pub elasticity_denominator: u64,

    // Last block's actual usage
    pub last_block_space_used: u64,
    pub last_compact_block_used: u64,
    pub last_verification_used: u64,
    pub last_execution_used: u64,
}

/// Gas usage collected during a single block
#[derive(Debug, Clone, Default)]
pub struct BlockGasUsage {
    pub block_space: u64,
    pub compact_block_space: u64,
    pub verification: u64,
    pub execution: u64,
    pub transaction_count: u32,
    pub isla_transaction_count: u32,
}

/// Fee estimate for a given priority level
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeEstimate {
    pub priority: String,
    pub base_fee_total: u64,
    pub priority_tip: u64,
    pub total_estimated_fee: u64,
    pub confidence_pct: f64,
}

/// Fee burn record — base fees are burned (deflationary)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeBurnRecord {
    pub block_height: u64,
    pub total_base_burned: u64,
    pub total_tips_to_validators: u64,
    pub burned_by_dimension: [u64; 4],
}

/// Islamic fee discount
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IslamicFeeDiscount {
    pub discount_type: String,
    pub discount_bps: u32, // basis points (5000 = 50%)
    pub eligible_actions: Vec<String>,
}

// ── Default configuration ──

/// Create mainnet-default dynamic gas prices
pub fn default_dynamic_prices() -> DynamicGasPrices {
    DynamicGasPrices {
        // Starting base fees (denominated in micro-staking-token per gas unit × 1000)
        block_space_base: 10,
        compact_block_base: 10,
        verification_base: 10,
        execution_base: 10,

        // Targets: 50% of block gas limit per dimension
        block_space_target: 500_000,
        compact_block_target: 100_000,
        verification_target: 200_000,
        execution_target: 1_000_000,

        // Floors
        min_block_space_base: 1,
        min_compact_block_base: 1,
        min_verification_base: 1,
        min_execution_base: 1,

        // Ceilings (prevent fee spirals)
        max_block_space_base: 100_000,
        max_compact_block_base: 100_000,
        max_verification_base: 100_000,
        max_execution_base: 100_000,

        // 12.5% max adjustment per block (EIP-1559 default)
        elasticity_denominator: 8,

        // No usage yet
        last_block_space_used: 0,
        last_compact_block_used: 0,
        last_verification_used: 0,
        last_execution_used: 0,
    }
}

// ── Core EIP-1559 computation ──

/// Adjust a single dimension's base fee using EIP-1559 formula.
///
/// If `gas_used > gas_target`: fee increases (demand exceeds supply)
/// If `gas_used < gas_target`: fee decreases (surplus capacity)
/// If `gas_used == gas_target`: fee unchanged (equilibrium)
///
/// Uses u128 intermediate arithmetic to prevent overflow.
fn adjust_base_fee(
    current_base: u64,
    gas_used: u64,
    gas_target: u64,
    min_base: u64,
    max_base: u64,
    elasticity_denominator: u64,
) -> u64 {
    if gas_target == 0 {
        return current_base;
    }

    let current = current_base as u128;
    let used = gas_used as u128;
    let target = gas_target as u128;
    let elasticity = elasticity_denominator as u128;

    let next = if used > target {
        // Fee increases: base * (1 + (used - target) / target / elasticity)
        let delta = used - target;
        let adjustment = current * delta / target / elasticity;
        // Ensure at least +1 increase when block is over target
        let adjustment = if adjustment == 0 { 1 } else { adjustment };
        current + adjustment
    } else if used < target {
        // Fee decreases: base * (1 - (target - used) / target / elasticity)
        let delta = target - used;
        let adjustment = current * delta / target / elasticity;
        // Ensure at least -1 decrease when block is under target
        let adjustment = if adjustment == 0 { 1 } else { adjustment };
        current.saturating_sub(adjustment)
    } else {
        // Exactly at target — no change
        current
    };

    // Clamp to [min, max]
    let next = next.max(min_base as u128).min(max_base as u128);
    next as u64
}

/// Calculate next block's base fees for all 4 dimensions.
pub fn calculate_next_base_fees(
    current: &DynamicGasPrices,
    usage: &BlockGasUsage,
) -> DynamicGasPrices {
    let mut next = current.clone();

    next.block_space_base = adjust_base_fee(
        current.block_space_base,
        usage.block_space,
        current.block_space_target,
        current.min_block_space_base,
        current.max_block_space_base,
        current.elasticity_denominator,
    );

    next.compact_block_base = adjust_base_fee(
        current.compact_block_base,
        usage.compact_block_space,
        current.compact_block_target,
        current.min_compact_block_base,
        current.max_compact_block_base,
        current.elasticity_denominator,
    );

    next.verification_base = adjust_base_fee(
        current.verification_base,
        usage.verification,
        current.verification_target,
        current.min_verification_base,
        current.max_verification_base,
        current.elasticity_denominator,
    );

    next.execution_base = adjust_base_fee(
        current.execution_base,
        usage.execution,
        current.execution_target,
        current.min_execution_base,
        current.max_execution_base,
        current.elasticity_denominator,
    );

    // Record last usage
    next.last_block_space_used = usage.block_space;
    next.last_compact_block_used = usage.compact_block_space;
    next.last_verification_used = usage.verification;
    next.last_execution_used = usage.execution;

    next
}

/// Calculate total base fee for a given gas vector
pub fn calculate_base_fee(prices: &DynamicGasPrices, gas: &super::Gas) -> u64 {
    (prices.block_space_base * gas.block_space) / 1_000
        + (prices.compact_block_base * gas.compact_block_space) / 1_000
        + (prices.verification_base * gas.verification) / 1_000
        + (prices.execution_base * gas.execution) / 1_000
}

// ── Fee estimation ──

/// Estimate fee for different priority levels
pub fn estimate_fees(
    current_prices: &DynamicGasPrices,
    gas: &super::Gas,
    priority: &str,
) -> FeeEstimate {
    let base = calculate_base_fee(current_prices, gas);

    let (tip_multiplier, confidence) = match priority {
        "low" => (0u64, 60.0),
        "medium" => (base / 10, 85.0),     // +10% tip
        "high" => (base / 4, 95.0),        // +25% tip
        "urgent" => (base / 2, 99.0),      // +50% tip
        _ => (base / 10, 85.0),
    };

    FeeEstimate {
        priority: priority.to_string(),
        base_fee_total: base,
        priority_tip: tip_multiplier,
        total_estimated_fee: base + tip_multiplier,
        confidence_pct: confidence,
    }
}

// ── Fee burn/tip split ──

/// Split fee into burned base and validator tip
pub fn calculate_fee_split(total_fee: u64, base_fee: u64) -> FeeBurnRecord {
    let burned = total_fee.min(base_fee);
    let tip = total_fee.saturating_sub(base_fee);

    FeeBurnRecord {
        block_height: 0, // caller sets this
        total_base_burned: burned,
        total_tips_to_validators: tip,
        burned_by_dimension: [burned / 4, burned / 4, burned / 4, burned - 3 * (burned / 4)],
    }
}

// ── Islamic fee discounts ──

/// Standard Islamic fee discounts
pub fn get_islamic_discounts() -> Vec<IslamicFeeDiscount> {
    vec![
        IslamicFeeDiscount {
            discount_type: "zakat".to_string(),
            discount_bps: 5000, // 50% off
            eligible_actions: vec![
                "pay_zakat".to_string(),
                "zakat_distribution".to_string(),
                "zakat_auto_deduction".to_string(),
            ],
        },
        IslamicFeeDiscount {
            discount_type: "waqf".to_string(),
            discount_bps: 5000, // 50% off
            eligible_actions: vec![
                "waqf_contribution".to_string(),
                "waqf_endowment".to_string(),
                "create_waqf".to_string(),
            ],
        },
        IslamicFeeDiscount {
            discount_type: "qard_hasan".to_string(),
            discount_bps: 10000, // 100% off (free)
            eligible_actions: vec![
                "qard_hasan_disburse".to_string(),
                "qard_hasan_repay".to_string(),
                "benevolent_loan".to_string(),
            ],
        },
        IslamicFeeDiscount {
            discount_type: "charity".to_string(),
            discount_bps: 2500, // 25% off
            eligible_actions: vec![
                "sadaqah".to_string(),
                "charity_donation".to_string(),
                "charity_round_up".to_string(),
            ],
        },
    ]
}

/// Apply Islamic discount to a fee
pub fn apply_islamic_discount(
    fee: u64,
    action_type: &str,
    discounts: &[IslamicFeeDiscount],
) -> u64 {
    for discount in discounts {
        if discount.eligible_actions.iter().any(|a| a == action_type) {
            let discount_amount = (fee as u128 * discount.discount_bps as u128 / 10000) as u64;
            return fee.saturating_sub(discount_amount);
        }
    }
    fee // No discount applicable
}

// ── Utilization helpers ──

/// Calculate utilization percentage for a dimension
pub fn utilization_pct(used: u64, target: u64) -> f64 {
    if target == 0 {
        return 0.0;
    }
    (used as f64 / target as f64) * 100.0
}

/// Check if any dimension is congested (> 80% of target × 2)
pub fn is_congested(usage: &BlockGasUsage, prices: &DynamicGasPrices) -> bool {
    let limit_factor = 160; // 80% of 2x target = 160% of target
    (usage.block_space * 100 > prices.block_space_target * limit_factor)
        || (usage.compact_block_space * 100 > prices.compact_block_target * limit_factor)
        || (usage.verification * 100 > prices.verification_target * limit_factor)
        || (usage.execution * 100 > prices.execution_target * limit_factor)
}

// ── Backward compatibility ──

/// Convert DynamicGasPrices to the existing GasPrices format
pub fn to_legacy_gas_prices(dynamic: &DynamicGasPrices) -> super::GasPrices {
    super::GasPrices {
        asset_id: penumbra_sdk_asset::STAKING_TOKEN_ASSET_ID.clone(),
        block_space_price: dynamic.block_space_base,
        compact_block_space_price: dynamic.compact_block_base,
        verification_price: dynamic.verification_base,
        execution_price: dynamic.execution_base,
    }
}

// ── Tests ──

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_prices_valid() {
        let prices = default_dynamic_prices();
        assert!(prices.block_space_base >= prices.min_block_space_base);
        assert!(prices.block_space_base <= prices.max_block_space_base);
        assert!(prices.elasticity_denominator > 0);
        assert!(prices.block_space_target > 0);
    }

    #[test]
    fn test_fee_increases_when_over_target() {
        let prices = default_dynamic_prices();
        let usage = BlockGasUsage {
            block_space: prices.block_space_target * 2, // 200% utilization
            compact_block_space: prices.compact_block_target,
            verification: prices.verification_target,
            execution: prices.execution_target,
            ..Default::default()
        };
        let next = calculate_next_base_fees(&prices, &usage);
        assert!(
            next.block_space_base > prices.block_space_base,
            "Block space fee should increase when over target"
        );
        // Other dimensions at target — should stay same
        assert_eq!(next.verification_base, prices.verification_base);
    }

    #[test]
    fn test_fee_decreases_when_under_target() {
        let mut prices = default_dynamic_prices();
        prices.block_space_base = 100; // Start higher so decrease is visible
        let usage = BlockGasUsage {
            block_space: 0, // Empty block
            ..Default::default()
        };
        let next = calculate_next_base_fees(&prices, &usage);
        assert!(
            next.block_space_base < prices.block_space_base,
            "Fee should decrease when block is empty"
        );
    }

    #[test]
    fn test_fee_stays_at_equilibrium() {
        let prices = default_dynamic_prices();
        let usage = BlockGasUsage {
            block_space: prices.block_space_target,
            compact_block_space: prices.compact_block_target,
            verification: prices.verification_target,
            execution: prices.execution_target,
            ..Default::default()
        };
        let next = calculate_next_base_fees(&prices, &usage);
        assert_eq!(next.block_space_base, prices.block_space_base);
    }

    #[test]
    fn test_fee_never_below_minimum() {
        let mut prices = default_dynamic_prices();
        prices.block_space_base = 1; // At minimum
        let usage = BlockGasUsage::default(); // Empty block
        let next = calculate_next_base_fees(&prices, &usage);
        assert!(next.block_space_base >= prices.min_block_space_base);
    }

    #[test]
    fn test_fee_never_above_maximum() {
        let mut prices = default_dynamic_prices();
        prices.block_space_base = 99_999; // Near maximum
        let usage = BlockGasUsage {
            block_space: prices.block_space_target * 100, // Extreme demand
            ..Default::default()
        };
        let next = calculate_next_base_fees(&prices, &usage);
        assert!(next.block_space_base <= prices.max_block_space_base);
    }

    #[test]
    fn test_max_adjustment_per_block() {
        let prices = default_dynamic_prices();
        let usage = BlockGasUsage {
            block_space: prices.block_space_target * 100, // Extreme
            ..Default::default()
        };
        let next = calculate_next_base_fees(&prices, &usage);
        // Max increase is base / elasticity_denominator per block
        let max_increase = prices.block_space_base / prices.elasticity_denominator + 1;
        assert!(
            next.block_space_base <= prices.block_space_base + max_increase + 1,
            "Fee increase should be bounded by elasticity"
        );
    }

    #[test]
    fn test_4_dimensions_independent() {
        let prices = default_dynamic_prices();
        let usage = BlockGasUsage {
            block_space: prices.block_space_target * 2,     // Over
            compact_block_space: 0,                          // Under
            verification: prices.verification_target,        // At target
            execution: prices.execution_target * 3,          // Way over
            ..Default::default()
        };
        let next = calculate_next_base_fees(&prices, &usage);
        assert!(next.block_space_base > prices.block_space_base);
        assert!(next.compact_block_base < prices.compact_block_base || next.compact_block_base == prices.min_compact_block_base);
        assert_eq!(next.verification_base, prices.verification_base);
        assert!(next.execution_base > prices.execution_base);
    }

    #[test]
    fn test_fee_estimation_priorities() {
        let prices = default_dynamic_prices();
        let gas = super::super::Gas {
            block_space: 1000,
            compact_block_space: 500,
            verification: 2000,
            execution: 5000,
        };
        let low = estimate_fees(&prices, &gas, "low");
        let medium = estimate_fees(&prices, &gas, "medium");
        let high = estimate_fees(&prices, &gas, "high");
        let urgent = estimate_fees(&prices, &gas, "urgent");

        assert!(low.total_estimated_fee <= medium.total_estimated_fee);
        assert!(medium.total_estimated_fee <= high.total_estimated_fee);
        assert!(high.total_estimated_fee <= urgent.total_estimated_fee);
        assert!(low.confidence_pct < urgent.confidence_pct);
    }

    #[test]
    fn test_fee_burn_split() {
        let record = calculate_fee_split(1000, 800);
        assert_eq!(record.total_base_burned, 800);
        assert_eq!(record.total_tips_to_validators, 200);
        assert_eq!(
            record.burned_by_dimension.iter().sum::<u64>(),
            record.total_base_burned
        );
    }

    #[test]
    fn test_fee_burn_when_no_tip() {
        let record = calculate_fee_split(500, 800);
        assert_eq!(record.total_base_burned, 500);
        assert_eq!(record.total_tips_to_validators, 0);
    }

    #[test]
    fn test_islamic_zakat_discount_50pct() {
        let discounts = get_islamic_discounts();
        let fee = 1000;
        let discounted = apply_islamic_discount(fee, "pay_zakat", &discounts);
        assert_eq!(discounted, 500); // 50% off
    }

    #[test]
    fn test_islamic_waqf_discount_50pct() {
        let discounts = get_islamic_discounts();
        let fee = 1000;
        let discounted = apply_islamic_discount(fee, "waqf_contribution", &discounts);
        assert_eq!(discounted, 500);
    }

    #[test]
    fn test_islamic_qard_hasan_free() {
        let discounts = get_islamic_discounts();
        let fee = 1000;
        let discounted = apply_islamic_discount(fee, "qard_hasan_disburse", &discounts);
        assert_eq!(discounted, 0); // 100% off — free
    }

    #[test]
    fn test_islamic_charity_discount_25pct() {
        let discounts = get_islamic_discounts();
        let fee = 1000;
        let discounted = apply_islamic_discount(fee, "sadaqah", &discounts);
        assert_eq!(discounted, 750); // 25% off
    }

    #[test]
    fn test_no_discount_for_regular_tx() {
        let discounts = get_islamic_discounts();
        let fee = 1000;
        let discounted = apply_islamic_discount(fee, "regular_transfer", &discounts);
        assert_eq!(discounted, 1000); // No discount
    }

    #[test]
    fn test_utilization_percentage() {
        assert!((utilization_pct(500_000, 500_000) - 100.0).abs() < 0.01);
        assert!((utilization_pct(250_000, 500_000) - 50.0).abs() < 0.01);
        assert!((utilization_pct(0, 500_000) - 0.0).abs() < 0.01);
    }

    #[test]
    fn test_congestion_detection() {
        let prices = default_dynamic_prices();
        let not_congested = BlockGasUsage {
            block_space: prices.block_space_target, // 100% of target = 50% of limit
            ..Default::default()
        };
        assert!(!is_congested(&not_congested, &prices));

        let congested = BlockGasUsage {
            block_space: prices.block_space_target * 2, // 200% of target = 100% of limit
            ..Default::default()
        };
        assert!(is_congested(&congested, &prices));
    }

    #[test]
    fn test_backward_compatible_conversion() {
        let dynamic = default_dynamic_prices();
        let legacy = to_legacy_gas_prices(&dynamic);
        assert_eq!(legacy.block_space_price, dynamic.block_space_base);
        assert_eq!(legacy.verification_price, dynamic.verification_base);
    }

    #[test]
    fn test_multiple_blocks_convergence() {
        // Simulate 10 blocks at 200% utilization — fees should steadily increase
        let mut prices = default_dynamic_prices();
        let heavy_usage = BlockGasUsage {
            block_space: prices.block_space_target * 2,
            compact_block_space: prices.compact_block_target * 2,
            verification: prices.verification_target * 2,
            execution: prices.execution_target * 2,
            ..Default::default()
        };

        let initial_fee = prices.block_space_base;
        for _ in 0..10 {
            prices = calculate_next_base_fees(&prices, &heavy_usage);
        }
        assert!(
            prices.block_space_base > initial_fee * 2,
            "Fee should more than double after 10 blocks at 200% load"
        );
    }
}
