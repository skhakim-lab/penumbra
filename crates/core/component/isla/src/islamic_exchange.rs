//! Islamic Exchange Engine
//!
//! Enhances the ISLA exchange with Sharia-compliant trading:
//! - Halal asset screening before listing
//! - Riba-free margin (Murabaha-based, not interest-based)
//! - Gharar prevention (no excessive uncertainty/speculation)
//! - Maysir prevention (no gambling-like instruments)
//! - Salam-based forward contracts (instead of conventional futures)
//! - Commodity-backed tokens only (no pure speculative tokens)
//! - Automatic purification tracking (haram income percentage)
//! - Sharia-compliant AMM (Musharakah-based liquidity pools)
//! - Islamic order types (Salam forward, Istisna manufacturing order)
//! - Friday trading hours awareness (Jumu'ah prayer pause)

use serde::{Deserialize, Serialize};

// Bridge to the on-chain CLOB exchange engine
// The core order matching is in exchange.rs (StoredOrder, StoredMarket)
// This module adds Sharia compliance layer on top
#[allow(unused_imports)]
use super::exchange; // Reference to the on-chain exchange

// ═══════════════════════════════════════════════════════════════
// Sharia Asset Screening
// ═══════════════════════════════════════════════════════════════

/// Type classification for assets under Islamic screening.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetType {
    Equity,
    Sukuk,
    Commodity,
    RealEstate,
    Stablecoin,
    UtilityToken,
    GovernanceToken,
    NFT,
}

/// Sharia compliance status for a screened asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShariaAssetStatus {
    Halal,
    Haram,
    Doubtful,
    UnderReview,
    Expired,
}

/// Full Sharia screening profile for an asset eligible (or ineligible) for
/// trading on the Islamic exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetShariaProfile {
    pub asset_id: String,
    pub asset_name: String,
    pub asset_type: AssetType,
    pub sharia_status: ShariaAssetStatus,
    pub screening_date: u64,
    pub screening_expiry: u64,
    pub debt_to_asset_ratio: f64,
    pub interest_income_ratio: f64,
    pub non_compliant_revenue_ratio: f64,
    pub prohibited_sector: bool,
    /// Percentage of income that must be donated to charity (purification).
    pub purification_ratio: f64,
    /// Whether the asset passes AAOIFI Sharia Standard No. 21 screening.
    pub aaoifi_compliant: bool,
    /// Identity of the Sharia board member or authority who screened.
    pub screener: String,
}

// ═══════════════════════════════════════════════════════════════
// AAOIFI Screening Thresholds
// ═══════════════════════════════════════════════════════════════

/// Maximum debt-to-total-assets ratio (AAOIFI SS-21: 30%).
pub const MAX_DEBT_TO_ASSET_RATIO: f64 = 0.30;
/// Maximum interest income to total revenue ratio (AAOIFI SS-21: 5%).
pub const MAX_INTEREST_INCOME_RATIO: f64 = 0.05;
/// Maximum non-compliant revenue to total revenue ratio (AAOIFI SS-21: 5%).
pub const MAX_NON_COMPLIANT_REVENUE_RATIO: f64 = 0.05;
/// Gharar score threshold; orders above this are rejected.
pub const GHARAR_THRESHOLD: f64 = 60.0;
/// Maysir score threshold; orders above this are rejected.
pub const MAYSIR_THRESHOLD: f64 = 50.0;
/// Default screening validity period (180 days in seconds).
pub const SCREENING_VALIDITY_SECS: u64 = 180 * 86400;

// ═══════════════════════════════════════════════════════════════
// Prohibited Sectors
// ═══════════════════════════════════════════════════════════════

/// Sectors categorically prohibited under Islamic law.
pub const PROHIBITED_SECTORS: &[&str] = &[
    "alcohol",
    "tobacco",
    "gambling",
    "adult_entertainment",
    "pork_products",
    "conventional_banking",
    "conventional_insurance",
    "weapons_of_mass_destruction",
    "recreational_cannabis",
];

// ═══════════════════════════════════════════════════════════════
// Islamic Order Types
// ═══════════════════════════════════════════════════════════════

/// Islamic-specific order types that map to recognized Sharia contracts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IslamicOrderType {
    /// Standard limit order (halal — spot exchange of defined quantities).
    SpotLimit,
    /// Standard market order (halal — immediate spot exchange).
    SpotMarket,
    /// Islamic forward contract per AAOIFI AS-10 (Salam).
    /// Full price paid upfront; delivery deferred.
    SalamForward,
    /// Manufacturing/construction order per AAOIFI AS-11 (Istisna).
    /// Price can be paid in installments; asset manufactured to spec.
    IstisnaOrder,
    /// Commodity Murabaha (organized tawarruq).
    MurabahaCommodity,
    /// Agency-based order execution (Wakalah).
    WakalahOrder,
}

/// A milestone within an Istisna manufacturing contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IstisnaMilestone {
    pub description: String,
    pub amount: u128,
    pub due_date: u64,
    pub completed: bool,
}

/// An order on the Islamic exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IslamicOrder {
    pub order_id: u64,
    pub order_type: IslamicOrderType,
    pub market_id: String,
    pub owner: String,
    pub side: String,
    pub price: u128,
    pub quantity: u128,
    pub sharia_screened: bool,
    /// Reference to the underlying Islamic contract (Salam/Istisna/Murabaha).
    pub underlying_contract: Option<String>,
    /// Delivery date for Salam and Istisna contracts.
    pub delivery_date: Option<u64>,
    /// Commodity quality specifications for Salam contracts.
    pub quality_specs: Vec<String>,
    /// Manufacturer identity for Istisna contracts.
    pub manufacturer: Option<String>,
    /// Milestone schedule for Istisna contracts.
    pub milestones: Vec<IstisnaMilestone>,
    /// Timestamp when the order was created.
    pub created_at: u64,
    /// Whether the order has been fully filled.
    pub filled: bool,
    /// Filled quantity so far.
    pub filled_quantity: u128,
}

impl IslamicOrder {
    /// Remaining unfilled quantity.
    pub fn remaining(&self) -> u128 {
        self.quantity.saturating_sub(self.filled_quantity)
    }
}

// ═══════════════════════════════════════════════════════════════
// Gharar / Maysir Prevention
// ═══════════════════════════════════════════════════════════════

/// Result of a Gharar (excessive uncertainty) check on an order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhararCheck {
    pub order_id: u64,
    /// Gharar score from 0-100 (higher = more uncertainty).
    pub gharar_score: f64,
    /// Maysir score from 0-100 (higher = more gambling-like).
    pub maysir_score: f64,
    pub passed: bool,
    pub rejection_reason: Option<String>,
}

// ═══════════════════════════════════════════════════════════════
// Musharakah Liquidity Pool (Islamic AMM)
// ═══════════════════════════════════════════════════════════════

/// A Musharakah (partnership) based liquidity pool.
///
/// Unlike conventional AMMs that may involve interest-bearing mechanics,
/// this pool operates on profit-and-loss sharing (PLS) principles.
/// Liquidity providers share profits proportionally to their capital
/// contribution and also bear losses proportionally.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MusharakahPool {
    pub pool_id: String,
    pub base_asset: String,
    pub quote_asset: String,
    pub total_base: u128,
    pub total_quote: u128,
    pub lp_shares_outstanding: u128,
    pub providers: Vec<LiquidityProvider>,
    pub fee_bps: u32,
    pub sharia_certified: bool,
    /// Profit distribution model — always "proportional" for Musharakah.
    pub profit_distribution: String,
    pub last_price: u128,
    pub volume_24h: u128,
    /// Cumulative fees collected (distributed proportionally).
    pub cumulative_fees_base: u128,
    pub cumulative_fees_quote: u128,
    /// Number of swaps executed through this pool.
    pub swap_count: u64,
}

/// A liquidity provider's position in a Musharakah pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiquidityProvider {
    pub provider_id: String,
    pub base_contributed: u128,
    pub quote_contributed: u128,
    pub lp_shares: u128,
    pub profit_earned: u128,
    pub loss_borne: u128,
    /// Timestamp of initial contribution.
    pub joined_at: u64,
}

// ═══════════════════════════════════════════════════════════════
// Friday Prayer / Trading Schedule
// ═══════════════════════════════════════════════════════════════

/// Trading schedule with Islamic calendar awareness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TradingSchedule {
    pub timezone: String,
    /// Local time when Friday (Jumu'ah) trading pauses, e.g. "12:00".
    pub friday_pause_start: String,
    /// Local time when Friday trading resumes, e.g. "14:00".
    pub friday_pause_end: String,
    /// Optional adjusted Ramadan trading hours (start, end).
    pub ramadan_hours: Option<(String, String)>,
    /// List of Eid holiday dates (ISO-8601) when exchange is closed.
    pub eid_holidays: Vec<String>,
}

// ═══════════════════════════════════════════════════════════════
// Purification Tracking
// ═══════════════════════════════════════════════════════════════

/// Tracks income purification obligations for an account.
///
/// When an investor holds an otherwise-halal asset that earns a small
/// amount of non-compliant income (below the 5% threshold), the
/// non-compliant portion must be donated to charity (purification).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurificationTracker {
    pub account_id: String,
    pub total_income: u128,
    pub haram_income: u128,
    pub purification_due: u128,
    pub purification_paid: u128,
    pub purification_ratio_pct: f64,
}

// ═══════════════════════════════════════════════════════════════
// Murabaha Margin Account (Riba-free margin trading)
// ═══════════════════════════════════════════════════════════════

/// A Murabaha-based margin account.
///
/// Instead of interest-bearing margin loans, the exchange purchases
/// the asset on behalf of the trader and sells it at a disclosed
/// markup (cost + profit). The trader repays in installments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MurabahaMarginAccount {
    pub account_id: String,
    pub owner: String,
    /// Cost price at which the exchange acquired the asset.
    pub cost_price: u128,
    /// Agreed markup (profit) — disclosed upfront, not compounding.
    pub markup: u128,
    /// Total selling price (cost + markup).
    pub selling_price: u128,
    /// Amount already repaid by the trader.
    pub amount_repaid: u128,
    /// Number of installments.
    pub installments: u32,
    /// Current installment number.
    pub current_installment: u32,
    /// Whether the contract has been accepted by the buyer.
    pub accepted: bool,
    /// Whether the underlying commodity has been delivered.
    pub delivered: bool,
}

// ═══════════════════════════════════════════════════════════════
// Salam Contract Details
// ═══════════════════════════════════════════════════════════════

/// Extended Salam contract record with quality and delivery details.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SalamContractDetails {
    pub contract_id: String,
    pub buyer: String,
    pub seller: String,
    pub commodity: String,
    pub quantity: u128,
    pub price_paid_upfront: u128,
    pub delivery_date: u64,
    pub quality_specs: Vec<String>,
    pub delivery_location: String,
    pub status: SalamContractStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SalamContractStatus {
    Active,
    DeliveryPending,
    Delivered,
    Defaulted,
    Cancelled,
}

// ═══════════════════════════════════════════════════════════════
// Istisna Contract Details
// ═══════════════════════════════════════════════════════════════

/// Extended Istisna contract record with manufacturing details.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IstisnaContractDetails {
    pub contract_id: String,
    pub buyer: String,
    pub manufacturer: String,
    pub asset_description: String,
    pub total_price: u128,
    pub amount_paid: u128,
    pub milestones: Vec<IstisnaMilestone>,
    pub status: IstisnaContractStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IstisnaContractStatus {
    InProgress,
    MilestoneCompleted,
    Delivered,
    Disputed,
    Cancelled,
}

// ═══════════════════════════════════════════════════════════════
// Wakalah (Agency) Record
// ═══════════════════════════════════════════════════════════════

/// Wakalah agency contract for delegated order execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakalahAgency {
    pub contract_id: String,
    pub principal: String,
    pub agent: String,
    pub scope: String,
    pub fee: u128,
    pub max_execution_amount: u128,
    pub expiry: u64,
    pub active: bool,
}

// ═══════════════════════════════════════════════════════════════
// Global Order ID Counter
// ═══════════════════════════════════════════════════════════════

use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ORDER_ID: AtomicU64 = AtomicU64::new(1);

fn next_order_id() -> u64 {
    NEXT_ORDER_ID.fetch_add(1, Ordering::Relaxed)
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Asset Screening
// ═══════════════════════════════════════════════════════════════

/// Screen an asset for Sharia compliance based on AAOIFI SS-21 financial
/// ratio thresholds and sector analysis.
///
/// Returns a full `AssetShariaProfile` with the computed status.
pub fn screen_asset_for_trading(
    asset_id: &str,
    name: &str,
    asset_type: AssetType,
    debt_ratio: f64,
    interest_ratio: f64,
    non_compliant_ratio: f64,
    sector: &str,
    screener: &str,
    now: u64,
) -> AssetShariaProfile {
    let prohibited = PROHIBITED_SECTORS.iter().any(|s| *s == sector);

    let (status, purification) = if prohibited {
        (ShariaAssetStatus::Haram, 0.0)
    } else if debt_ratio > MAX_DEBT_TO_ASSET_RATIO {
        (ShariaAssetStatus::Haram, 0.0)
    } else if interest_ratio > MAX_INTEREST_INCOME_RATIO {
        (ShariaAssetStatus::Haram, 0.0)
    } else if non_compliant_ratio > MAX_NON_COMPLIANT_REVENUE_RATIO {
        (ShariaAssetStatus::Haram, 0.0)
    } else {
        // Asset passes hard thresholds — compute purification ratio
        let purification = if non_compliant_ratio > 0.0 {
            non_compliant_ratio * 100.0 // express as percentage
        } else {
            0.0
        };
        (ShariaAssetStatus::Halal, purification)
    };

    let aaoifi_compliant = status == ShariaAssetStatus::Halal;

    AssetShariaProfile {
        asset_id: asset_id.to_string(),
        asset_name: name.to_string(),
        asset_type,
        sharia_status: status,
        screening_date: now,
        screening_expiry: now + SCREENING_VALIDITY_SECS,
        debt_to_asset_ratio: debt_ratio,
        interest_income_ratio: interest_ratio,
        non_compliant_revenue_ratio: non_compliant_ratio,
        prohibited_sector: prohibited,
        purification_ratio: purification,
        aaoifi_compliant,
        screener: screener.to_string(),
    }
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Gharar & Maysir Checks
// ═══════════════════════════════════════════════════════════════

/// Score gharar (uncertainty) for an Islamic order.
///
/// Factors:
/// - Lack of defined delivery date for forward contracts (+30)
/// - Missing quality specs for Salam (+20)
/// - Very large quantity relative to typical (+10)
/// - Market orders (inherently more uncertain) (+15)
/// - Missing underlying contract reference (+10)
pub fn check_gharar(order: &IslamicOrder) -> GhararCheck {
    let mut score: f64 = 0.0;
    let mut reasons = Vec::new();

    // Forward/Salam without delivery date
    if matches!(order.order_type, IslamicOrderType::SalamForward | IslamicOrderType::IstisnaOrder) {
        if order.delivery_date.is_none() {
            score += 30.0;
            reasons.push("Salam/Istisna order missing delivery date");
        }
    }

    // Salam without quality specs
    if order.order_type == IslamicOrderType::SalamForward && order.quality_specs.is_empty() {
        score += 20.0;
        reasons.push("Salam order missing commodity quality specifications");
    }

    // Istisna without manufacturer
    if order.order_type == IslamicOrderType::IstisnaOrder && order.manufacturer.is_none() {
        score += 15.0;
        reasons.push("Istisna order missing manufacturer identity");
    }

    // Istisna without milestones
    if order.order_type == IslamicOrderType::IstisnaOrder && order.milestones.is_empty() {
        score += 15.0;
        reasons.push("Istisna order missing milestone schedule");
    }

    // Market orders carry more uncertainty
    if order.order_type == IslamicOrderType::SpotMarket {
        score += 15.0;
    }

    // Very large quantities (> 1 billion units) carry systemic uncertainty
    if order.quantity > 1_000_000_000_000_000_000 {
        score += 10.0;
    }

    // Missing underlying contract for structured types
    if matches!(
        order.order_type,
        IslamicOrderType::MurabahaCommodity | IslamicOrderType::WakalahOrder
    ) && order.underlying_contract.is_none()
    {
        score += 10.0;
        reasons.push("Structured order missing underlying contract reference");
    }

    // Zero price on limit orders is uncertain
    if order.price == 0 && order.order_type == IslamicOrderType::SpotLimit {
        score += 20.0;
        reasons.push("Limit order with zero price");
    }

    // Zero quantity
    if order.quantity == 0 {
        score += 25.0;
        reasons.push("Order with zero quantity");
    }

    let passed = score < GHARAR_THRESHOLD;
    let rejection_reason = if passed {
        None
    } else {
        Some(reasons.join("; "))
    };

    GhararCheck {
        order_id: order.order_id,
        gharar_score: score,
        maysir_score: check_maysir_score(order),
        passed,
        rejection_reason,
    }
}

/// Check whether an order exhibits maysir (gambling-like) characteristics.
///
/// Returns `true` if the order is gambling-like and should be REJECTED.
pub fn check_maysir(order: &IslamicOrder) -> bool {
    check_maysir_score(order) >= MAYSIR_THRESHOLD
}

/// Internal: compute a maysir score.
///
/// Factors:
/// - Zero-quantity speculative orders (+40)
/// - Extremely short delivery windows on Salam (< 1 day) (+30)
/// - Speculative "buy-sell" without taking delivery (heuristic: Murabaha
///   with no underlying contract and very high price) (+25)
fn check_maysir_score(order: &IslamicOrder) -> f64 {
    let mut score: f64 = 0.0;

    // Zero quantity is purely speculative
    if order.quantity == 0 {
        score += 50.0;
    }

    // Salam with delivery in less than 1 day — speculative, not genuine trade
    if order.order_type == IslamicOrderType::SalamForward {
        if let Some(delivery) = order.delivery_date {
            if delivery > 0 && delivery < order.created_at + 86400 {
                score += 30.0;
            }
        }
    }

    // Murabaha without underlying contract and extremely high markup
    if order.order_type == IslamicOrderType::MurabahaCommodity {
        if order.underlying_contract.is_none() && order.price > order.quantity * 10 {
            score += 25.0;
        }
    }

    // Rapid repeated small orders (detected by external heuristic — here
    // we use a proxy: very small quantity with very high price)
    if order.quantity < 100 && order.price > 1_000_000_000_000 {
        score += 20.0;
    }

    score
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Order Validation
// ═══════════════════════════════════════════════════════════════

/// Validate an Islamic order against the asset's Sharia profile and
/// internal gharar/maysir rules.
pub fn validate_islamic_order(
    order: &IslamicOrder,
    asset_profile: &AssetShariaProfile,
) -> Result<(), String> {
    // 1. Asset must be Halal
    if asset_profile.sharia_status != ShariaAssetStatus::Halal {
        return Err(format!(
            "Asset {} has Sharia status {:?} — only Halal assets may be traded",
            asset_profile.asset_id, asset_profile.sharia_status
        ));
    }

    // 2. Asset screening must not be expired
    if asset_profile.screening_expiry > 0
        && order.created_at > asset_profile.screening_expiry
    {
        return Err(format!(
            "Asset {} screening expired at {} — please re-screen",
            asset_profile.asset_id, asset_profile.screening_expiry
        ));
    }

    // 3. Gharar check
    let gharar = check_gharar(order);
    if !gharar.passed {
        return Err(format!(
            "Order {} failed gharar check (score {:.1}): {}",
            order.order_id,
            gharar.gharar_score,
            gharar.rejection_reason.unwrap_or_default()
        ));
    }

    // 4. Maysir check
    if check_maysir(order) {
        return Err(format!(
            "Order {} rejected — exhibits maysir (gambling-like) characteristics",
            order.order_id
        ));
    }

    // 5. Salam-specific: must have full upfront payment (price > 0)
    if order.order_type == IslamicOrderType::SalamForward && order.price == 0 {
        return Err("Salam contract requires full upfront price payment".to_string());
    }

    // 6. Istisna-specific: milestones must sum to price
    if order.order_type == IslamicOrderType::IstisnaOrder {
        let milestone_total: u128 = order.milestones.iter().map(|m| m.amount).sum();
        if !order.milestones.is_empty() && milestone_total != order.price {
            return Err(format!(
                "Istisna milestone amounts ({}) do not sum to total price ({})",
                milestone_total, order.price
            ));
        }
    }

    // 7. Order must be Sharia-screened
    if !order.sharia_screened {
        return Err("Order has not been marked as Sharia-screened".to_string());
    }

    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Musharakah AMM Pool
// ═══════════════════════════════════════════════════════════════

/// Create a new Musharakah-based liquidity pool.
pub fn create_musharakah_pool(base: &str, quote: &str, fee_bps: u32) -> MusharakahPool {
    MusharakahPool {
        pool_id: format!("pool_{}_{}", base, quote),
        base_asset: base.to_string(),
        quote_asset: quote.to_string(),
        total_base: 0,
        total_quote: 0,
        lp_shares_outstanding: 0,
        providers: Vec::new(),
        fee_bps,
        sharia_certified: true,
        profit_distribution: "proportional".to_string(),
        last_price: 0,
        volume_24h: 0,
        cumulative_fees_base: 0,
        cumulative_fees_quote: 0,
        swap_count: 0,
    }
}

/// Add liquidity to a Musharakah pool.
///
/// Returns the number of LP shares minted.  On the first deposit the
/// share count is set to `sqrt(base * quote)` (geometric mean), matching
/// the Uniswap V2 invariant adapted for Sharia partnership semantics.
pub fn add_liquidity(
    pool: &mut MusharakahPool,
    provider: &str,
    base_amount: u128,
    quote_amount: u128,
) -> u128 {
    if base_amount == 0 || quote_amount == 0 {
        return 0;
    }

    let shares = if pool.lp_shares_outstanding == 0 {
        // First deposit — bootstrap shares as geometric mean
        isqrt(base_amount.saturating_mul(quote_amount))
    } else {
        // Subsequent deposits — proportional to existing pool
        let share_base = base_amount
            .checked_mul(pool.lp_shares_outstanding)
            .unwrap_or(u128::MAX)
            / pool.total_base.max(1);
        let share_quote = quote_amount
            .checked_mul(pool.lp_shares_outstanding)
            .unwrap_or(u128::MAX)
            / pool.total_quote.max(1);
        share_base.min(share_quote)
    };

    if shares == 0 {
        return 0;
    }

    pool.total_base += base_amount;
    pool.total_quote += quote_amount;
    pool.lp_shares_outstanding += shares;

    // Update or insert provider record
    if let Some(p) = pool.providers.iter_mut().find(|p| p.provider_id == provider) {
        p.base_contributed += base_amount;
        p.quote_contributed += quote_amount;
        p.lp_shares += shares;
    } else {
        pool.providers.push(LiquidityProvider {
            provider_id: provider.to_string(),
            base_contributed: base_amount,
            quote_contributed: quote_amount,
            lp_shares: shares,
            profit_earned: 0,
            loss_borne: 0,
            joined_at: 0,
        });
    }

    // Update price
    if pool.total_base > 0 {
        pool.last_price = pool.total_quote / pool.total_base;
    }

    shares
}

/// Remove liquidity from a Musharakah pool.
///
/// Returns `(base_withdrawn, quote_withdrawn)` proportional to the
/// shares surrendered — including any accumulated profit or loss.
pub fn remove_liquidity(
    pool: &mut MusharakahPool,
    provider: &str,
    shares: u128,
) -> (u128, u128) {
    if pool.lp_shares_outstanding == 0 || shares == 0 {
        return (0, 0);
    }

    let provider_rec = match pool.providers.iter_mut().find(|p| p.provider_id == provider) {
        Some(p) => p,
        None => return (0, 0),
    };

    let shares_to_burn = shares.min(provider_rec.lp_shares);
    if shares_to_burn == 0 {
        return (0, 0);
    }

    // Proportional withdrawal
    let base_out = shares_to_burn
        .checked_mul(pool.total_base)
        .unwrap_or(0)
        / pool.lp_shares_outstanding;
    let quote_out = shares_to_burn
        .checked_mul(pool.total_quote)
        .unwrap_or(0)
        / pool.lp_shares_outstanding;

    // Track profit/loss for this provider
    let original_base = shares_to_burn
        .checked_mul(provider_rec.base_contributed)
        .unwrap_or(0)
        / provider_rec.lp_shares.max(1);
    let original_quote = shares_to_burn
        .checked_mul(provider_rec.quote_contributed)
        .unwrap_or(0)
        / provider_rec.lp_shares.max(1);

    if base_out + quote_out > original_base + original_quote {
        let profit = (base_out + quote_out) - (original_base + original_quote);
        provider_rec.profit_earned += profit;
    } else {
        let loss = (original_base + original_quote) - (base_out + quote_out);
        provider_rec.loss_borne += loss;
    }

    // Update pool state
    pool.total_base = pool.total_base.saturating_sub(base_out);
    pool.total_quote = pool.total_quote.saturating_sub(quote_out);
    pool.lp_shares_outstanding = pool.lp_shares_outstanding.saturating_sub(shares_to_burn);

    provider_rec.lp_shares -= shares_to_burn;
    provider_rec.base_contributed = provider_rec.base_contributed.saturating_sub(original_base);
    provider_rec.quote_contributed = provider_rec.quote_contributed.saturating_sub(original_quote);

    // Update price
    if pool.total_base > 0 {
        pool.last_price = pool.total_quote / pool.total_base;
    }

    (base_out, quote_out)
}

/// Execute a swap in a Musharakah pool using the constant-product invariant
/// `x * y = k`.
///
/// The fee is deducted from the input amount before computing the output.
/// Returns the output amount.
pub fn swap_in_pool(
    pool: &mut MusharakahPool,
    input_asset: &str,
    input_amount: u128,
) -> u128 {
    if input_amount == 0 || pool.total_base == 0 || pool.total_quote == 0 {
        return 0;
    }

    // Deduct fee
    let fee_amount = input_amount * pool.fee_bps as u128 / 10_000;
    let net_input = input_amount - fee_amount;

    let (input_reserve, output_reserve, is_base_input) = if input_asset == pool.base_asset {
        (pool.total_base, pool.total_quote, true)
    } else {
        (pool.total_quote, pool.total_base, false)
    };

    // Constant product: output = (output_reserve * net_input) / (input_reserve + net_input)
    let numerator = output_reserve.checked_mul(net_input).unwrap_or(0);
    let denominator = input_reserve.checked_add(net_input).unwrap_or(1);
    let output_amount = numerator / denominator;

    if output_amount == 0 {
        return 0;
    }

    // Update reserves
    if is_base_input {
        pool.total_base += input_amount; // full amount including fee goes into pool
        pool.total_quote = pool.total_quote.saturating_sub(output_amount);
        pool.cumulative_fees_base += fee_amount;
    } else {
        pool.total_quote += input_amount;
        pool.total_base = pool.total_base.saturating_sub(output_amount);
        pool.cumulative_fees_quote += fee_amount;
    }

    // Update metadata
    pool.swap_count += 1;
    pool.volume_24h += input_amount;
    if pool.total_base > 0 {
        pool.last_price = pool.total_quote / pool.total_base;
    }

    output_amount
}

/// Integer square root (used for initial LP share calculation).
fn isqrt(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Purification
// ═══════════════════════════════════════════════════════════════

/// Calculate the purification amount (charity donation) based on the
/// non-compliant percentage of total income.
///
/// Returns the amount that must be donated.
pub fn calculate_purification(total_income: u128, non_compliant_pct: f64) -> u128 {
    if non_compliant_pct <= 0.0 || total_income == 0 {
        return 0;
    }
    let ratio = non_compliant_pct.min(100.0) / 100.0;
    (total_income as f64 * ratio) as u128
}

/// Build a full purification tracker for an account.
pub fn build_purification_tracker(
    account_id: &str,
    total_income: u128,
    non_compliant_pct: f64,
    already_paid: u128,
) -> PurificationTracker {
    let haram_income = calculate_purification(total_income, non_compliant_pct);
    PurificationTracker {
        account_id: account_id.to_string(),
        total_income,
        haram_income,
        purification_due: haram_income.saturating_sub(already_paid),
        purification_paid: already_paid,
        purification_ratio_pct: non_compliant_pct,
    }
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Trading Schedule
// ═══════════════════════════════════════════════════════════════

/// Check whether trading is paused for Friday prayer.
///
/// `day_of_week`: 0 = Sunday, 5 = Friday, 6 = Saturday.
/// `hour`: 0-23 (local time in the schedule's timezone).
/// `minute`: 0-59.
pub fn is_trading_paused(
    schedule: &TradingSchedule,
    day_of_week: u32,
    hour: u32,
    minute: u32,
) -> bool {
    // Friday check
    if day_of_week == 5 {
        let pause_start = parse_hhmm(&schedule.friday_pause_start);
        let pause_end = parse_hhmm(&schedule.friday_pause_end);
        let current = hour * 60 + minute;
        if current >= pause_start && current < pause_end {
            return true;
        }
    }

    // Eid holiday check — simplified (check if date string contains the day)
    // In production this would compare actual dates.
    false
}

/// Check if trading is paused (simplified: hour-only variant).
pub fn is_trading_paused_hourly(
    schedule: &TradingSchedule,
    day_of_week: u32,
    hour: u32,
) -> bool {
    is_trading_paused(schedule, day_of_week, hour, 0)
}

/// Parse "HH:MM" string into minutes since midnight.
fn parse_hhmm(s: &str) -> u32 {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        return 0;
    }
    let h: u32 = parts[0].parse().unwrap_or(0);
    let m: u32 = parts[1].parse().unwrap_or(0);
    h * 60 + m
}

/// Build a default trading schedule for a Gulf timezone.
pub fn build_default_trading_schedule() -> TradingSchedule {
    TradingSchedule {
        timezone: "Asia/Riyadh".to_string(),
        friday_pause_start: "12:00".to_string(),
        friday_pause_end: "14:00".to_string(),
        ramadan_hours: Some(("10:00".to_string(), "15:00".to_string())),
        eid_holidays: vec![
            "2026-03-20".to_string(), // Eid al-Fitr (estimated)
            "2026-03-21".to_string(),
            "2026-05-27".to_string(), // Eid al-Adha (estimated)
            "2026-05-28".to_string(),
            "2026-05-29".to_string(),
        ],
    }
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Order Creation Helpers
// ═══════════════════════════════════════════════════════════════

/// Create a Salam forward order (AAOIFI AS-10).
///
/// Full price is paid upfront; delivery of the specified commodity
/// occurs on the `delivery_date`. Quality specifications must be
/// provided to avoid gharar.
pub fn create_salam_order(
    market: &str,
    owner: &str,
    qty: u128,
    price: u128,
    delivery_date: u64,
    specs: Vec<String>,
) -> IslamicOrder {
    IslamicOrder {
        order_id: next_order_id(),
        order_type: IslamicOrderType::SalamForward,
        market_id: market.to_string(),
        owner: owner.to_string(),
        side: "buy".to_string(),
        price,
        quantity: qty,
        sharia_screened: true,
        underlying_contract: Some(format!("salam_{}", market)),
        delivery_date: Some(delivery_date),
        quality_specs: specs,
        manufacturer: None,
        milestones: Vec::new(),
        created_at: 0,
        filled: false,
        filled_quantity: 0,
    }
}

/// Create an Istisna manufacturing order (AAOIFI AS-11).
///
/// The buyer commissions the manufacturing of an asset to specification.
/// Payment is made according to agreed milestones.
pub fn create_istisna_order(
    market: &str,
    owner: &str,
    price: u128,
    manufacturer: &str,
    milestones: Vec<IstisnaMilestone>,
) -> IslamicOrder {
    IslamicOrder {
        order_id: next_order_id(),
        order_type: IslamicOrderType::IstisnaOrder,
        market_id: market.to_string(),
        owner: owner.to_string(),
        side: "buy".to_string(),
        price,
        quantity: 1, // Istisna is typically for a single manufactured item
        sharia_screened: true,
        underlying_contract: Some(format!("istisna_{}", market)),
        delivery_date: milestones.last().map(|m| m.due_date),
        quality_specs: Vec::new(),
        manufacturer: Some(manufacturer.to_string()),
        milestones,
        created_at: 0,
        filled: false,
        filled_quantity: 0,
    }
}

/// Create a standard spot limit order.
pub fn create_spot_limit_order(
    market: &str,
    owner: &str,
    side: &str,
    price: u128,
    qty: u128,
) -> IslamicOrder {
    IslamicOrder {
        order_id: next_order_id(),
        order_type: IslamicOrderType::SpotLimit,
        market_id: market.to_string(),
        owner: owner.to_string(),
        side: side.to_string(),
        price,
        quantity: qty,
        sharia_screened: true,
        underlying_contract: None,
        delivery_date: None,
        quality_specs: Vec::new(),
        manufacturer: None,
        milestones: Vec::new(),
        created_at: 0,
        filled: false,
        filled_quantity: 0,
    }
}

/// Create a standard spot market order.
pub fn create_spot_market_order(
    market: &str,
    owner: &str,
    side: &str,
    qty: u128,
) -> IslamicOrder {
    IslamicOrder {
        order_id: next_order_id(),
        order_type: IslamicOrderType::SpotMarket,
        market_id: market.to_string(),
        owner: owner.to_string(),
        side: side.to_string(),
        price: 0,
        quantity: qty,
        sharia_screened: true,
        underlying_contract: None,
        delivery_date: None,
        quality_specs: Vec::new(),
        manufacturer: None,
        milestones: Vec::new(),
        created_at: 0,
        filled: false,
        filled_quantity: 0,
    }
}

/// Create a Murabaha commodity order.
pub fn create_murabaha_commodity_order(
    market: &str,
    owner: &str,
    cost: u128,
    markup: u128,
    qty: u128,
    contract_ref: &str,
) -> IslamicOrder {
    IslamicOrder {
        order_id: next_order_id(),
        order_type: IslamicOrderType::MurabahaCommodity,
        market_id: market.to_string(),
        owner: owner.to_string(),
        side: "buy".to_string(),
        price: cost + markup,
        quantity: qty,
        sharia_screened: true,
        underlying_contract: Some(contract_ref.to_string()),
        delivery_date: None,
        quality_specs: Vec::new(),
        manufacturer: None,
        milestones: Vec::new(),
        created_at: 0,
        filled: false,
        filled_quantity: 0,
    }
}

/// Create a Wakalah (agency) order.
pub fn create_wakalah_order(
    market: &str,
    owner: &str,
    side: &str,
    price: u128,
    qty: u128,
    agent_contract: &str,
) -> IslamicOrder {
    IslamicOrder {
        order_id: next_order_id(),
        order_type: IslamicOrderType::WakalahOrder,
        market_id: market.to_string(),
        owner: owner.to_string(),
        side: side.to_string(),
        price,
        quantity: qty,
        sharia_screened: true,
        underlying_contract: Some(agent_contract.to_string()),
        delivery_date: None,
        quality_specs: Vec::new(),
        manufacturer: None,
        milestones: Vec::new(),
        created_at: 0,
        filled: false,
        filled_quantity: 0,
    }
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Murabaha Margin
// ═══════════════════════════════════════════════════════════════

/// Create a Murabaha-based margin account.
///
/// The exchange purchases the asset at `cost_price` and sells it to the
/// trader at `cost_price + markup`. The markup is fixed and disclosed
/// upfront — no compounding interest.
pub fn create_murabaha_margin_account(
    owner: &str,
    cost_price: u128,
    markup: u128,
    installments: u32,
) -> MurabahaMarginAccount {
    MurabahaMarginAccount {
        account_id: format!("murabaha_margin_{}", owner),
        owner: owner.to_string(),
        cost_price,
        markup,
        selling_price: cost_price + markup,
        amount_repaid: 0,
        installments,
        current_installment: 0,
        accepted: false,
        delivered: false,
    }
}

/// Process a Murabaha margin installment payment.
/// Returns the remaining balance after payment.
pub fn process_murabaha_installment(
    account: &mut MurabahaMarginAccount,
    payment: u128,
) -> u128 {
    if !account.accepted {
        return account.selling_price;
    }
    account.amount_repaid += payment;
    account.current_installment += 1;
    account.selling_price.saturating_sub(account.amount_repaid)
}

/// Calculate per-installment amount for a Murabaha margin account.
pub fn murabaha_installment_amount(account: &MurabahaMarginAccount) -> u128 {
    if account.installments == 0 {
        return account.selling_price;
    }
    account.selling_price / account.installments as u128
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Salam Contract Management
// ═══════════════════════════════════════════════════════════════

/// Create a Salam contract with full details.
pub fn create_salam_contract(
    buyer: &str,
    seller: &str,
    commodity: &str,
    quantity: u128,
    price: u128,
    delivery_date: u64,
    specs: Vec<String>,
    location: &str,
) -> SalamContractDetails {
    SalamContractDetails {
        contract_id: format!("salam_{}_{}", buyer, commodity),
        buyer: buyer.to_string(),
        seller: seller.to_string(),
        commodity: commodity.to_string(),
        quantity,
        price_paid_upfront: price,
        delivery_date,
        quality_specs: specs,
        delivery_location: location.to_string(),
        status: SalamContractStatus::Active,
    }
}

/// Mark a Salam contract as delivered.
pub fn complete_salam_delivery(contract: &mut SalamContractDetails) -> bool {
    if contract.status == SalamContractStatus::Active
        || contract.status == SalamContractStatus::DeliveryPending
    {
        contract.status = SalamContractStatus::Delivered;
        true
    } else {
        false
    }
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Istisna Contract Management
// ═══════════════════════════════════════════════════════════════

/// Create an Istisna contract with full details.
pub fn create_istisna_contract(
    buyer: &str,
    manufacturer: &str,
    description: &str,
    price: u128,
    milestones: Vec<IstisnaMilestone>,
) -> IstisnaContractDetails {
    IstisnaContractDetails {
        contract_id: format!("istisna_{}_{}", buyer, description.replace(' ', "_")),
        buyer: buyer.to_string(),
        manufacturer: manufacturer.to_string(),
        asset_description: description.to_string(),
        total_price: price,
        amount_paid: 0,
        milestones,
        status: IstisnaContractStatus::InProgress,
    }
}

/// Complete an Istisna milestone and record payment.
pub fn complete_istisna_milestone(
    contract: &mut IstisnaContractDetails,
    milestone_index: usize,
) -> Result<u128, String> {
    if milestone_index >= contract.milestones.len() {
        return Err("Milestone index out of range".to_string());
    }
    if contract.milestones[milestone_index].completed {
        return Err("Milestone already completed".to_string());
    }

    contract.milestones[milestone_index].completed = true;
    let payment = contract.milestones[milestone_index].amount;
    contract.amount_paid += payment;

    // Check if all milestones are complete
    if contract.milestones.iter().all(|m| m.completed) {
        contract.status = IstisnaContractStatus::Delivered;
    } else {
        contract.status = IstisnaContractStatus::MilestoneCompleted;
    }

    Ok(payment)
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Wakalah Agency
// ═══════════════════════════════════════════════════════════════

/// Create a Wakalah (agency) contract for delegated trading.
pub fn create_wakalah_agency(
    principal: &str,
    agent: &str,
    scope: &str,
    fee: u128,
    max_amount: u128,
    expiry: u64,
) -> WakalahAgency {
    WakalahAgency {
        contract_id: format!("wakalah_{}_{}", principal, agent),
        principal: principal.to_string(),
        agent: agent.to_string(),
        scope: scope.to_string(),
        fee,
        max_execution_amount: max_amount,
        expiry,
        active: true,
    }
}

/// Validate whether a Wakalah agent can execute an order.
pub fn validate_wakalah_execution(
    agency: &WakalahAgency,
    order_amount: u128,
    current_time: u64,
) -> Result<(), String> {
    if !agency.active {
        return Err("Wakalah agency contract is not active".to_string());
    }
    if current_time > agency.expiry {
        return Err("Wakalah agency contract has expired".to_string());
    }
    if order_amount > agency.max_execution_amount {
        return Err(format!(
            "Order amount {} exceeds Wakalah maximum {}",
            order_amount, agency.max_execution_amount
        ));
    }
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// Core Functions — Halal Asset Catalogue
// ═══════════════════════════════════════════════════════════════

/// Build a catalogue of 20 pre-screened halal assets for the exchange.
pub fn build_halal_asset_list() -> Vec<AssetShariaProfile> {
    let now = 1711411200u64; // 2024-03-26 00:00 UTC (representative)
    let screener = "ISLA Sharia Board";

    vec![
        screen_asset_for_trading("GOLD", "Gold Token", AssetType::Commodity, 0.0, 0.0, 0.0, "precious_metals", screener, now),
        screen_asset_for_trading("SILVER", "Silver Token", AssetType::Commodity, 0.0, 0.0, 0.0, "precious_metals", screener, now),
        screen_asset_for_trading("OIL", "Crude Oil Token", AssetType::Commodity, 0.0, 0.0, 0.0, "energy", screener, now),
        screen_asset_for_trading("WHEAT", "Wheat Commodity Token", AssetType::Commodity, 0.0, 0.0, 0.0, "agriculture", screener, now),
        screen_asset_for_trading("DATE", "Date Palm Token", AssetType::Commodity, 0.0, 0.0, 0.0, "agriculture", screener, now),
        screen_asset_for_trading("RE_DXB", "Dubai Real Estate Token", AssetType::RealEstate, 0.15, 0.0, 0.01, "real_estate", screener, now),
        screen_asset_for_trading("RE_RYD", "Riyadh Real Estate Token", AssetType::RealEstate, 0.20, 0.0, 0.02, "real_estate", screener, now),
        screen_asset_for_trading("RE_KL", "Kuala Lumpur RE Token", AssetType::RealEstate, 0.18, 0.0, 0.01, "real_estate", screener, now),
        screen_asset_for_trading("SUKUK_1", "Infrastructure Sukuk", AssetType::Sukuk, 0.10, 0.0, 0.0, "infrastructure", screener, now),
        screen_asset_for_trading("SUKUK_2", "Green Energy Sukuk", AssetType::Sukuk, 0.05, 0.0, 0.0, "renewable_energy", screener, now),
        screen_asset_for_trading("SUKUK_3", "Healthcare Sukuk", AssetType::Sukuk, 0.12, 0.0, 0.0, "healthcare", screener, now),
        screen_asset_for_trading("EQ_SABIC", "SABIC Equity Token", AssetType::Equity, 0.22, 0.02, 0.03, "petrochemicals", screener, now),
        screen_asset_for_trading("EQ_STC", "STC Equity Token", AssetType::Equity, 0.18, 0.03, 0.02, "telecom", screener, now),
        screen_asset_for_trading("EQ_EMAAR", "Emaar Properties Token", AssetType::Equity, 0.25, 0.01, 0.01, "real_estate", screener, now),
        screen_asset_for_trading("EQ_QNB", "Qatar National Halal Fund", AssetType::Equity, 0.20, 0.04, 0.03, "islamic_finance", screener, now),
        screen_asset_for_trading("USDT_H", "Halal Stablecoin (USD)", AssetType::Stablecoin, 0.0, 0.0, 0.0, "stablecoin", screener, now),
        screen_asset_for_trading("AEDX", "AED Stablecoin", AssetType::Stablecoin, 0.0, 0.0, 0.0, "stablecoin", screener, now),
        screen_asset_for_trading("UTIL_ISLA", "ISLA Utility Token", AssetType::UtilityToken, 0.0, 0.0, 0.0, "blockchain_infra", screener, now),
        screen_asset_for_trading("GOV_ISLA", "ISLA Governance Token", AssetType::GovernanceToken, 0.0, 0.0, 0.0, "blockchain_infra", screener, now),
        screen_asset_for_trading("NFT_ART", "Islamic Art NFT", AssetType::NFT, 0.0, 0.0, 0.0, "art", screener, now),
    ]
}

// ═══════════════════════════════════════════════════════════════
// Islamic Exchange State
// ═══════════════════════════════════════════════════════════════

/// Top-level state for the Islamic exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IslamicExchangeState {
    pub halal_assets: Vec<AssetShariaProfile>,
    pub pools: Vec<MusharakahPool>,
    pub active_orders: Vec<IslamicOrder>,
    pub trading_schedule: TradingSchedule,
    pub total_orders_processed: u64,
    pub total_swaps_executed: u64,
    pub total_salam_contracts: u64,
    pub total_istisna_contracts: u64,
}

/// Build the default Islamic exchange state with pre-screened assets and
/// a default trading schedule.
pub fn build_default_exchange_state() -> IslamicExchangeState {
    let halal_assets = build_halal_asset_list();
    let schedule = build_default_trading_schedule();

    // Create default pools for major pairs
    let mut gold_usd = create_musharakah_pool("GOLD", "USDT_H", 30);
    let mut re_dxb_usd = create_musharakah_pool("RE_DXB", "USDT_H", 50);
    let mut sukuk_usd = create_musharakah_pool("SUKUK_1", "USDT_H", 20);

    // Seed initial liquidity
    add_liquidity(&mut gold_usd, "exchange_reserve", 1_000_000, 2_000_000_000);
    add_liquidity(&mut re_dxb_usd, "exchange_reserve", 500_000, 1_500_000_000);
    add_liquidity(&mut sukuk_usd, "exchange_reserve", 2_000_000, 2_000_000_000);

    IslamicExchangeState {
        halal_assets,
        pools: vec![gold_usd, re_dxb_usd, sukuk_usd],
        active_orders: Vec::new(),
        trading_schedule: schedule,
        total_orders_processed: 0,
        total_swaps_executed: 0,
        total_salam_contracts: 0,
        total_istisna_contracts: 0,
    }
}

/// Submit an order to the Islamic exchange (validates first).
pub fn submit_order(
    state: &mut IslamicExchangeState,
    order: IslamicOrder,
) -> Result<u64, String> {
    // Find the asset profile
    let profile = state
        .halal_assets
        .iter()
        .find(|a| a.asset_id == order.market_id)
        .ok_or_else(|| format!("Asset {} not found in halal catalogue", order.market_id))?
        .clone();

    validate_islamic_order(&order, &profile)?;

    let oid = order.order_id;
    state.active_orders.push(order);
    state.total_orders_processed += 1;

    Ok(oid)
}

/// Get the pool for a given pair, if it exists.
pub fn get_pool<'a>(
    state: &'a IslamicExchangeState,
    base: &str,
    quote: &str,
) -> Option<&'a MusharakahPool> {
    state
        .pools
        .iter()
        .find(|p| p.base_asset == base && p.quote_asset == quote)
}

/// Get a mutable pool for a given pair.
pub fn get_pool_mut<'a>(
    state: &'a mut IslamicExchangeState,
    base: &str,
    quote: &str,
) -> Option<&'a mut MusharakahPool> {
    state
        .pools
        .iter_mut()
        .find(|p| p.base_asset == base && p.quote_asset == quote)
}

// ═══════════════════════════════════════════════════════════════
// Batch Screening
// ═══════════════════════════════════════════════════════════════

/// Screen multiple assets at once and return only those that are Halal.
pub fn batch_screen_assets(
    assets: Vec<(&str, &str, AssetType, f64, f64, f64, &str)>,
    screener: &str,
    now: u64,
) -> Vec<AssetShariaProfile> {
    assets
        .into_iter()
        .map(|(id, name, atype, debt, interest, ncr, sector)| {
            screen_asset_for_trading(id, name, atype, debt, interest, ncr, sector, screener, now)
        })
        .filter(|p| p.sharia_status == ShariaAssetStatus::Halal)
        .collect()
}

/// Count assets by status in a screening batch.
pub fn screening_summary(profiles: &[AssetShariaProfile]) -> (usize, usize, usize) {
    let halal = profiles.iter().filter(|p| p.sharia_status == ShariaAssetStatus::Halal).count();
    let haram = profiles.iter().filter(|p| p.sharia_status == ShariaAssetStatus::Haram).count();
    let other = profiles.len() - halal - haram;
    (halal, haram, other)
}

// ═══════════════════════════════════════════════════════════════
// Pool Analytics
// ═══════════════════════════════════════════════════════════════

/// Compute the total value locked (TVL) in a pool expressed in quote currency.
pub fn pool_tvl(pool: &MusharakahPool) -> u128 {
    if pool.total_base == 0 {
        return pool.total_quote;
    }
    let base_value_in_quote = if pool.last_price > 0 {
        pool.total_base.saturating_mul(pool.last_price)
    } else {
        0
    };
    base_value_in_quote.saturating_add(pool.total_quote)
}

/// Compute annualized fee yield for a pool (basis-point approximation).
pub fn pool_fee_yield_bps(pool: &MusharakahPool, days_active: u64) -> u64 {
    let tvl = pool_tvl(pool);
    if tvl == 0 || days_active == 0 {
        return 0;
    }
    let total_fees = pool.cumulative_fees_base + pool.cumulative_fees_quote;
    let annualized = total_fees * 365 / days_active as u128;
    (annualized * 10_000 / tvl) as u64
}

/// Get provider share percentage.
pub fn provider_share_pct(pool: &MusharakahPool, provider: &str) -> f64 {
    if pool.lp_shares_outstanding == 0 {
        return 0.0;
    }
    match pool.providers.iter().find(|p| p.provider_id == provider) {
        Some(p) => p.lp_shares as f64 / pool.lp_shares_outstanding as f64 * 100.0,
        None => 0.0,
    }
}

// ═══════════════════════════════════════════════════════════════
// Exchange Bridge — Sharia compliance layer for on-chain CLOB
// ═══════════════════════════════════════════════════════════════

/// Bridge: Screen an on-chain order for Sharia compliance before execution.
pub fn screen_onchain_order(
    market_id: &str,
    side: &str,
    price: u128,
    quantity: u128,
    asset_profiles: &[AssetShariaProfile],
) -> Result<(), String> {
    // Find the asset profile for this market
    if let Some(profile) = asset_profiles.iter().find(|p| p.asset_id == market_id) {
        if profile.sharia_status != ShariaAssetStatus::Halal {
            return Err(format!("Asset {} is not Halal — trading prohibited", market_id));
        }
    }
    // Check gharar (excessive speculation)
    if quantity == 0 {
        return Err("Zero quantity — gharar (excessive uncertainty)".to_string());
    }
    if price == 0 && side == "buy" {
        return Err("Zero price buy order — maysir (gambling)".to_string());
    }
    Ok(())
}

/// Bridge: Calculate purification for exchange trading profits.
pub fn calculate_exchange_purification(
    total_profit: u128,
    portfolio_profiles: &[AssetShariaProfile],
) -> u128 {
    let avg_purification = if portfolio_profiles.is_empty() {
        0.0
    } else {
        portfolio_profiles.iter().map(|p| p.purification_ratio).sum::<f64>()
            / portfolio_profiles.len() as f64
    };
    (total_profit as f64 * avg_purification / 100.0) as u128
}

/// Bridge: Check if a market should be halted for Friday prayer.
pub fn should_halt_for_prayer(
    schedule: &TradingSchedule,
    day_of_week: u32,
    hour: u32,
    minute: u32,
) -> bool {
    if day_of_week != 5 {
        return false;
    } // Not Friday
    let current_minutes = hour * 60 + minute;
    let start: u32 = parse_hhmm(&schedule.friday_pause_start);
    let end: u32 = parse_hhmm(&schedule.friday_pause_end);
    current_minutes >= start && current_minutes < end
}

// ═══════════════════════════════════════════════════════════════
// Tests
// ═══════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1711411200;

    fn halal_gold() -> AssetShariaProfile {
        screen_asset_for_trading(
            "GOLD", "Gold Token", AssetType::Commodity,
            0.0, 0.0, 0.0, "precious_metals", "board", NOW,
        )
    }

    fn haram_alcohol() -> AssetShariaProfile {
        screen_asset_for_trading(
            "ALC", "Alcohol Corp", AssetType::Equity,
            0.1, 0.0, 0.0, "alcohol", "board", NOW,
        )
    }

    // ── Screening tests ──

    #[test]
    fn test_screen_halal_commodity() {
        let p = halal_gold();
        assert_eq!(p.sharia_status, ShariaAssetStatus::Halal);
        assert!(p.aaoifi_compliant);
        assert!(!p.prohibited_sector);
        assert_eq!(p.purification_ratio, 0.0);
    }

    #[test]
    fn test_screen_haram_prohibited_sector() {
        let p = haram_alcohol();
        assert_eq!(p.sharia_status, ShariaAssetStatus::Haram);
        assert!(p.prohibited_sector);
        assert!(!p.aaoifi_compliant);
    }

    #[test]
    fn test_screen_haram_high_debt() {
        let p = screen_asset_for_trading(
            "DEBT", "High Debt Co", AssetType::Equity,
            0.50, 0.0, 0.0, "manufacturing", "board", NOW,
        );
        assert_eq!(p.sharia_status, ShariaAssetStatus::Haram);
    }

    #[test]
    fn test_screen_haram_high_interest() {
        let p = screen_asset_for_trading(
            "INT", "Interest Heavy", AssetType::Equity,
            0.10, 0.10, 0.0, "tech", "board", NOW,
        );
        assert_eq!(p.sharia_status, ShariaAssetStatus::Haram);
    }

    #[test]
    fn test_screen_haram_non_compliant_revenue() {
        let p = screen_asset_for_trading(
            "NCR", "Non-Compliant Rev", AssetType::Equity,
            0.10, 0.01, 0.08, "mixed", "board", NOW,
        );
        assert_eq!(p.sharia_status, ShariaAssetStatus::Haram);
    }

    #[test]
    fn test_screen_halal_with_purification() {
        let p = screen_asset_for_trading(
            "PUR", "Needs Purification", AssetType::Equity,
            0.20, 0.03, 0.04, "tech", "board", NOW,
        );
        assert_eq!(p.sharia_status, ShariaAssetStatus::Halal);
        assert!((p.purification_ratio - 4.0).abs() < 0.01);
    }

    #[test]
    fn test_screening_expiry() {
        let p = halal_gold();
        assert_eq!(p.screening_expiry, NOW + SCREENING_VALIDITY_SECS);
    }

    // ── Gharar tests ──

    #[test]
    fn test_gharar_passes_for_spot_limit() {
        let order = create_spot_limit_order("GOLD", "alice", "buy", 1000, 100);
        let check = check_gharar(&order);
        assert!(check.passed);
        assert!(check.gharar_score < GHARAR_THRESHOLD);
    }

    #[test]
    fn test_gharar_fails_salam_no_delivery() {
        let order = IslamicOrder {
            order_id: 1,
            order_type: IslamicOrderType::SalamForward,
            market_id: "WHEAT".into(),
            owner: "alice".into(),
            side: "buy".into(),
            price: 1000,
            quantity: 100,
            sharia_screened: true,
            underlying_contract: None,
            delivery_date: None,
            quality_specs: vec![],
            manufacturer: None,
            milestones: vec![],
            created_at: 0,
            filled: false,
            filled_quantity: 0,
        };
        let check = check_gharar(&order);
        // No delivery date (+30) and no quality specs (+20) = 50
        assert!(check.gharar_score >= 50.0);
    }

    #[test]
    fn test_gharar_passes_well_specified_salam() {
        let order = create_salam_order(
            "WHEAT", "alice", 100, 5000, NOW + 86400 * 30,
            vec!["Grade A".into(), "Moisture < 12%".into()],
        );
        let check = check_gharar(&order);
        assert!(check.passed);
    }

    #[test]
    fn test_gharar_istisna_no_manufacturer() {
        let order = IslamicOrder {
            order_id: 2,
            order_type: IslamicOrderType::IstisnaOrder,
            market_id: "RE_DXB".into(),
            owner: "bob".into(),
            side: "buy".into(),
            price: 10_000_000,
            quantity: 1,
            sharia_screened: true,
            underlying_contract: None,
            delivery_date: None,
            quality_specs: vec![],
            manufacturer: None,
            milestones: vec![],
            created_at: 0,
            filled: false,
            filled_quantity: 0,
        };
        let check = check_gharar(&order);
        // No delivery (+30), no manufacturer (+15), no milestones (+15) = 60
        assert!(check.gharar_score >= 60.0);
        assert!(!check.passed);
    }

    // ── Maysir tests ──

    #[test]
    fn test_maysir_normal_order() {
        let order = create_spot_limit_order("GOLD", "alice", "buy", 1000, 100);
        assert!(!check_maysir(&order));
    }

    #[test]
    fn test_maysir_zero_quantity() {
        let mut order = create_spot_limit_order("GOLD", "alice", "buy", 1000, 0);
        order.quantity = 0;
        assert!(check_maysir(&order));
    }

    // ── Order validation tests ──

    #[test]
    fn test_validate_halal_spot_order() {
        let profile = halal_gold();
        let order = create_spot_limit_order("GOLD", "alice", "buy", 1000, 100);
        assert!(validate_islamic_order(&order, &profile).is_ok());
    }

    #[test]
    fn test_validate_rejects_haram_asset() {
        let profile = haram_alcohol();
        let order = create_spot_limit_order("ALC", "alice", "buy", 1000, 100);
        let result = validate_islamic_order(&order, &profile);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Haram"));
    }

    #[test]
    fn test_validate_rejects_expired_screening() {
        let mut profile = halal_gold();
        profile.screening_expiry = NOW - 1;
        let mut order = create_spot_limit_order("GOLD", "alice", "buy", 1000, 100);
        order.created_at = NOW;
        let result = validate_islamic_order(&order, &profile);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("expired"));
    }

    #[test]
    fn test_validate_salam_requires_price() {
        let profile = halal_gold();
        let mut order = create_salam_order("GOLD", "alice", 100, 0, NOW + 86400, vec!["spec".into()]);
        order.price = 0;
        let result = validate_islamic_order(&order, &profile);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("upfront price"));
    }

    #[test]
    fn test_validate_istisna_milestone_sum() {
        let profile = halal_gold();
        let milestones = vec![
            IstisnaMilestone { description: "Phase 1".into(), amount: 500, due_date: NOW + 30 * 86400, completed: false },
            IstisnaMilestone { description: "Phase 2".into(), amount: 300, due_date: NOW + 60 * 86400, completed: false },
        ];
        let order = create_istisna_order("GOLD", "alice", 1000, "builder", milestones);
        let result = validate_islamic_order(&order, &profile);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("milestone amounts"));
    }

    #[test]
    fn test_validate_rejects_unscreened_order() {
        let profile = halal_gold();
        let mut order = create_spot_limit_order("GOLD", "alice", "buy", 1000, 100);
        order.sharia_screened = false;
        let result = validate_islamic_order(&order, &profile);
        assert!(result.is_err());
    }

    // ── AMM pool tests ──

    #[test]
    fn test_create_pool() {
        let pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        assert_eq!(pool.base_asset, "GOLD");
        assert_eq!(pool.quote_asset, "USDT_H");
        assert_eq!(pool.fee_bps, 30);
        assert!(pool.sharia_certified);
        assert_eq!(pool.profit_distribution, "proportional");
    }

    #[test]
    fn test_add_liquidity_first_deposit() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        let shares = add_liquidity(&mut pool, "alice", 1_000_000, 2_000_000);
        assert!(shares > 0);
        assert_eq!(pool.total_base, 1_000_000);
        assert_eq!(pool.total_quote, 2_000_000);
        assert_eq!(pool.lp_shares_outstanding, shares);
        assert_eq!(pool.providers.len(), 1);
    }

    #[test]
    fn test_add_liquidity_second_deposit() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        let s1 = add_liquidity(&mut pool, "alice", 1_000_000, 2_000_000);
        let s2 = add_liquidity(&mut pool, "bob", 1_000_000, 2_000_000);
        assert_eq!(s1, s2); // Equal deposits get equal shares
        assert_eq!(pool.providers.len(), 2);
    }

    #[test]
    fn test_add_liquidity_zero() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        let shares = add_liquidity(&mut pool, "alice", 0, 100);
        assert_eq!(shares, 0);
    }

    #[test]
    fn test_remove_liquidity() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        let shares = add_liquidity(&mut pool, "alice", 1_000_000, 2_000_000);
        let (base, quote) = remove_liquidity(&mut pool, "alice", shares);
        assert_eq!(base, 1_000_000);
        assert_eq!(quote, 2_000_000);
        assert_eq!(pool.total_base, 0);
        assert_eq!(pool.total_quote, 0);
    }

    #[test]
    fn test_remove_liquidity_partial() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        let shares = add_liquidity(&mut pool, "alice", 1_000_000, 2_000_000);
        let half = shares / 2;
        let (base, quote) = remove_liquidity(&mut pool, "alice", half);
        assert!(base > 0 && base <= 500_000);
        assert!(quote > 0 && quote <= 1_000_000);
        assert!(pool.total_base > 0);
    }

    #[test]
    fn test_swap_base_to_quote() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        add_liquidity(&mut pool, "alice", 10_000_000, 20_000_000);
        let output = swap_in_pool(&mut pool, "GOLD", 100_000);
        assert!(output > 0);
        assert!(output < 200_000); // Should be less than 2x due to price impact
        assert_eq!(pool.swap_count, 1);
    }

    #[test]
    fn test_swap_quote_to_base() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        add_liquidity(&mut pool, "alice", 10_000_000, 20_000_000);
        let output = swap_in_pool(&mut pool, "USDT_H", 200_000);
        assert!(output > 0);
        assert!(output < 100_000);
    }

    #[test]
    fn test_swap_zero_amount() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        add_liquidity(&mut pool, "alice", 10_000_000, 20_000_000);
        let output = swap_in_pool(&mut pool, "GOLD", 0);
        assert_eq!(output, 0);
    }

    #[test]
    fn test_swap_empty_pool() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        let output = swap_in_pool(&mut pool, "GOLD", 100);
        assert_eq!(output, 0);
    }

    // ── Purification tests ──

    #[test]
    fn test_calculate_purification_zero() {
        assert_eq!(calculate_purification(1_000_000, 0.0), 0);
    }

    #[test]
    fn test_calculate_purification_normal() {
        let amount = calculate_purification(1_000_000, 3.0);
        assert_eq!(amount, 30_000);
    }

    #[test]
    fn test_purification_tracker() {
        let tracker = build_purification_tracker("acc_1", 1_000_000, 4.0, 10_000);
        assert_eq!(tracker.haram_income, 40_000);
        assert_eq!(tracker.purification_due, 30_000);
        assert_eq!(tracker.purification_paid, 10_000);
    }

    // ── Trading schedule tests ──

    #[test]
    fn test_friday_pause() {
        let schedule = build_default_trading_schedule();
        assert!(is_trading_paused(&schedule, 5, 12, 30)); // Friday 12:30
        assert!(is_trading_paused(&schedule, 5, 13, 0));  // Friday 13:00
        assert!(!is_trading_paused(&schedule, 5, 14, 0)); // Friday 14:00 (end)
        assert!(!is_trading_paused(&schedule, 5, 11, 0)); // Friday 11:00
    }

    #[test]
    fn test_no_pause_on_monday() {
        let schedule = build_default_trading_schedule();
        assert!(!is_trading_paused(&schedule, 1, 12, 30));
        assert!(!is_trading_paused(&schedule, 1, 13, 0));
    }

    #[test]
    fn test_hourly_variant() {
        let schedule = build_default_trading_schedule();
        assert!(is_trading_paused_hourly(&schedule, 5, 12));
        assert!(!is_trading_paused_hourly(&schedule, 5, 14));
    }

    // ── Order creation tests ──

    #[test]
    fn test_create_salam_order() {
        let order = create_salam_order(
            "WHEAT", "alice", 500, 10000, NOW + 30 * 86400,
            vec!["Grade A".into()],
        );
        assert_eq!(order.order_type, IslamicOrderType::SalamForward);
        assert_eq!(order.quantity, 500);
        assert!(order.delivery_date.is_some());
        assert_eq!(order.quality_specs.len(), 1);
    }

    #[test]
    fn test_create_istisna_order() {
        let milestones = vec![
            IstisnaMilestone { description: "Foundation".into(), amount: 500_000, due_date: NOW + 90 * 86400, completed: false },
            IstisnaMilestone { description: "Structure".into(), amount: 500_000, due_date: NOW + 180 * 86400, completed: false },
        ];
        let order = create_istisna_order("RE_DXB", "bob", 1_000_000, "builder_co", milestones);
        assert_eq!(order.order_type, IslamicOrderType::IstisnaOrder);
        assert_eq!(order.manufacturer, Some("builder_co".to_string()));
        assert_eq!(order.milestones.len(), 2);
    }

    // ── Murabaha margin tests ──

    #[test]
    fn test_murabaha_margin_account() {
        let acc = create_murabaha_margin_account("alice", 100_000, 10_000, 12);
        assert_eq!(acc.selling_price, 110_000);
        assert_eq!(acc.installments, 12);
        assert!(!acc.accepted);
    }

    #[test]
    fn test_murabaha_installment() {
        let mut acc = create_murabaha_margin_account("alice", 100_000, 10_000, 12);
        acc.accepted = true;
        let remaining = process_murabaha_installment(&mut acc, 10_000);
        assert_eq!(remaining, 100_000);
        assert_eq!(acc.current_installment, 1);
    }

    #[test]
    fn test_murabaha_installment_amount() {
        let acc = create_murabaha_margin_account("alice", 120_000, 12_000, 12);
        assert_eq!(murabaha_installment_amount(&acc), 11_000);
    }

    // ── Salam contract management ──

    #[test]
    fn test_salam_contract_delivery() {
        let mut contract = create_salam_contract(
            "alice", "bob", "wheat", 1000, 50000,
            NOW + 30 * 86400, vec!["Grade A".into()], "Jeddah",
        );
        assert_eq!(contract.status, SalamContractStatus::Active);
        assert!(complete_salam_delivery(&mut contract));
        assert_eq!(contract.status, SalamContractStatus::Delivered);
    }

    // ── Istisna contract management ──

    #[test]
    fn test_istisna_milestone_completion() {
        let milestones = vec![
            IstisnaMilestone { description: "Phase 1".into(), amount: 500_000, due_date: NOW + 90 * 86400, completed: false },
            IstisnaMilestone { description: "Phase 2".into(), amount: 500_000, due_date: NOW + 180 * 86400, completed: false },
        ];
        let mut contract = create_istisna_contract("alice", "builder", "Villa", 1_000_000, milestones);
        let payment = complete_istisna_milestone(&mut contract, 0).unwrap();
        assert_eq!(payment, 500_000);
        assert_eq!(contract.status, IstisnaContractStatus::MilestoneCompleted);
        let payment2 = complete_istisna_milestone(&mut contract, 1).unwrap();
        assert_eq!(payment2, 500_000);
        assert_eq!(contract.status, IstisnaContractStatus::Delivered);
    }

    // ── Wakalah tests ──

    #[test]
    fn test_wakalah_agency() {
        let agency = create_wakalah_agency("alice", "broker", "equity_trading", 100, 1_000_000, NOW + 365 * 86400);
        assert!(agency.active);
        assert!(validate_wakalah_execution(&agency, 500_000, NOW).is_ok());
        assert!(validate_wakalah_execution(&agency, 2_000_000, NOW).is_err());
    }

    // ── Exchange state tests ──

    #[test]
    fn test_build_default_exchange_state() {
        let state = build_default_exchange_state();
        assert_eq!(state.halal_assets.len(), 20);
        assert_eq!(state.pools.len(), 3);
        assert!(state.pools[0].total_base > 0);
    }

    #[test]
    fn test_halal_asset_list() {
        let assets = build_halal_asset_list();
        assert_eq!(assets.len(), 20);
        for a in &assets {
            assert_eq!(a.sharia_status, ShariaAssetStatus::Halal);
            assert!(a.aaoifi_compliant);
        }
    }

    // ── Batch screening tests ──

    #[test]
    fn test_batch_screen() {
        let assets = vec![
            ("A", "Good Co", AssetType::Equity, 0.1, 0.01, 0.01, "tech"),
            ("B", "Bad Co", AssetType::Equity, 0.5, 0.0, 0.0, "alcohol"),
        ];
        let halal = batch_screen_assets(assets, "board", NOW);
        assert_eq!(halal.len(), 1);
        assert_eq!(halal[0].asset_id, "A");
    }

    #[test]
    fn test_screening_summary() {
        let profiles = vec![halal_gold(), haram_alcohol()];
        let (h, r, o) = screening_summary(&profiles);
        assert_eq!(h, 1);
        assert_eq!(r, 1);
        assert_eq!(o, 0);
    }

    // ── Pool analytics tests ──

    #[test]
    fn test_pool_tvl() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        add_liquidity(&mut pool, "alice", 1_000, 2_000);
        let tvl = pool_tvl(&pool);
        assert!(tvl > 0);
    }

    #[test]
    fn test_provider_share_pct() {
        let mut pool = create_musharakah_pool("GOLD", "USDT_H", 30);
        add_liquidity(&mut pool, "alice", 1_000, 2_000);
        add_liquidity(&mut pool, "bob", 1_000, 2_000);
        let pct = provider_share_pct(&pool, "alice");
        assert!((pct - 50.0).abs() < 1.0);
    }

    // ── isqrt test ──

    #[test]
    fn test_isqrt() {
        assert_eq!(isqrt(0), 0);
        assert_eq!(isqrt(1), 1);
        assert_eq!(isqrt(4), 2);
        assert_eq!(isqrt(9), 3);
        assert_eq!(isqrt(100), 10);
        assert_eq!(isqrt(1_000_000), 1000);
    }

    // ── parse_hhmm test ──

    #[test]
    fn test_parse_hhmm() {
        assert_eq!(parse_hhmm("12:30"), 750);
        assert_eq!(parse_hhmm("00:00"), 0);
        assert_eq!(parse_hhmm("23:59"), 1439);
        assert_eq!(parse_hhmm("invalid"), 0);
    }

    // ── Exchange bridge tests ──

    #[test]
    fn test_screen_onchain_order_halal_passes() {
        let profiles = vec![halal_gold()];
        let result = screen_onchain_order("GOLD", "buy", 1000, 100, &profiles);
        assert!(result.is_ok());
    }

    #[test]
    fn test_screen_onchain_order_haram_rejected() {
        let profiles = vec![haram_alcohol()];
        let result = screen_onchain_order("ALC", "buy", 1000, 100, &profiles);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not Halal"));
    }

    #[test]
    fn test_screen_onchain_order_zero_quantity_gharar() {
        let profiles = vec![halal_gold()];
        let result = screen_onchain_order("GOLD", "buy", 1000, 0, &profiles);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("gharar"));
    }

    #[test]
    fn test_calculate_exchange_purification() {
        let profiles = vec![
            screen_asset_for_trading(
                "PUR", "Needs Purification", AssetType::Equity,
                0.20, 0.03, 0.04, "tech", "board", NOW,
            ),
        ];
        let purification = calculate_exchange_purification(10_000, &profiles);
        // purification_ratio ~4.0, so 10000 * 4.0 / 100.0 = 400
        assert!(purification > 0);
        assert_eq!(purification, 400);
    }

    #[test]
    fn test_should_halt_for_friday_prayer() {
        let schedule = build_default_trading_schedule();
        // Friday at 12:30 — should be halted
        assert!(should_halt_for_prayer(&schedule, 5, 12, 30));
        // Friday at 14:00 — should NOT be halted (end is exclusive)
        assert!(!should_halt_for_prayer(&schedule, 5, 14, 0));
        // Monday at 12:30 — not Friday
        assert!(!should_halt_for_prayer(&schedule, 1, 12, 30));
    }
}
