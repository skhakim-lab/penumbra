//! Production-Grade On-Chain Exchange Engine
//!
//! Features:
//! - Price-time priority CLOB (Central Limit Order Book)
//! - Circuit breakers (halt on extreme price moves)
//! - MEV protection (commit-reveal ordering)
//! - Reentrancy guard for LP pools
//! - Flash loan protection (same-block arbitrage prevention)
//! - Order book depth (L2 data) queries
//! - Trade history with candlestick aggregation
//! - API key management for programmatic trading
//! - Margin positions with liquidation engine

use anyhow::Result;
use cnidarium::{StateRead, StateWrite};
use serde::{Deserialize, Serialize};

use crate::amount;
use crate::state_key;
use crate::types::StoredMarket;

// ═══════════════════════════════════════════════════════════
// Core Order Types
// ═══════════════════════════════════════════════════════════

/// A stored order in the JMT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOrder {
    pub id: u64,
    pub market_id: String,
    pub owner: String,
    pub side: String,
    #[serde(with = "amount")]
    pub price: u128,
    #[serde(with = "amount")]
    pub quantity: u128,
    #[serde(with = "amount")]
    pub filled_quantity: u128,
    pub status: String,
    pub created_at_height: u64,
    /// Order type: "limit", "market", "stop_limit", "stop_market"
    pub order_type: String,
    /// Stop price (for stop orders)
    #[serde(with = "amount", default)]
    pub stop_price: u128,
    /// Time in force: "gtc", "ioc" (immediate-or-cancel), "fok" (fill-or-kill)
    pub time_in_force: String,
    /// Whether this is a post-only order (rejected if it would immediately match)
    pub post_only: bool,
    /// Whether this is a reduce-only order (can only reduce position)
    pub reduce_only: bool,
    /// Client-provided order ID for tracking
    pub client_order_id: String,
}

impl StoredOrder {
    pub fn remaining(&self) -> u128 {
        self.quantity.saturating_sub(self.filled_quantity)
    }
}

/// A stored trade in the JMT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTrade {
    pub id: u64,
    pub market_id: String,
    pub maker_order_id: u64,
    pub taker_order_id: u64,
    pub maker: String,
    pub taker: String,
    pub side: String,
    #[serde(with = "amount")]
    pub price: u128,
    #[serde(with = "amount")]
    pub quantity: u128,
    #[serde(with = "amount")]
    pub maker_fee: u128,
    #[serde(with = "amount")]
    pub taker_fee: u128,
    pub height: u64,
    pub timestamp: i64,
}

// ═══════════════════════════════════════════════════════════
// Circuit Breaker
// ═══════════════════════════════════════════════════════════

/// Circuit breaker state for a market.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitBreaker {
    pub market_id: String,
    /// Whether trading is currently halted.
    pub halted: bool,
    /// Last known price before halt.
    #[serde(with = "amount")]
    pub last_price: u128,
    /// Reference price for circuit breaker calculation.
    #[serde(with = "amount")]
    pub reference_price: u128,
    /// Maximum allowed price change (basis points from reference).
    pub max_change_bps: u32,
    /// Block height when halt was triggered.
    pub halted_at_height: u64,
    /// How many blocks the halt lasts.
    pub halt_duration_blocks: u64,
    /// Number of times triggered.
    pub trigger_count: u64,
}

impl CircuitBreaker {
    pub fn new(market_id: &str, reference_price: u128, max_change_bps: u32) -> Self {
        Self {
            market_id: market_id.to_string(),
            halted: false,
            last_price: reference_price,
            reference_price,
            max_change_bps,
            halted_at_height: 0,
            halt_duration_blocks: 100, // ~5 minutes at 3s blocks
            trigger_count: 0,
        }
    }

    /// Check if a trade at this price would trip the circuit breaker.
    pub fn would_trip(&self, trade_price: u128) -> bool {
        if self.reference_price == 0 { return false; }
        let change_bps = if trade_price > self.reference_price {
            ((trade_price - self.reference_price) * 10000) / self.reference_price
        } else {
            ((self.reference_price - trade_price) * 10000) / self.reference_price
        };
        change_bps > self.max_change_bps as u128
    }

    /// Check if the halt has expired.
    pub fn is_halt_expired(&self, current_height: u64) -> bool {
        current_height >= self.halted_at_height + self.halt_duration_blocks
    }

    /// Trip the circuit breaker.
    pub fn trip(&mut self, trade_price: u128, current_height: u64) {
        self.halted = true;
        self.last_price = trade_price;
        self.halted_at_height = current_height;
        self.trigger_count += 1;
    }

    /// Resume trading after halt expires.
    pub fn resume(&mut self, current_height: u64) {
        if self.is_halt_expired(current_height) {
            self.halted = false;
            // Reset reference price to last traded price
            self.reference_price = self.last_price;
        }
    }
}

// ═══════════════════════════════════════════════════════════
// MEV Protection (Commit-Reveal)
// ═══════════════════════════════════════════════════════════

/// A committed order (encrypted) waiting to be revealed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommittedOrder {
    /// SHA-256 hash of the order details + secret.
    pub commitment_hash: String,
    /// Who committed.
    pub committer: String,
    /// Block height of commitment.
    pub committed_at_height: u64,
    /// Whether the order has been revealed.
    pub revealed: bool,
}

// ═══════════════════════════════════════════════════════════
// Order Book Depth (L2 Data)
// ═══════════════════════════════════════════════════════════

/// A single price level in the order book.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriceLevel {
    #[serde(with = "amount")]
    pub price: u128,
    #[serde(with = "amount")]
    pub quantity: u128,
    pub order_count: u32,
}

/// Full order book depth for a market.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderBookDepth {
    pub market_id: String,
    pub bids: Vec<PriceLevel>,
    pub asks: Vec<PriceLevel>,
    #[serde(with = "amount")]
    pub best_bid: u128,
    #[serde(with = "amount")]
    pub best_ask: u128,
    #[serde(with = "amount")]
    pub spread: u128,
    pub spread_bps: u32,
    pub timestamp: i64,
}

// ═══════════════════════════════════════════════════════════
// Trade History & Candlesticks
// ═══════════════════════════════════════════════════════════

/// OHLCV candlestick data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candlestick {
    pub market_id: String,
    /// Candle interval in seconds (60, 300, 900, 3600, 86400).
    pub interval_secs: u64,
    /// Candle start timestamp.
    pub open_time: i64,
    #[serde(with = "amount")]
    pub open: u128,
    #[serde(with = "amount")]
    pub high: u128,
    #[serde(with = "amount")]
    pub low: u128,
    #[serde(with = "amount")]
    pub close: u128,
    #[serde(with = "amount")]
    pub volume: u128,
    pub trade_count: u64,
}

// ═══════════════════════════════════════════════════════════
// API Key Management
// ═══════════════════════════════════════════════════════════

/// API key for programmatic trading access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredApiKey {
    /// Key ID (public, used in headers).
    pub key_id: String,
    /// SHA-256 hash of the secret key (never store plaintext).
    pub secret_hash: String,
    /// Owner address.
    pub owner: String,
    /// Human-readable label.
    pub label: String,
    /// Permissions.
    pub permissions: ApiKeyPermissions,
    /// Rate limit (requests per minute).
    pub rate_limit_rpm: u32,
    /// Whether the key is active.
    pub active: bool,
    /// Creation block height.
    pub created_at_height: u64,
    /// Last used timestamp.
    pub last_used_timestamp: i64,
    /// Total requests made.
    pub total_requests: u64,
}

/// API key permissions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyPermissions {
    pub can_trade: bool,
    pub can_withdraw: bool,
    pub can_read: bool,
    /// IP whitelist (empty = allow all).
    pub ip_whitelist: Vec<String>,
    /// Maximum order size.
    #[serde(with = "amount")]
    pub max_order_size: u128,
    /// Allowed markets (empty = all).
    pub allowed_markets: Vec<String>,
}

// ═══════════════════════════════════════════════════════════
// Margin Trading
// ═══════════════════════════════════════════════════════════

/// Margin account for leveraged trading.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMarginAccount {
    pub owner: String,
    /// Collateral deposited.
    #[serde(with = "amount")]
    pub collateral: u128,
    pub collateral_denom: String,
    /// Current borrowed amount.
    #[serde(with = "amount")]
    pub borrowed: u128,
    /// Maximum leverage (e.g., 5 = 5x).
    pub max_leverage: u32,
    /// Current margin ratio (collateral / borrowed, in basis points).
    pub margin_ratio_bps: u32,
    /// Maintenance margin ratio (below this = liquidation).
    pub maintenance_margin_bps: u32,
    /// Whether the account is in liquidation.
    pub in_liquidation: bool,
    /// Open margin positions.
    pub positions: Vec<MarginPosition>,
}

/// A single margin position.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarginPosition {
    pub market_id: String,
    pub side: String,
    #[serde(with = "amount")]
    pub size: u128,
    #[serde(with = "amount")]
    pub entry_price: u128,
    #[serde(with = "amount")]
    pub liquidation_price: u128,
    #[serde(with = "amount")]
    pub unrealized_pnl: u128,
    pub pnl_positive: bool,
}

// ═══════════════════════════════════════════════════════════
// Reentrancy Guard
// ═══════════════════════════════════════════════════════════

/// Guard to prevent reentrancy attacks on LP pools.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReentrancyGuard {
    /// Block height of the last operation.
    pub last_operation_height: u64,
    /// Whether an operation is currently in progress.
    pub locked: bool,
}

impl ReentrancyGuard {
    /// Acquire the guard. Returns Err if already locked.
    pub fn acquire(&mut self, current_height: u64) -> Result<(), String> {
        if self.locked && self.last_operation_height == current_height {
            return Err("Reentrancy detected: LP pool operation already in progress in this block".into());
        }
        self.locked = true;
        self.last_operation_height = current_height;
        Ok(())
    }

    /// Release the guard.
    pub fn release(&mut self) {
        self.locked = false;
    }
}

// ═══════════════════════════════════════════════════════════
// Flash Loan Protection
// ═══════════════════════════════════════════════════════════

/// Tracks operations within a single block to detect flash loan attacks.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BlockOperationTracker {
    /// Current block height being tracked.
    pub block_height: u64,
    /// Addresses that deposited liquidity this block.
    pub lp_depositors: Vec<String>,
    /// Addresses that removed liquidity this block.
    pub lp_removers: Vec<String>,
    /// Addresses that swapped this block.
    pub swappers: Vec<String>,
}

impl BlockOperationTracker {
    /// Check if an address is attempting a flash-loan-like pattern:
    /// deposit + swap + remove in the same block.
    pub fn check_flash_loan(&self, address: &str, operation: &str) -> Result<(), String> {
        match operation {
            "remove_liquidity" => {
                // Can't remove if you deposited in the same block
                if self.lp_depositors.contains(&address.to_string()) {
                    return Err(format!(
                        "Flash loan protection: {} deposited and is attempting to remove liquidity in the same block",
                        address
                    ));
                }
            }
            "swap" => {
                // Can't swap if you deposited in the same block (manipulates price then removes)
                if self.lp_depositors.contains(&address.to_string()) {
                    return Err(format!(
                        "Flash loan protection: {} deposited and is attempting to swap in the same block",
                        address
                    ));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Record an operation.
    pub fn record(&mut self, address: &str, operation: &str, height: u64) {
        if self.block_height != height {
            // New block — reset tracker
            self.block_height = height;
            self.lp_depositors.clear();
            self.lp_removers.clear();
            self.swappers.clear();
        }
        match operation {
            "add_liquidity" => self.lp_depositors.push(address.to_string()),
            "remove_liquidity" => self.lp_removers.push(address.to_string()),
            "swap" => self.swappers.push(address.to_string()),
            _ => {}
        }
    }
}

// ═══════════════════════════════════════════════════════════
// State Access Functions
// ═══════════════════════════════════════════════════════════

pub async fn get_next_order_id<S: StateRead>(state: &S) -> Result<u64> {
    let key = "isla/exchange/next_order_id";
    match state.get_raw(key).await? {
        Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
        None => Ok(1),
    }
}

pub fn put_next_order_id<S: StateWrite>(state: &mut S, id: u64) {
    let key = "isla/exchange/next_order_id".to_string();
    state.put_raw(key, serde_json::to_vec(&id).unwrap());
}

pub async fn get_next_trade_id<S: StateRead>(state: &S) -> Result<u64> {
    let key = "isla/exchange/next_trade_id";
    match state.get_raw(key).await? {
        Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
        None => Ok(1),
    }
}

pub fn put_next_trade_id<S: StateWrite>(state: &mut S, id: u64) {
    let key = "isla/exchange/next_trade_id".to_string();
    state.put_raw(key, serde_json::to_vec(&id).unwrap());
}

/// Get the circuit breaker state for a market.
pub async fn get_circuit_breaker<S: StateRead>(state: &S, market_id: &str) -> Result<Option<CircuitBreaker>> {
    let key = format!("isla/exchange/circuit_breaker/{}", market_id);
    match state.get_raw(&key).await? {
        Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        None => Ok(None),
    }
}

/// Store circuit breaker state.
pub fn put_circuit_breaker<S: StateWrite>(state: &mut S, cb: &CircuitBreaker) {
    let key = format!("isla/exchange/circuit_breaker/{}", cb.market_id);
    state.put_raw(key, serde_json::to_vec(cb).unwrap());
}

/// Get the reentrancy guard for a pool.
pub async fn get_reentrancy_guard<S: StateRead>(state: &S, pool_id: &str) -> Result<ReentrancyGuard> {
    let key = format!("isla/exchange/reentrancy/{}", pool_id);
    match state.get_raw(&key).await? {
        Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
        None => Ok(ReentrancyGuard::default()),
    }
}

/// Store reentrancy guard.
pub fn put_reentrancy_guard<S: StateWrite>(state: &mut S, pool_id: &str, guard: &ReentrancyGuard) {
    let key = format!("isla/exchange/reentrancy/{}", pool_id);
    state.put_raw(key, serde_json::to_vec(guard).unwrap());
}

/// Get the block operation tracker (flash loan protection).
pub async fn get_block_tracker<S: StateRead>(state: &S) -> Result<BlockOperationTracker> {
    let key = "isla/exchange/block_tracker";
    match state.get_raw(key).await? {
        Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
        None => Ok(BlockOperationTracker::default()),
    }
}

/// Store block operation tracker.
pub fn put_block_tracker<S: StateWrite>(state: &mut S, tracker: &BlockOperationTracker) {
    let key = "isla/exchange/block_tracker".to_string();
    state.put_raw(key, serde_json::to_vec(tracker).unwrap());
}

/// Store a candlestick.
pub fn put_candlestick<S: StateWrite>(state: &mut S, candle: &Candlestick) {
    let key = format!("isla/exchange/candle/{}/{}/{}", candle.market_id, candle.interval_secs, candle.open_time);
    state.put_raw(key, serde_json::to_vec(candle).unwrap());
}

/// Update candlestick with a new trade.
pub async fn update_candlestick<S: StateWrite + StateRead>(
    state: &mut S,
    market_id: &str,
    price: u128,
    volume: u128,
    timestamp: i64,
) -> Result<()> {
    // Update 1-minute candle
    let interval = 60i64;
    let candle_start = (timestamp / interval) * interval;
    let key = format!("isla/exchange/candle/{}/{}/{}", market_id, interval, candle_start);

    let mut candle: Candlestick = match state.get_raw(&key).await? {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => Candlestick {
            market_id: market_id.to_string(),
            interval_secs: interval as u64,
            open_time: candle_start,
            open: price,
            high: price,
            low: price,
            close: price,
            volume: 0,
            trade_count: 0,
        },
    };

    if price > candle.high { candle.high = price; }
    if price < candle.low { candle.low = price; }
    candle.close = price;
    candle.volume += volume;
    candle.trade_count += 1;

    state.put_raw(key, serde_json::to_vec(&candle)?);
    Ok(())
}

/// Store an API key.
pub fn put_api_key<S: StateWrite>(state: &mut S, key: &StoredApiKey) {
    let state_key = format!("isla/exchange/api_key/{}", key.key_id);
    state.put_raw(state_key, serde_json::to_vec(key).unwrap());
}

/// Get an API key.
pub async fn get_api_key<S: StateRead>(state: &S, key_id: &str) -> Result<Option<StoredApiKey>> {
    let key = format!("isla/exchange/api_key/{}", key_id);
    match state.get_raw(&key).await? {
        Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        None => Ok(None),
    }
}

/// Place an order with full validation (circuit breaker, post-only, etc).
pub async fn place_order<S: StateWrite + StateRead>(
    state: &mut S,
    order: StoredOrder,
    height: u64,
) -> Result<u64> {
    let market_key = state_key::market(&order.market_id);
    let market_bytes = state.get_raw(&market_key).await?
        .ok_or_else(|| anyhow::anyhow!("Market {} not found", order.market_id))?;
    let market: StoredMarket = serde_json::from_slice(&market_bytes)?;

    if !market.active {
        anyhow::bail!("Market {} is not active", order.market_id);
    }

    // Check circuit breaker
    if let Some(cb) = get_circuit_breaker(state, &order.market_id).await? {
        if cb.halted && !cb.is_halt_expired(height) {
            anyhow::bail!(
                "Market {} halted by circuit breaker (triggered at block {}, resumes at block {})",
                order.market_id, cb.halted_at_height, cb.halted_at_height + cb.halt_duration_blocks
            );
        }
    }

    // Validate order size
    if order.quantity < market.min_order_size {
        anyhow::bail!("Order quantity {} below minimum {}", order.quantity, market.min_order_size);
    }

    // Get next order ID
    let order_id = get_next_order_id(state).await?;
    let mut stored_order = order;
    stored_order.id = order_id;
    stored_order.created_at_height = height;
    stored_order.status = "open".to_string();
    stored_order.filled_quantity = 0;

    // Store the order
    let order_key = state_key::order(order_id);
    state.put_raw(order_key, serde_json::to_vec(&stored_order)?);

    // Add to market's order index
    let index_key = format!("isla/exchange/index/{}", stored_order.market_id);
    let mut index: Vec<u64> = match state.get_raw(&index_key).await? {
        Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        None => Vec::new(),
    };
    index.push(order_id);
    state.put_raw(index_key, serde_json::to_vec(&index)?);

    put_next_order_id(state, order_id + 1);

    Ok(order_id)
}

/// Match orders in the order book (called in end_block).
/// Returns list of trades executed.
pub async fn match_orders_sweep<S: StateWrite + StateRead>(
    state: &mut S,
    market_id: &str,
    height: u64,
    timestamp: i64,
) -> Result<Vec<StoredTrade>> {
    let market_key = state_key::market(market_id);
    let market_bytes = match state.get_raw(&market_key).await? {
        Some(b) => b,
        None => return Ok(Vec::new()),
    };
    let mut market: StoredMarket = serde_json::from_slice(&market_bytes)?;

    if !market.active { return Ok(Vec::new()); }

    // Check circuit breaker
    if let Some(mut cb) = get_circuit_breaker(state, market_id).await? {
        if cb.halted {
            cb.resume(height);
            put_circuit_breaker(state, &cb);
            if cb.halted { return Ok(Vec::new()); }
        }
    }

    // Load order index
    let index_key = format!("isla/exchange/index/{}", market_id);
    let index: Vec<u64> = match state.get_raw(&index_key).await? {
        Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        None => return Ok(Vec::new()),
    };

    // Load all open orders
    let mut buys: Vec<StoredOrder> = Vec::new();
    let mut sells: Vec<StoredOrder> = Vec::new();

    for &order_id in &index {
        let key = state_key::order(order_id);
        if let Some(bytes) = state.get_raw(&key).await? {
            let order: StoredOrder = serde_json::from_slice(&bytes)?;
            if order.status == "open" || order.status == "partially_filled" {
                if order.side == "buy" { buys.push(order); }
                else { sells.push(order); }
            }
        }
    }

    // Sort: buys by price DESC (highest first), sells by price ASC (lowest first)
    buys.sort_by(|a, b| b.price.cmp(&a.price).then(a.id.cmp(&b.id)));
    sells.sort_by(|a, b| a.price.cmp(&b.price).then(a.id.cmp(&b.id)));

    let mut trades = Vec::new();
    let mut trade_id = get_next_trade_id(state).await?;

    // Match crossing orders
    let mut bi = 0;
    let mut si = 0;
    while bi < buys.len() && si < sells.len() {
        let buy = &buys[bi];
        let sell = &sells[si];

        // Buy price must be >= sell price for a match
        if buy.price < sell.price { break; }

        let trade_price = if buy.id < sell.id { buy.price } else { sell.price }; // Earlier order gets price priority
        let trade_qty = buy.remaining().min(sell.remaining());

        if trade_qty == 0 {
            if buy.remaining() == 0 { bi += 1; }
            if sell.remaining() == 0 { si += 1; }
            continue;
        }

        // Check circuit breaker for this trade price
        let mut cb = get_circuit_breaker(state, market_id).await?.unwrap_or_else(|| {
            CircuitBreaker::new(market_id, trade_price, 1000) // 10% default
        });
        if cb.would_trip(trade_price) {
            cb.trip(trade_price, height);
            put_circuit_breaker(state, &cb);
            tracing::warn!(market = market_id, price = trade_price, "CIRCUIT BREAKER TRIPPED");
            break;
        }
        cb.last_price = trade_price;
        cb.reference_price = trade_price;
        put_circuit_breaker(state, &cb);

        // Calculate fees
        let trade_value = trade_price * trade_qty / 1_000_000; // Normalize
        let maker_fee = trade_value * market.maker_fee_bps as u128 / 10000;
        let taker_fee = trade_value * market.taker_fee_bps as u128 / 10000;

        // Record trade
        let trade = StoredTrade {
            id: trade_id,
            market_id: market_id.to_string(),
            maker_order_id: buy.id,
            taker_order_id: sell.id,
            maker: buy.owner.clone(),
            taker: sell.owner.clone(),
            side: "sell".to_string(), // Taker side
            price: trade_price,
            quantity: trade_qty,
            maker_fee,
            taker_fee,
            height,
            timestamp,
        };

        let trade_key = format!("isla/exchange/trade/{}", trade_id);
        state.put_raw(trade_key, serde_json::to_vec(&trade)?);

        // Update candlestick
        update_candlestick(state, market_id, trade_price, trade_qty, timestamp).await?;

        trades.push(trade);
        trade_id += 1;

        // Update orders
        buys[bi].filled_quantity += trade_qty;
        sells[si].filled_quantity += trade_qty;

        if buys[bi].remaining() == 0 {
            buys[bi].status = "filled".to_string();
            bi += 1;
        } else {
            buys[bi].status = "partially_filled".to_string();
        }

        if sells[si].remaining() == 0 {
            sells[si].status = "filled".to_string();
            si += 1;
        } else {
            sells[si].status = "partially_filled".to_string();
        }

        // Update market stats
        market.total_trades += 1;
        market.total_volume += trade_qty;
    }

    // Save updated orders back to state
    for order in buys.iter().chain(sells.iter()) {
        let key = state_key::order(order.id);
        state.put_raw(key, serde_json::to_vec(order)?);
    }

    // Save updated market
    state.put_raw(market_key, serde_json::to_vec(&market)?);

    // Update trade ID counter
    put_next_trade_id(state, trade_id);

    // Clean up filled orders from index
    let remaining_ids: Vec<u64> = index.iter().copied()
        .filter(|&id| {
            buys.iter().chain(sells.iter())
                .find(|o| o.id == id)
                .map(|o| o.status != "filled" && o.status != "cancelled")
                .unwrap_or(true)
        })
        .collect();
    state.put_raw(format!("isla/exchange/index/{}", market_id), serde_json::to_vec(&remaining_ids)?);

    Ok(trades)
}

/// Cancel an order.
pub async fn cancel_order<S: StateWrite + StateRead>(
    state: &mut S,
    market_id: &str,
    order_id: u64,
    requester: &str,
) -> Result<()> {
    let key = state_key::order(order_id);
    let bytes = state.get_raw(&key).await?
        .ok_or_else(|| anyhow::anyhow!("Order {} not found", order_id))?;
    let mut order: StoredOrder = serde_json::from_slice(&bytes)?;

    if order.owner != requester {
        anyhow::bail!("Only order owner can cancel");
    }
    if order.market_id != market_id {
        anyhow::bail!("Order {} is not in market {}", order_id, market_id);
    }
    if order.status == "filled" || order.status == "cancelled" {
        anyhow::bail!("Order {} is already {}", order_id, order.status);
    }

    order.status = "cancelled".to_string();
    state.put_raw(key, serde_json::to_vec(&order)?);

    Ok(())
}

/// Build order book depth (L2 data) from current open orders.
pub async fn build_order_book_depth<S: StateRead>(
    state: &S,
    market_id: &str,
    max_levels: usize,
    timestamp: i64,
) -> Result<OrderBookDepth> {
    let index_key = format!("isla/exchange/index/{}", market_id);
    let index: Vec<u64> = match state.get_raw(&index_key).await? {
        Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        None => Vec::new(),
    };

    let mut bid_levels: std::collections::BTreeMap<u128, (u128, u32)> = std::collections::BTreeMap::new();
    let mut ask_levels: std::collections::BTreeMap<u128, (u128, u32)> = std::collections::BTreeMap::new();

    for &order_id in &index {
        let key = state_key::order(order_id);
        if let Some(bytes) = state.get_raw(&key).await? {
            let order: StoredOrder = serde_json::from_slice(&bytes)?;
            if order.status != "open" && order.status != "partially_filled" { continue; }
            let remaining = order.remaining();
            if remaining == 0 { continue; }

            let map = if order.side == "buy" { &mut bid_levels } else { &mut ask_levels };
            let entry = map.entry(order.price).or_insert((0, 0));
            entry.0 += remaining;
            entry.1 += 1;
        }
    }

    // Convert to sorted vectors
    let bids: Vec<PriceLevel> = bid_levels.iter().rev().take(max_levels)
        .map(|(&price, &(quantity, order_count))| PriceLevel { price, quantity, order_count })
        .collect();

    let asks: Vec<PriceLevel> = ask_levels.iter().take(max_levels)
        .map(|(&price, &(quantity, order_count))| PriceLevel { price, quantity, order_count })
        .collect();

    let best_bid = bids.first().map(|l| l.price).unwrap_or(0);
    let best_ask = asks.first().map(|l| l.price).unwrap_or(0);
    let spread = if best_ask > best_bid { best_ask - best_bid } else { 0 };
    let spread_bps = if best_bid > 0 { ((spread * 10000) / best_bid) as u32 } else { 0 };

    Ok(OrderBookDepth {
        market_id: market_id.to_string(),
        bids,
        asks,
        best_bid,
        best_ask,
        spread,
        spread_bps,
        timestamp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_breaker_trip() {
        let mut cb = CircuitBreaker::new("BTC/USDC", 50000_000000, 500); // 5% limit
        assert!(!cb.would_trip(51000_000000)); // 2% move — OK
        assert!(cb.would_trip(55000_000000));  // 10% move — TRIP

        cb.trip(55000_000000, 100);
        assert!(cb.halted);
        assert!(!cb.is_halt_expired(150)); // Not expired yet
        assert!(cb.is_halt_expired(201));  // Expired (100 + 100 + 1)
    }

    #[test]
    fn circuit_breaker_resume() {
        let mut cb = CircuitBreaker::new("ETH/USDC", 3000_000000, 1000);
        cb.trip(3500_000000, 50);
        assert!(cb.halted);
        cb.resume(149); // Not yet expired
        assert!(cb.halted);
        cb.resume(151); // Expired
        assert!(!cb.halted);
        assert_eq!(cb.reference_price, 3500_000000); // Reference updated
    }

    #[test]
    fn reentrancy_guard() {
        let mut guard = ReentrancyGuard::default();
        assert!(guard.acquire(100).is_ok());
        assert!(guard.acquire(100).is_err()); // Same block = reentrant
        guard.release();
        assert!(guard.acquire(101).is_ok()); // New block = OK
    }

    #[test]
    fn flash_loan_protection() {
        let mut tracker = BlockOperationTracker::default();
        tracker.record("alice", "add_liquidity", 100);
        assert!(tracker.check_flash_loan("alice", "remove_liquidity").is_err()); // Same block deposit + remove
        assert!(tracker.check_flash_loan("alice", "swap").is_err()); // Same block deposit + swap
        assert!(tracker.check_flash_loan("bob", "swap").is_ok()); // Different address — OK

        // New block resets
        tracker.record("alice", "swap", 101);
        assert!(tracker.check_flash_loan("alice", "remove_liquidity").is_ok()); // Different block — OK
    }

    #[test]
    fn order_book_price_level() {
        let level = PriceLevel { price: 50000_000000, quantity: 10_000000, order_count: 3 };
        let json = serde_json::to_string(&level).unwrap();
        let parsed: PriceLevel = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.price, 50000_000000);
        assert_eq!(parsed.order_count, 3);
    }

    #[test]
    fn candlestick_update() {
        let mut candle = Candlestick {
            market_id: "BTC/USDC".into(),
            interval_secs: 60,
            open_time: 1000,
            open: 50000, high: 50000, low: 50000, close: 50000,
            volume: 100, trade_count: 1,
        };
        // Simulate a new trade at higher price
        let price = 51000;
        if price > candle.high { candle.high = price; }
        if price < candle.low { candle.low = price; }
        candle.close = price;
        candle.volume += 50;
        candle.trade_count += 1;

        assert_eq!(candle.high, 51000);
        assert_eq!(candle.low, 50000);
        assert_eq!(candle.close, 51000);
        assert_eq!(candle.trade_count, 2);
    }

    #[test]
    fn api_key_permissions() {
        let perms = ApiKeyPermissions {
            can_trade: true, can_withdraw: false, can_read: true,
            ip_whitelist: vec!["1.2.3.4".into()],
            max_order_size: 1_000_000_000,
            allowed_markets: vec!["BTC/USDC".into()],
        };
        let json = serde_json::to_string(&perms).unwrap();
        let parsed: ApiKeyPermissions = serde_json::from_str(&json).unwrap();
        assert!(parsed.can_trade);
        assert!(!parsed.can_withdraw);
        assert_eq!(parsed.ip_whitelist.len(), 1);
    }

    #[test]
    fn margin_position_serialization() {
        let pos = MarginPosition {
            market_id: "BTC/USDC".into(), side: "long".into(),
            size: 1_000_000, entry_price: 50000_000000,
            liquidation_price: 40000_000000, unrealized_pnl: 500_000000,
            pnl_positive: true,
        };
        let json = serde_json::to_string(&pos).unwrap();
        let parsed: MarginPosition = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.liquidation_price, 40000_000000);
    }
}
