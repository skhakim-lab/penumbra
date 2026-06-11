//! Enterprise Hardening — Production-grade resilience infrastructure for ISLA
//!
//! Five interlocking subsystems that bring order-of-magnitude improvements
//! to reliability, observability, and regulatory readiness:
//!
//! 1. **Rate Limiter** — Token-bucket per account × transaction type, with
//!    governance-adjustable limits and emergency overrides.
//! 2. **Circuit Breaker** — Chain-wide health monitor that can degrade or
//!    halt individual subsystems when anomalies are detected, with
//!    automatic recovery after N healthy blocks.
//! 3. **Audit Logger** — Tamper-evident, Merkle-chained log of every
//!    state-changing operation, with regulatory CSV/JSON export.
//! 4. **Invariant Verifier** — Runtime verification of critical chain
//!    invariants (supply conservation, no negative balances, etc.)
//!    executed after every block commit.
//! 5. **Performance Monitor** — Hot-path latency tracker that records
//!    P50/P95/P99 for block production, tx verification, DEX routing,
//!    consensus rounds, and more.
//!
//! # Design Principles
//!
//! - Zero `unsafe` — all data structures use safe Rust.
//! - Deterministic — identical inputs produce identical outputs across
//!   all validators (no `HashMap` iteration order leaks, no floats in
//!   consensus-critical paths).
//! - Serde-friendly — every persistent struct round-trips through JSON
//!   for JMT storage.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 1: Rate Limiting Framework
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Transaction types subject to independent rate limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TransactionType {
    Transfer,
    Swap,
    PositionOpen,
    GovernanceVote,
    Staking,
    PositionClose,
    Delegate,
    Undelegate,
    IbcRelay,
}

impl TransactionType {
    /// All known transaction types, useful for initialising default buckets.
    pub fn all() -> &'static [TransactionType] {
        &[
            Self::Transfer,
            Self::Swap,
            Self::PositionOpen,
            Self::GovernanceVote,
            Self::Staking,
            Self::PositionClose,
            Self::Delegate,
            Self::Undelegate,
            Self::IbcRelay,
        ]
    }
}

/// Configuration for a single token bucket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BucketConfig {
    /// Maximum tokens that can accumulate (burst capacity).
    pub max_burst: u64,
    /// Tokens added per second.
    pub refill_rate: f64,
    /// Window duration in seconds (buckets older than this are garbage-collected).
    pub window_seconds: u64,
}

impl Default for BucketConfig {
    fn default() -> Self {
        Self {
            max_burst: 100,
            refill_rate: 10.0,
            window_seconds: 3600,
        }
    }
}

/// Per-account, per-type token bucket state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenBucket {
    pub tokens: f64,
    /// Unix timestamp (seconds) of the last refill.
    pub last_refill_epoch: u64,
    pub config: BucketConfig,
    /// Cumulative gas used in the current window.
    pub gas_used: u64,
    /// Number of transactions recorded in the current window.
    pub tx_count: u64,
}

impl TokenBucket {
    pub fn new(config: BucketConfig) -> Self {
        Self {
            tokens: config.max_burst as f64,
            last_refill_epoch: 0,
            config,
            gas_used: 0,
            tx_count: 0,
        }
    }

    /// Refill tokens based on elapsed time since `last_refill_epoch`.
    pub fn refill(&mut self, now_epoch: u64) {
        if now_epoch <= self.last_refill_epoch {
            return;
        }
        let elapsed = (now_epoch - self.last_refill_epoch) as f64;
        self.tokens = (self.tokens + elapsed * self.config.refill_rate)
            .min(self.config.max_burst as f64);
        self.last_refill_epoch = now_epoch;
    }

    /// Try to consume one token. Returns `true` if allowed.
    pub fn try_consume(&mut self, now_epoch: u64) -> bool {
        self.refill(now_epoch);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Error returned when a rate limit is exceeded.
#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
pub enum RateLimitError {
    #[error("rate limit exceeded for account {account} on {tx_type:?}: retry after {retry_after_secs}s")]
    Exceeded {
        account: String,
        tx_type: TransactionType,
        retry_after_secs: u64,
    },
    #[error("account {account} is globally throttled by governance override")]
    GovernanceThrottle { account: String },
}

/// Composite key for the rate-limit map: (account, tx_type).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RateLimitKey {
    pub account: String,
    pub tx_type: TransactionType,
}

/// Top-level rate limiter that manages per-account, per-type token buckets
/// and governance overrides.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimiter {
    /// Per-(account, tx_type) token buckets.
    pub buckets: BTreeMap<RateLimitKey, TokenBucket>,
    /// Default bucket configs per tx type (governance-adjustable).
    pub default_configs: BTreeMap<TransactionType, BucketConfig>,
    /// Accounts that are fully throttled by governance.
    pub governance_throttled: BTreeMap<String, String>, // account -> reason
    /// Global emergency multiplier applied to all refill rates (0.0 = halt, 1.0 = normal).
    pub emergency_multiplier: f64,
}

impl RateLimiter {
    /// Build a rate limiter with sensible defaults for each transaction type.
    pub fn new() -> Self {
        let mut default_configs = BTreeMap::new();
        // Transfers: generous burst, moderate refill
        default_configs.insert(TransactionType::Transfer, BucketConfig {
            max_burst: 200,
            refill_rate: 20.0,
            window_seconds: 3600,
        });
        // Swaps: slightly tighter
        default_configs.insert(TransactionType::Swap, BucketConfig {
            max_burst: 100,
            refill_rate: 10.0,
            window_seconds: 3600,
        });
        // Position opens: tight limit to prevent spam
        default_configs.insert(TransactionType::PositionOpen, BucketConfig {
            max_burst: 50,
            refill_rate: 5.0,
            window_seconds: 3600,
        });
        // Governance votes: very tight (one vote per proposal is typical)
        default_configs.insert(TransactionType::GovernanceVote, BucketConfig {
            max_burst: 10,
            refill_rate: 1.0,
            window_seconds: 3600,
        });
        // Staking: moderate
        default_configs.insert(TransactionType::Staking, BucketConfig {
            max_burst: 50,
            refill_rate: 5.0,
            window_seconds: 3600,
        });

        // Remaining types get the global default
        for ty in TransactionType::all() {
            default_configs.entry(*ty).or_insert_with(BucketConfig::default);
        }

        Self {
            buckets: BTreeMap::new(),
            default_configs,
            governance_throttled: BTreeMap::new(),
            emergency_multiplier: 1.0,
        }
    }

    /// Check whether `account` may submit a transaction of `tx_type` right now.
    pub fn check_rate_limit(
        &mut self,
        account: &str,
        tx_type: TransactionType,
        now_epoch: u64,
    ) -> Result<(), RateLimitError> {
        // Governance hard-block takes precedence.
        if self.governance_throttled.contains_key(account) {
            return Err(RateLimitError::GovernanceThrottle {
                account: account.to_string(),
            });
        }

        let key = RateLimitKey {
            account: account.to_string(),
            tx_type,
        };

        let bucket = self.buckets.entry(key).or_insert_with(|| {
            let mut cfg = self
                .default_configs
                .get(&tx_type)
                .cloned()
                .unwrap_or_default();
            cfg.refill_rate *= self.emergency_multiplier;
            TokenBucket::new(cfg)
        });

        if bucket.try_consume(now_epoch) {
            Ok(())
        } else {
            // Estimate retry time: time for one token to refill.
            let effective_rate = bucket.config.refill_rate * self.emergency_multiplier;
            let retry = if effective_rate > 0.0 {
                (1.0 / effective_rate).ceil() as u64
            } else {
                3600 // If rate is zero, suggest an hour.
            };
            Err(RateLimitError::Exceeded {
                account: account.to_string(),
                tx_type,
                retry_after_secs: retry,
            })
        }
    }

    /// Record a completed transaction for accounting purposes.
    pub fn record_transaction(
        &mut self,
        account: &str,
        tx_type: TransactionType,
        gas_used: u64,
        now_epoch: u64,
    ) {
        let key = RateLimitKey {
            account: account.to_string(),
            tx_type,
        };
        if let Some(bucket) = self.buckets.get_mut(&key) {
            bucket.gas_used = bucket.gas_used.saturating_add(gas_used);
            bucket.tx_count = bucket.tx_count.saturating_add(1);
        } else {
            let cfg = self
                .default_configs
                .get(&tx_type)
                .cloned()
                .unwrap_or_default();
            let mut bucket = TokenBucket::new(cfg);
            bucket.last_refill_epoch = now_epoch;
            bucket.gas_used = gas_used;
            bucket.tx_count = 1;
            self.buckets.insert(key, bucket);
        }
    }

    /// Governance action: throttle an account entirely.
    pub fn governance_throttle(&mut self, account: &str, reason: &str) {
        self.governance_throttled
            .insert(account.to_string(), reason.to_string());
    }

    /// Governance action: unthrottle an account.
    pub fn governance_unthrottle(&mut self, account: &str) {
        self.governance_throttled.remove(account);
    }

    /// Governance action: set the emergency multiplier (0.0 halts all, 1.0 normal).
    pub fn set_emergency_multiplier(&mut self, multiplier: f64) {
        self.emergency_multiplier = multiplier.clamp(0.0, 10.0);
    }

    /// Governance action: update the default config for a transaction type (takes
    /// effect for newly created buckets).
    pub fn update_default_config(&mut self, tx_type: TransactionType, config: BucketConfig) {
        self.default_configs.insert(tx_type, config);
    }

    /// Garbage-collect buckets that have been idle longer than their window.
    pub fn gc(&mut self, now_epoch: u64) {
        self.buckets.retain(|_key, bucket| {
            now_epoch.saturating_sub(bucket.last_refill_epoch) < bucket.config.window_seconds
        });
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 2: Circuit Breaker System
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Subsystems that can be individually halted by the circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Subsystem {
    Dex,
    Staking,
    IbcBridge,
    Governance,
    ShieldedPool,
    Transfers,
    Auctions,
}

impl Subsystem {
    pub fn all() -> &'static [Subsystem] {
        &[
            Self::Dex,
            Self::Staking,
            Self::IbcBridge,
            Self::Governance,
            Self::ShieldedPool,
            Self::Transfers,
            Self::Auctions,
        ]
    }
}

/// Overall chain health status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainHealthStatus {
    /// All subsystems operating normally.
    Healthy,
    /// Some metrics are elevated but within tolerance.
    Degraded,
    /// Multiple triggers active; non-essential subsystems should pause.
    Critical,
    /// Full halt — only governance transactions allowed.
    Halted,
}

/// A single trigger that can fire the circuit breaker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakerTrigger {
    pub name: String,
    pub description: String,
    /// Current metric value.
    pub current_value: f64,
    /// Threshold above which this trigger fires.
    pub threshold: f64,
    /// Whether this trigger is currently active (fired).
    pub active: bool,
    /// Block height at which this trigger last fired.
    pub fired_at_height: Option<u64>,
}

/// Thresholds for the circuit breaker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    /// Maximum average gas per block before triggering.
    pub max_avg_gas_per_block: f64,
    /// Maximum transactions per block before triggering.
    pub max_txs_per_block: u64,
    /// Maximum oracle price deviation (fraction, e.g. 0.05 = 5%).
    pub max_oracle_deviation: f64,
    /// Minimum active validators before triggering.
    pub min_active_validators: u64,
    /// Maximum bridge transfer volume per block (in base units).
    pub max_bridge_volume_per_block: u128,
    /// Number of consecutive healthy blocks required before auto-recovery.
    pub recovery_blocks: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            max_avg_gas_per_block: 50_000_000.0,
            max_txs_per_block: 10_000,
            max_oracle_deviation: 0.10,
            min_active_validators: 4,
            max_bridge_volume_per_block: 1_000_000_000_000, // 1T base units
            recovery_blocks: 10,
        }
    }
}

/// Chain-wide circuit breaker that monitors health metrics and can halt
/// individual subsystems.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainCircuitBreaker {
    pub config: CircuitBreakerConfig,
    pub triggers: BTreeMap<String, BreakerTrigger>,
    /// Per-subsystem halt state.
    pub halted_subsystems: BTreeMap<Subsystem, String>, // subsystem -> reason
    /// Consecutive healthy blocks since last trigger.
    pub consecutive_healthy_blocks: u64,
    /// Current overall status.
    pub status: ChainHealthStatus,
    /// Governance-forced halts (override automatic recovery).
    pub governance_halts: BTreeMap<Subsystem, String>,
    /// Block height of last status evaluation.
    pub last_evaluated_height: u64,
}

impl ChainCircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            triggers: BTreeMap::new(),
            halted_subsystems: BTreeMap::new(),
            consecutive_healthy_blocks: 0,
            status: ChainHealthStatus::Healthy,
            governance_halts: BTreeMap::new(),
            last_evaluated_height: 0,
        }
    }

    /// Feed a new block's metrics into the circuit breaker and re-evaluate health.
    pub fn evaluate_block(&mut self, metrics: &BlockMetrics) {
        self.last_evaluated_height = metrics.height;
        self.triggers.clear();

        // Trigger: abnormal gas usage
        if metrics.total_gas as f64 > self.config.max_avg_gas_per_block {
            self.triggers.insert("high_gas".into(), BreakerTrigger {
                name: "high_gas".into(),
                description: "Block gas exceeds threshold".into(),
                current_value: metrics.total_gas as f64,
                threshold: self.config.max_avg_gas_per_block,
                active: true,
                fired_at_height: Some(metrics.height),
            });
        }

        // Trigger: abnormal transaction volume
        if metrics.tx_count > self.config.max_txs_per_block {
            self.triggers.insert("high_tx_volume".into(), BreakerTrigger {
                name: "high_tx_volume".into(),
                description: "Transaction count exceeds threshold".into(),
                current_value: metrics.tx_count as f64,
                threshold: self.config.max_txs_per_block as f64,
                active: true,
                fired_at_height: Some(metrics.height),
            });
        }

        // Trigger: oracle price deviation
        if metrics.max_oracle_deviation > self.config.max_oracle_deviation {
            self.triggers.insert("oracle_deviation".into(), BreakerTrigger {
                name: "oracle_deviation".into(),
                description: "Oracle price deviation exceeds threshold".into(),
                current_value: metrics.max_oracle_deviation,
                threshold: self.config.max_oracle_deviation,
                active: true,
                fired_at_height: Some(metrics.height),
            });
        }

        // Trigger: validator set instability
        if metrics.active_validators < self.config.min_active_validators {
            self.triggers.insert("validator_instability".into(), BreakerTrigger {
                name: "validator_instability".into(),
                description: "Active validator count below minimum".into(),
                current_value: metrics.active_validators as f64,
                threshold: self.config.min_active_validators as f64,
                active: true,
                fired_at_height: Some(metrics.height),
            });
        }

        // Trigger: bridge anomalies
        if metrics.bridge_volume > self.config.max_bridge_volume_per_block {
            self.triggers.insert("bridge_anomaly".into(), BreakerTrigger {
                name: "bridge_anomaly".into(),
                description: "Bridge volume exceeds threshold".into(),
                current_value: metrics.bridge_volume as f64,
                threshold: self.config.max_bridge_volume_per_block as f64,
                active: true,
                fired_at_height: Some(metrics.height),
            });
        }

        // Determine overall status from active trigger count.
        let active_count = self.triggers.values().filter(|t| t.active).count();
        self.status = match active_count {
            0 => ChainHealthStatus::Healthy,
            1 => ChainHealthStatus::Degraded,
            2..=3 => ChainHealthStatus::Critical,
            _ => ChainHealthStatus::Halted,
        };

        // Track consecutive healthy blocks for auto-recovery.
        if active_count == 0 {
            self.consecutive_healthy_blocks += 1;
        } else {
            self.consecutive_healthy_blocks = 0;

            // Auto-halt affected subsystems based on trigger type.
            if self.triggers.contains_key("oracle_deviation") {
                self.halted_subsystems
                    .insert(Subsystem::Dex, "oracle deviation".into());
            }
            if self.triggers.contains_key("bridge_anomaly") {
                self.halted_subsystems
                    .insert(Subsystem::IbcBridge, "bridge anomaly".into());
            }
            if self.triggers.contains_key("validator_instability") {
                self.halted_subsystems
                    .insert(Subsystem::Staking, "validator instability".into());
            }
        }

        // Auto-recovery: if enough consecutive healthy blocks, clear non-governance halts.
        if self.consecutive_healthy_blocks >= self.config.recovery_blocks {
            self.halted_subsystems
                .retain(|sub, _| self.governance_halts.contains_key(sub));
        }
    }

    /// Check overall chain health.
    pub fn check_health(&self) -> ChainHealthStatus {
        self.status
    }

    /// Check whether a specific subsystem should be halted.
    pub fn should_halt_subsystem(&self, subsystem: Subsystem) -> bool {
        self.halted_subsystems.contains_key(&subsystem)
            || self.governance_halts.contains_key(&subsystem)
    }

    /// Governance override: force-halt a subsystem.
    pub fn governance_halt(&mut self, subsystem: Subsystem, reason: &str) {
        self.governance_halts
            .insert(subsystem, reason.to_string());
        self.halted_subsystems
            .insert(subsystem, format!("governance: {reason}"));
    }

    /// Governance override: force-resume a subsystem.
    pub fn governance_resume(&mut self, subsystem: Subsystem) {
        self.governance_halts.remove(&subsystem);
        self.halted_subsystems.remove(&subsystem);
    }
}

impl Default for ChainCircuitBreaker {
    fn default() -> Self {
        Self::new(CircuitBreakerConfig::default())
    }
}

/// Block-level metrics fed into the circuit breaker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockMetrics {
    pub height: u64,
    pub tx_count: u64,
    pub total_gas: u64,
    pub max_oracle_deviation: f64,
    pub active_validators: u64,
    pub bridge_volume: u128,
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 3: Comprehensive Audit Logger
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// A single audit log entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Unix timestamp (seconds).
    pub timestamp: u64,
    pub block_height: u64,
    /// Transaction hash (hex-encoded).
    pub tx_hash: String,
    /// Account address that initiated the action.
    pub actor: String,
    /// Human-readable action label.
    pub action: String,
    /// JSON-serialised state before the action (may be empty for new entries).
    pub before_state: String,
    /// JSON-serialised state after the action.
    pub after_state: String,
    pub gas_used: u64,
    /// Compliance-relevant flags (e.g. "sanctions_checked", "kyc_verified").
    pub compliance_flags: Vec<String>,
    /// SHA-256 hash of the previous entry, forming a Merkle chain.
    pub prev_hash: String,
    /// SHA-256 hash of this entry (computed over all fields except `self_hash`).
    pub self_hash: String,
}

impl AuditEntry {
    /// Compute the self-hash over all fields (excluding `self_hash`).
    pub fn compute_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.timestamp.to_le_bytes());
        hasher.update(self.block_height.to_le_bytes());
        hasher.update(self.tx_hash.as_bytes());
        hasher.update(self.actor.as_bytes());
        hasher.update(self.action.as_bytes());
        hasher.update(self.before_state.as_bytes());
        hasher.update(self.after_state.as_bytes());
        hasher.update(self.gas_used.to_le_bytes());
        for flag in &self.compliance_flags {
            hasher.update(flag.as_bytes());
        }
        hasher.update(self.prev_hash.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Verify that `self_hash` matches the computed hash.
    pub fn verify_integrity(&self) -> bool {
        self.self_hash == self.compute_hash()
    }
}

/// Tamper-evident, Merkle-chained audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockchainAuditLog {
    /// All entries, ordered by insertion. The Merkle chain is formed by each
    /// entry's `prev_hash` pointing to the preceding entry's `self_hash`.
    pub entries: Vec<AuditEntry>,
    /// Index: account -> positions in `entries`.
    pub account_index: BTreeMap<String, Vec<usize>>,
    /// Index: block_height -> positions in `entries`.
    pub block_index: BTreeMap<u64, Vec<usize>>,
}

impl BlockchainAuditLog {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            account_index: BTreeMap::new(),
            block_index: BTreeMap::new(),
        }
    }

    /// Append a new audit entry, computing its Merkle-chain hash automatically.
    pub fn log_state_change(&mut self, mut entry: AuditEntry) {
        // Set prev_hash from the last entry, or genesis sentinel.
        entry.prev_hash = self
            .entries
            .last()
            .map(|e| e.self_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));

        entry.self_hash = entry.compute_hash();

        let idx = self.entries.len();
        self.account_index
            .entry(entry.actor.clone())
            .or_default()
            .push(idx);
        self.block_index
            .entry(entry.block_height)
            .or_default()
            .push(idx);

        self.entries.push(entry);
    }

    /// Query all entries for a given account.
    pub fn query_by_account(&self, account: &str) -> Vec<&AuditEntry> {
        self.account_index
            .get(account)
            .map(|indices| indices.iter().map(|&i| &self.entries[i]).collect())
            .unwrap_or_default()
    }

    /// Query all entries for a given block height.
    pub fn query_by_block(&self, height: u64) -> Vec<&AuditEntry> {
        self.block_index
            .get(&height)
            .map(|indices| indices.iter().map(|&i| &self.entries[i]).collect())
            .unwrap_or_default()
    }

    /// Verify the entire Merkle chain from genesis to tip.
    pub fn verify_chain_integrity(&self) -> Result<(), AuditIntegrityError> {
        let mut expected_prev = "0".repeat(64);
        for (i, entry) in self.entries.iter().enumerate() {
            if entry.prev_hash != expected_prev {
                return Err(AuditIntegrityError::BrokenChain {
                    index: i,
                    expected_prev: expected_prev.clone(),
                    actual_prev: entry.prev_hash.clone(),
                });
            }
            let computed = entry.compute_hash();
            if entry.self_hash != computed {
                return Err(AuditIntegrityError::TamperedEntry {
                    index: i,
                    expected_hash: computed,
                    actual_hash: entry.self_hash.clone(),
                });
            }
            expected_prev = entry.self_hash.clone();
        }
        Ok(())
    }

    /// Export all entries as a JSON string for regulatory compliance.
    pub fn export_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(&self.entries)
    }

    /// Export all entries as CSV for regulatory compliance.
    pub fn export_csv(&self) -> String {
        let mut csv = String::from(
            "timestamp,block_height,tx_hash,actor,action,gas_used,compliance_flags,self_hash\n",
        );
        for entry in &self.entries {
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{}\n",
                entry.timestamp,
                entry.block_height,
                entry.tx_hash,
                entry.actor,
                entry.action,
                entry.gas_used,
                entry.compliance_flags.join(";"),
                entry.self_hash,
            ));
        }
        csv
    }

    /// Return the total number of logged entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the log is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for BlockchainAuditLog {
    fn default() -> Self {
        Self::new()
    }
}

/// Errors from audit chain integrity verification.
#[derive(Debug, Clone, thiserror::Error)]
pub enum AuditIntegrityError {
    #[error("broken chain at index {index}: expected prev_hash {expected_prev}, got {actual_prev}")]
    BrokenChain {
        index: usize,
        expected_prev: String,
        actual_prev: String,
    },
    #[error("tampered entry at index {index}: expected hash {expected_hash}, got {actual_hash}")]
    TamperedEntry {
        index: usize,
        expected_hash: String,
        actual_hash: String,
    },
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 4: Formal Invariant Verification (Runtime)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// A single invariant violation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantViolation {
    pub invariant_name: String,
    pub description: String,
    pub severity: InvariantSeverity,
    pub block_height: u64,
    /// Optional: the expected vs actual values for debugging.
    pub expected: String,
    pub actual: String,
}

/// Severity levels for invariant violations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvariantSeverity {
    /// Informational — log but do not halt.
    Warning,
    /// Serious — trigger circuit breaker degradation.
    Error,
    /// Critical — halt the chain immediately.
    Critical,
}

/// Snapshot of chain state used for invariant verification.
/// This is a simplified view; a real implementation would read directly from
/// the JMT state store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSnapshot {
    /// Total token supply (base units) per denomination.
    pub total_supply: BTreeMap<String, u128>,
    /// Account balances per (denom, address).
    pub balances: BTreeMap<(String, String), u128>,
    /// Active validator count.
    pub active_validators: u64,
    /// Minimum required validators.
    pub min_validators: u64,
    /// Maximum allowed validators.
    pub max_validators: u64,
    /// Fee pool balance per denomination.
    pub fee_pool: BTreeMap<String, u128>,
    /// Total fees collected in the current epoch per denomination.
    pub fees_collected: BTreeMap<String, u128>,
    /// Number of open positions in the DEX.
    pub open_positions: u64,
    /// Number of positions that reference valid trading pairs.
    pub valid_positions: u64,
    /// Number of active auctions.
    pub active_auctions: u64,
    /// Number of auctions with valid collateral backing.
    pub backed_auctions: u64,
    /// Current block height.
    pub block_height: u64,
}

/// Runtime invariant verifier that checks critical chain properties
/// after every block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantVerifier {
    /// History of violations for forensic analysis.
    pub violation_history: Vec<InvariantViolation>,
    /// Maximum violations to retain.
    pub max_history: usize,
    /// Whether to treat warnings as errors (strict mode).
    pub strict_mode: bool,
}

impl InvariantVerifier {
    pub fn new() -> Self {
        Self {
            violation_history: Vec::new(),
            max_history: 10_000,
            strict_mode: false,
        }
    }

    /// Verify all invariants against a post-block state snapshot.
    /// Returns a list of violations (empty if all invariants hold).
    pub fn verify_post_block(&mut self, state: &StateSnapshot) -> Vec<InvariantViolation> {
        let mut violations = Vec::new();

        // Invariant 1: Total supply is conserved (sum of all balances == total supply).
        for (denom, &total) in &state.total_supply {
            let balance_sum: u128 = state
                .balances
                .iter()
                .filter(|((d, _), _)| d == denom)
                .map(|(_, &v)| v)
                .sum();
            // Fee pool is part of total supply.
            let fee_balance = state.fee_pool.get(denom).copied().unwrap_or(0);
            let accounted = balance_sum.saturating_add(fee_balance);
            if accounted != total {
                violations.push(InvariantViolation {
                    invariant_name: "supply_conservation".into(),
                    description: format!(
                        "Supply mismatch for {denom}: balances+fees={accounted}, total={total}"
                    ),
                    severity: InvariantSeverity::Critical,
                    block_height: state.block_height,
                    expected: total.to_string(),
                    actual: accounted.to_string(),
                });
            }
        }

        // Invariant 2: No negative balances (u128 guarantees this at the type level,
        // but we check for zero-address balances which are a logic error).
        for ((denom, addr), &val) in &state.balances {
            if addr.is_empty() && val > 0 {
                violations.push(InvariantViolation {
                    invariant_name: "no_empty_address_balance".into(),
                    description: format!(
                        "Non-zero balance ({val}) for empty address in denom {denom}"
                    ),
                    severity: InvariantSeverity::Error,
                    block_height: state.block_height,
                    expected: "0".into(),
                    actual: val.to_string(),
                });
            }
        }

        // Invariant 3: Validator set size within bounds.
        if state.active_validators < state.min_validators {
            violations.push(InvariantViolation {
                invariant_name: "validator_set_min".into(),
                description: format!(
                    "Active validators ({}) below minimum ({})",
                    state.active_validators, state.min_validators
                ),
                severity: InvariantSeverity::Critical,
                block_height: state.block_height,
                expected: format!(">= {}", state.min_validators),
                actual: state.active_validators.to_string(),
            });
        }
        if state.active_validators > state.max_validators {
            violations.push(InvariantViolation {
                invariant_name: "validator_set_max".into(),
                description: format!(
                    "Active validators ({}) above maximum ({})",
                    state.active_validators, state.max_validators
                ),
                severity: InvariantSeverity::Error,
                block_height: state.block_height,
                expected: format!("<= {}", state.max_validators),
                actual: state.active_validators.to_string(),
            });
        }

        // Invariant 4: Fee pool balance matches collected fees.
        for (denom, &collected) in &state.fees_collected {
            let pool = state.fee_pool.get(denom).copied().unwrap_or(0);
            if pool < collected {
                violations.push(InvariantViolation {
                    invariant_name: "fee_pool_consistency".into(),
                    description: format!(
                        "Fee pool for {denom} ({pool}) is less than collected fees ({collected})"
                    ),
                    severity: InvariantSeverity::Error,
                    block_height: state.block_height,
                    expected: format!(">= {collected}"),
                    actual: pool.to_string(),
                });
            }
        }

        // Invariant 5: No orphaned positions/auctions.
        if state.valid_positions < state.open_positions {
            let orphaned = state.open_positions - state.valid_positions;
            violations.push(InvariantViolation {
                invariant_name: "no_orphaned_positions".into(),
                description: format!(
                    "{orphaned} open positions reference invalid trading pairs"
                ),
                severity: InvariantSeverity::Warning,
                block_height: state.block_height,
                expected: state.open_positions.to_string(),
                actual: state.valid_positions.to_string(),
            });
        }
        if state.backed_auctions < state.active_auctions {
            let unbacked = state.active_auctions - state.backed_auctions;
            violations.push(InvariantViolation {
                invariant_name: "no_unbacked_auctions".into(),
                description: format!("{unbacked} active auctions lack valid collateral"),
                severity: InvariantSeverity::Critical,
                block_height: state.block_height,
                expected: state.active_auctions.to_string(),
                actual: state.backed_auctions.to_string(),
            });
        }

        // Store violations in history.
        for v in &violations {
            if self.violation_history.len() < self.max_history {
                self.violation_history.push(v.clone());
            }
        }

        violations
    }

    /// Pre-commit check: returns `true` if no critical invariants are violated.
    pub fn verify_pre_commit(&mut self, state: &StateSnapshot) -> bool {
        let violations = self.verify_post_block(state);
        !violations
            .iter()
            .any(|v| v.severity == InvariantSeverity::Critical)
    }

    /// Return all recorded violations.
    pub fn violation_history(&self) -> &[InvariantViolation] {
        &self.violation_history
    }

    /// Clear violation history.
    pub fn clear_history(&mut self) {
        self.violation_history.clear();
    }
}

impl Default for InvariantVerifier {
    fn default() -> Self {
        Self::new()
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 5: Hot-Path Performance Monitor
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Named hot-path operations tracked by the performance monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HotPath {
    BlockProduction,
    TxVerification,
    StateCommit,
    ProofVerification,
    DexRouting,
    ConsensusRound,
    MerkleProof,
    IbcPacketRelay,
}

impl HotPath {
    pub fn all() -> &'static [HotPath] {
        &[
            Self::BlockProduction,
            Self::TxVerification,
            Self::StateCommit,
            Self::ProofVerification,
            Self::DexRouting,
            Self::ConsensusRound,
            Self::MerkleProof,
            Self::IbcPacketRelay,
        ]
    }
}

/// Latency statistics for a single hot path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyStats {
    /// All recorded latencies (microseconds), sorted on demand.
    samples: Vec<u64>,
    /// Maximum number of samples to retain (circular buffer).
    max_samples: usize,
    /// Total observations ever recorded (may exceed `max_samples`).
    pub total_observations: u64,
    /// Running sum for computing mean.
    pub running_sum_us: u64,
}

impl LatencyStats {
    pub fn new(max_samples: usize) -> Self {
        Self {
            samples: Vec::with_capacity(max_samples.min(1024)),
            max_samples,
            total_observations: 0,
            running_sum_us: 0,
        }
    }

    /// Record a latency observation in microseconds.
    pub fn record(&mut self, latency_us: u64) {
        if self.samples.len() >= self.max_samples {
            // Remove the oldest sample.
            if let Some(oldest) = self.samples.first().copied() {
                self.running_sum_us = self.running_sum_us.saturating_sub(oldest);
                self.samples.remove(0);
            }
        }
        self.samples.push(latency_us);
        self.running_sum_us = self.running_sum_us.saturating_add(latency_us);
        self.total_observations += 1;
    }

    /// Return the P-th percentile latency (e.g., 50 for P50, 99 for P99).
    /// Returns `None` if no samples have been recorded.
    pub fn percentile(&self, p: u8) -> Option<u64> {
        if self.samples.is_empty() {
            return None;
        }
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        let idx = ((p as f64 / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
        Some(sorted[idx.min(sorted.len() - 1)])
    }

    /// Return mean latency in microseconds.
    pub fn mean(&self) -> Option<f64> {
        if self.samples.is_empty() {
            return None;
        }
        Some(self.running_sum_us as f64 / self.samples.len() as f64)
    }

    /// Return minimum latency.
    pub fn min(&self) -> Option<u64> {
        self.samples.iter().copied().min()
    }

    /// Return maximum latency.
    pub fn max(&self) -> Option<u64> {
        self.samples.iter().copied().max()
    }

    /// Number of samples currently held.
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }
}

/// Aggregated report for a single hot path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathReport {
    pub path: HotPath,
    pub p50_us: Option<u64>,
    pub p95_us: Option<u64>,
    pub p99_us: Option<u64>,
    pub mean_us: Option<f64>,
    pub min_us: Option<u64>,
    pub max_us: Option<u64>,
    pub total_observations: u64,
}

/// Performance monitor that tracks execution time of every hot path and
/// reports P50/P95/P99 latencies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceMonitor {
    /// Per-hot-path latency statistics.
    pub stats: BTreeMap<HotPath, LatencyStats>,
    /// Maximum samples per hot path.
    pub max_samples_per_path: usize,
    /// Alert thresholds: if P99 exceeds this (microseconds), flag it.
    pub alert_thresholds_us: BTreeMap<HotPath, u64>,
    /// Active alerts.
    pub active_alerts: Vec<PerformanceAlert>,
}

/// A performance alert when a hot path exceeds its latency threshold.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceAlert {
    pub path: HotPath,
    pub p99_us: u64,
    pub threshold_us: u64,
    pub block_height: u64,
}

impl PerformanceMonitor {
    pub fn new(max_samples_per_path: usize) -> Self {
        let mut alert_thresholds_us = BTreeMap::new();
        // Default alert thresholds (microseconds).
        alert_thresholds_us.insert(HotPath::BlockProduction, 5_000_000); // 5s
        alert_thresholds_us.insert(HotPath::TxVerification, 100_000); // 100ms
        alert_thresholds_us.insert(HotPath::StateCommit, 2_000_000); // 2s
        alert_thresholds_us.insert(HotPath::ProofVerification, 500_000); // 500ms
        alert_thresholds_us.insert(HotPath::DexRouting, 200_000); // 200ms
        alert_thresholds_us.insert(HotPath::ConsensusRound, 10_000_000); // 10s
        alert_thresholds_us.insert(HotPath::MerkleProof, 50_000); // 50ms
        alert_thresholds_us.insert(HotPath::IbcPacketRelay, 1_000_000); // 1s

        Self {
            stats: BTreeMap::new(),
            max_samples_per_path,
            alert_thresholds_us,
            active_alerts: Vec::new(),
        }
    }

    /// Record a latency observation for a hot path.
    pub fn record(&mut self, path: HotPath, latency_us: u64) {
        let stats = self
            .stats
            .entry(path)
            .or_insert_with(|| LatencyStats::new(self.max_samples_per_path));
        stats.record(latency_us);
    }

    /// Record a latency observation using a `Duration`.
    pub fn record_duration(&mut self, path: HotPath, duration: Duration) {
        self.record(path, duration.as_micros() as u64);
    }

    /// Generate a report for a single hot path.
    pub fn report(&self, path: HotPath) -> PathReport {
        let stats = self.stats.get(&path);
        PathReport {
            path,
            p50_us: stats.and_then(|s| s.percentile(50)),
            p95_us: stats.and_then(|s| s.percentile(95)),
            p99_us: stats.and_then(|s| s.percentile(99)),
            mean_us: stats.and_then(|s| s.mean()),
            min_us: stats.and_then(|s| s.min()),
            max_us: stats.and_then(|s| s.max()),
            total_observations: stats.map(|s| s.total_observations).unwrap_or(0),
        }
    }

    /// Generate reports for all tracked hot paths.
    pub fn report_all(&self) -> Vec<PathReport> {
        HotPath::all().iter().map(|&p| self.report(p)).collect()
    }

    /// Check all hot paths against their alert thresholds, returning new alerts.
    pub fn check_alerts(&mut self, block_height: u64) -> Vec<PerformanceAlert> {
        let mut new_alerts = Vec::new();
        for (&path, &threshold) in &self.alert_thresholds_us {
            if let Some(stats) = self.stats.get(&path) {
                if let Some(p99) = stats.percentile(99) {
                    if p99 > threshold {
                        let alert = PerformanceAlert {
                            path,
                            p99_us: p99,
                            threshold_us: threshold,
                            block_height,
                        };
                        new_alerts.push(alert.clone());
                        self.active_alerts.push(alert);
                    }
                }
            }
        }
        new_alerts
    }

    /// Set a custom alert threshold for a hot path.
    pub fn set_alert_threshold(&mut self, path: HotPath, threshold_us: u64) {
        self.alert_thresholds_us.insert(path, threshold_us);
    }

    /// Clear all recorded statistics.
    pub fn reset(&mut self) {
        self.stats.clear();
        self.active_alerts.clear();
    }
}

impl Default for PerformanceMonitor {
    fn default() -> Self {
        Self::new(10_000)
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Tests
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[cfg(test)]
mod tests {
    use super::*;

    // ── Rate Limiter Tests ──────────────────────────────────────────────

    #[test]
    fn rate_limiter_allows_within_burst() {
        let mut rl = RateLimiter::new();
        let now = 1_000_000u64;
        // Transfer burst is 200, so 200 consecutive calls should succeed.
        for _ in 0..200 {
            assert!(rl
                .check_rate_limit("alice", TransactionType::Transfer, now)
                .is_ok());
        }
        // 201st should fail.
        assert!(rl
            .check_rate_limit("alice", TransactionType::Transfer, now)
            .is_err());
    }

    #[test]
    fn rate_limiter_refills_over_time() {
        let mut rl = RateLimiter::new();
        let now = 1_000_000u64;
        // Exhaust burst.
        for _ in 0..200 {
            let _ = rl.check_rate_limit("alice", TransactionType::Transfer, now);
        }
        assert!(rl
            .check_rate_limit("alice", TransactionType::Transfer, now)
            .is_err());

        // Advance 1 second: refill_rate is 20/s, so 20 tokens refill.
        let later = now + 1;
        for _ in 0..20 {
            assert!(rl
                .check_rate_limit("alice", TransactionType::Transfer, later)
                .is_ok());
        }
        // 21st should fail again.
        assert!(rl
            .check_rate_limit("alice", TransactionType::Transfer, later)
            .is_err());
    }

    #[test]
    fn rate_limiter_governance_throttle() {
        let mut rl = RateLimiter::new();
        rl.governance_throttle("mallory", "suspicious activity");
        assert!(matches!(
            rl.check_rate_limit("mallory", TransactionType::Transfer, 1_000_000),
            Err(RateLimitError::GovernanceThrottle { .. })
        ));
        // Unthrottle.
        rl.governance_unthrottle("mallory");
        assert!(rl
            .check_rate_limit("mallory", TransactionType::Transfer, 1_000_000)
            .is_ok());
    }

    #[test]
    fn rate_limiter_emergency_multiplier() {
        let mut rl = RateLimiter::new();
        rl.set_emergency_multiplier(0.0); // Total halt.
        // First call may succeed (uses initial burst of a NEW bucket whose
        // refill_rate has been set to 0), but eventually no refill.
        let now = 1_000_000u64;
        // New bucket will have refill_rate 0, but full burst tokens.
        // After exhausting, no recovery.
        let mut success_count = 0u64;
        for _ in 0..300 {
            if rl
                .check_rate_limit("bob", TransactionType::Swap, now)
                .is_ok()
            {
                success_count += 1;
            }
        }
        // Should succeed up to the burst (100 for swaps), then fail.
        assert_eq!(success_count, 100);
    }

    #[test]
    fn rate_limiter_record_transaction() {
        let mut rl = RateLimiter::new();
        rl.record_transaction("alice", TransactionType::Transfer, 21000, 1_000_000);
        rl.record_transaction("alice", TransactionType::Transfer, 42000, 1_000_001);

        let key = RateLimitKey {
            account: "alice".into(),
            tx_type: TransactionType::Transfer,
        };
        let bucket = rl.buckets.get(&key).unwrap();
        assert_eq!(bucket.tx_count, 2);
        assert_eq!(bucket.gas_used, 63000);
    }

    #[test]
    fn rate_limiter_gc_removes_stale_buckets() {
        let mut rl = RateLimiter::new();
        let now = 1_000_000u64;
        let _ = rl.check_rate_limit("alice", TransactionType::Transfer, now);
        assert_eq!(rl.buckets.len(), 1);
        // Advance well past the window (default 3600s).
        rl.gc(now + 7200);
        assert_eq!(rl.buckets.len(), 0);
    }

    #[test]
    fn rate_limiter_separate_limits_per_type() {
        let mut rl = RateLimiter::new();
        let now = 1_000_000u64;
        // Exhaust transfer burst (200).
        for _ in 0..200 {
            let _ = rl.check_rate_limit("alice", TransactionType::Transfer, now);
        }
        assert!(rl
            .check_rate_limit("alice", TransactionType::Transfer, now)
            .is_err());
        // Swap should still work (separate bucket).
        assert!(rl
            .check_rate_limit("alice", TransactionType::Swap, now)
            .is_ok());
    }

    // ── Circuit Breaker Tests ───────────────────────────────────────────

    fn healthy_metrics(height: u64) -> BlockMetrics {
        BlockMetrics {
            height,
            tx_count: 100,
            total_gas: 1_000_000,
            max_oracle_deviation: 0.01,
            active_validators: 100,
            bridge_volume: 1_000_000,
        }
    }

    #[test]
    fn circuit_breaker_healthy_by_default() {
        let cb = ChainCircuitBreaker::default();
        assert_eq!(cb.check_health(), ChainHealthStatus::Healthy);
    }

    #[test]
    fn circuit_breaker_degrades_on_single_trigger() {
        let mut cb = ChainCircuitBreaker::default();
        let mut metrics = healthy_metrics(1);
        metrics.total_gas = 100_000_000; // Exceeds threshold.
        cb.evaluate_block(&metrics);
        assert_eq!(cb.check_health(), ChainHealthStatus::Degraded);
    }

    #[test]
    fn circuit_breaker_critical_on_multiple_triggers() {
        let mut cb = ChainCircuitBreaker::default();
        let metrics = BlockMetrics {
            height: 1,
            tx_count: 20_000,            // Exceeds
            total_gas: 100_000_000,      // Exceeds
            max_oracle_deviation: 0.5,   // Exceeds
            active_validators: 100,
            bridge_volume: 1_000_000,
        };
        cb.evaluate_block(&metrics);
        assert_eq!(cb.check_health(), ChainHealthStatus::Critical);
    }

    #[test]
    fn circuit_breaker_halts_on_many_triggers() {
        let mut cb = ChainCircuitBreaker::default();
        let metrics = BlockMetrics {
            height: 1,
            tx_count: 20_000,
            total_gas: 100_000_000,
            max_oracle_deviation: 0.5,
            active_validators: 2,                       // Below min
            bridge_volume: 2_000_000_000_000,           // Exceeds
        };
        cb.evaluate_block(&metrics);
        assert_eq!(cb.check_health(), ChainHealthStatus::Halted);
    }

    #[test]
    fn circuit_breaker_auto_recovery() {
        let mut cb = ChainCircuitBreaker::new(CircuitBreakerConfig {
            recovery_blocks: 3,
            ..Default::default()
        });
        // Trigger a halt.
        let bad = BlockMetrics {
            height: 1,
            tx_count: 20_000,
            total_gas: 100_000_000,
            max_oracle_deviation: 0.5,
            active_validators: 2,
            bridge_volume: 2_000_000_000_000,
        };
        cb.evaluate_block(&bad);
        assert!(cb.should_halt_subsystem(Subsystem::Dex));
        assert!(cb.should_halt_subsystem(Subsystem::IbcBridge));
        assert!(cb.should_halt_subsystem(Subsystem::Staking));

        // 3 healthy blocks should trigger auto-recovery.
        for h in 2..=4 {
            cb.evaluate_block(&healthy_metrics(h));
        }
        assert!(!cb.should_halt_subsystem(Subsystem::Dex));
        assert!(!cb.should_halt_subsystem(Subsystem::IbcBridge));
    }

    #[test]
    fn circuit_breaker_governance_override_persists() {
        let mut cb = ChainCircuitBreaker::new(CircuitBreakerConfig {
            recovery_blocks: 1,
            ..Default::default()
        });
        cb.governance_halt(Subsystem::IbcBridge, "security audit");
        assert!(cb.should_halt_subsystem(Subsystem::IbcBridge));

        // Even after healthy blocks, governance halt persists.
        for h in 1..=5 {
            cb.evaluate_block(&healthy_metrics(h));
        }
        assert!(cb.should_halt_subsystem(Subsystem::IbcBridge));

        // Governance resume clears it.
        cb.governance_resume(Subsystem::IbcBridge);
        assert!(!cb.should_halt_subsystem(Subsystem::IbcBridge));
    }

    // ── Audit Logger Tests ──────────────────────────────────────────────

    fn make_audit_entry(actor: &str, action: &str, height: u64) -> AuditEntry {
        AuditEntry {
            timestamp: 1_700_000_000 + height,
            block_height: height,
            tx_hash: format!("hash_{height}"),
            actor: actor.to_string(),
            action: action.to_string(),
            before_state: "{}".into(),
            after_state: "{\"balance\":100}".into(),
            gas_used: 21000,
            compliance_flags: vec!["kyc_verified".into()],
            prev_hash: String::new(),
            self_hash: String::new(),
        }
    }

    #[test]
    fn audit_log_merkle_chain_integrity() {
        let mut log = BlockchainAuditLog::new();
        for h in 1..=10 {
            log.log_state_change(make_audit_entry("alice", "transfer", h));
        }
        assert!(log.verify_chain_integrity().is_ok());
        assert_eq!(log.len(), 10);
    }

    #[test]
    fn audit_log_detects_tampering() {
        let mut log = BlockchainAuditLog::new();
        for h in 1..=5 {
            log.log_state_change(make_audit_entry("alice", "transfer", h));
        }
        // Tamper with entry 2.
        log.entries[2].action = "hacked".into();
        assert!(log.verify_chain_integrity().is_err());
    }

    #[test]
    fn audit_log_query_by_account() {
        let mut log = BlockchainAuditLog::new();
        log.log_state_change(make_audit_entry("alice", "transfer", 1));
        log.log_state_change(make_audit_entry("bob", "swap", 2));
        log.log_state_change(make_audit_entry("alice", "stake", 3));

        let alice_entries = log.query_by_account("alice");
        assert_eq!(alice_entries.len(), 2);
        assert_eq!(alice_entries[0].action, "transfer");
        assert_eq!(alice_entries[1].action, "stake");

        let bob_entries = log.query_by_account("bob");
        assert_eq!(bob_entries.len(), 1);
    }

    #[test]
    fn audit_log_query_by_block() {
        let mut log = BlockchainAuditLog::new();
        log.log_state_change(make_audit_entry("alice", "transfer", 5));
        log.log_state_change(make_audit_entry("bob", "swap", 5));
        log.log_state_change(make_audit_entry("alice", "stake", 6));

        let block5 = log.query_by_block(5);
        assert_eq!(block5.len(), 2);
        let block6 = log.query_by_block(6);
        assert_eq!(block6.len(), 1);
        let block7 = log.query_by_block(7);
        assert!(block7.is_empty());
    }

    #[test]
    fn audit_log_export_csv() {
        let mut log = BlockchainAuditLog::new();
        log.log_state_change(make_audit_entry("alice", "transfer", 1));
        let csv = log.export_csv();
        assert!(csv.starts_with("timestamp,block_height,tx_hash"));
        assert!(csv.contains("alice"));
        assert!(csv.contains("transfer"));
    }

    #[test]
    fn audit_log_export_json() {
        let mut log = BlockchainAuditLog::new();
        log.log_state_change(make_audit_entry("alice", "transfer", 1));
        let json = log.export_json().unwrap();
        let parsed: Vec<AuditEntry> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].actor, "alice");
    }

    #[test]
    fn audit_entry_self_hash_is_deterministic() {
        let e1 = make_audit_entry("alice", "transfer", 1);
        let e2 = make_audit_entry("alice", "transfer", 1);
        assert_eq!(e1.compute_hash(), e2.compute_hash());
    }

    // ── Invariant Verifier Tests ────────────────────────────────────────

    fn healthy_state() -> StateSnapshot {
        let mut total_supply = BTreeMap::new();
        total_supply.insert("upenumbra".into(), 1_000_000u128);

        let mut balances = BTreeMap::new();
        balances.insert(("upenumbra".into(), "alice".into()), 400_000u128);
        balances.insert(("upenumbra".into(), "bob".into()), 500_000u128);

        let mut fee_pool = BTreeMap::new();
        fee_pool.insert("upenumbra".into(), 100_000u128);

        let mut fees_collected = BTreeMap::new();
        fees_collected.insert("upenumbra".into(), 100_000u128);

        StateSnapshot {
            total_supply,
            balances,
            active_validators: 10,
            min_validators: 4,
            max_validators: 150,
            fee_pool,
            fees_collected,
            open_positions: 50,
            valid_positions: 50,
            active_auctions: 5,
            backed_auctions: 5,
            block_height: 100,
        }
    }

    #[test]
    fn invariant_verifier_passes_healthy_state() {
        let mut v = InvariantVerifier::new();
        let violations = v.verify_post_block(&healthy_state());
        assert!(violations.is_empty());
    }

    #[test]
    fn invariant_verifier_detects_supply_mismatch() {
        let mut v = InvariantVerifier::new();
        let mut state = healthy_state();
        // Break supply conservation: increase total without updating balances.
        state.total_supply.insert("upenumbra".into(), 2_000_000);
        let violations = v.verify_post_block(&state);
        assert!(!violations.is_empty());
        assert_eq!(violations[0].invariant_name, "supply_conservation");
        assert_eq!(violations[0].severity, InvariantSeverity::Critical);
    }

    #[test]
    fn invariant_verifier_detects_validator_below_min() {
        let mut v = InvariantVerifier::new();
        let mut state = healthy_state();
        state.active_validators = 2;
        let violations = v.verify_post_block(&state);
        assert!(violations.iter().any(|v| v.invariant_name == "validator_set_min"));
    }

    #[test]
    fn invariant_verifier_detects_validator_above_max() {
        let mut v = InvariantVerifier::new();
        let mut state = healthy_state();
        state.active_validators = 200;
        let violations = v.verify_post_block(&state);
        assert!(violations.iter().any(|v| v.invariant_name == "validator_set_max"));
    }

    #[test]
    fn invariant_verifier_detects_fee_pool_inconsistency() {
        let mut v = InvariantVerifier::new();
        let mut state = healthy_state();
        state.fee_pool.insert("upenumbra".into(), 50_000);
        // fees_collected is 100_000 but pool only has 50_000.
        // Also need to fix supply: total is 1_000_000, balances are 900_000, pool 50_000 = 950_000 != 1_000_000.
        // Adjust balances to avoid a supply_conservation violation.
        state.balances.insert(("upenumbra".into(), "alice".into()), 450_000);
        let violations = v.verify_post_block(&state);
        assert!(violations
            .iter()
            .any(|v| v.invariant_name == "fee_pool_consistency"));
    }

    #[test]
    fn invariant_verifier_detects_orphaned_positions() {
        let mut v = InvariantVerifier::new();
        let mut state = healthy_state();
        state.valid_positions = 40; // 10 orphaned.
        let violations = v.verify_post_block(&state);
        assert!(violations
            .iter()
            .any(|v| v.invariant_name == "no_orphaned_positions"));
    }

    #[test]
    fn invariant_verifier_detects_unbacked_auctions() {
        let mut v = InvariantVerifier::new();
        let mut state = healthy_state();
        state.backed_auctions = 3; // 2 unbacked.
        let violations = v.verify_post_block(&state);
        assert!(violations
            .iter()
            .any(|v| v.invariant_name == "no_unbacked_auctions"));
    }

    #[test]
    fn invariant_verifier_pre_commit_blocks_critical() {
        let mut v = InvariantVerifier::new();
        let mut state = healthy_state();
        state.total_supply.insert("upenumbra".into(), 999); // Supply mismatch = Critical.
        assert!(!v.verify_pre_commit(&state));

        // Healthy state should pass.
        assert!(v.verify_pre_commit(&healthy_state()));
    }

    // ── Performance Monitor Tests ───────────────────────────────────────

    #[test]
    fn perf_monitor_records_and_reports() {
        let mut pm = PerformanceMonitor::new(1000);
        for i in 0..100 {
            pm.record(HotPath::BlockProduction, i * 1000); // 0..99ms
        }
        let report = pm.report(HotPath::BlockProduction);
        assert_eq!(report.total_observations, 100);
        assert!(report.p50_us.is_some());
        assert!(report.p99_us.is_some());
        // P50 should be around 49_000-50_000.
        let p50 = report.p50_us.unwrap();
        assert!(p50 >= 45_000 && p50 <= 55_000, "P50 was {p50}");
    }

    #[test]
    fn perf_monitor_p99_is_high() {
        let mut pm = PerformanceMonitor::new(1000);
        // 90 fast, 10 slow — ensures P99 lands in the slow bucket.
        for _ in 0..90 {
            pm.record(HotPath::TxVerification, 100);
        }
        for _ in 0..10 {
            pm.record(HotPath::TxVerification, 1_000_000); // 1s outliers.
        }
        let report = pm.report(HotPath::TxVerification);
        let p99 = report.p99_us.unwrap();
        assert!(p99 >= 100_000, "P99 should capture the outliers, was {p99}");
    }

    #[test]
    fn perf_monitor_alerts_fire_when_exceeded() {
        let mut pm = PerformanceMonitor::new(1000);
        pm.set_alert_threshold(HotPath::DexRouting, 50_000); // 50ms
        for _ in 0..100 {
            pm.record(HotPath::DexRouting, 100_000); // All above threshold.
        }
        let alerts = pm.check_alerts(42);
        assert!(!alerts.is_empty());
        assert_eq!(alerts[0].path, HotPath::DexRouting);
        assert_eq!(alerts[0].block_height, 42);
    }

    #[test]
    fn perf_monitor_no_alerts_when_within_threshold() {
        let mut pm = PerformanceMonitor::new(1000);
        pm.set_alert_threshold(HotPath::DexRouting, 500_000);
        for _ in 0..100 {
            pm.record(HotPath::DexRouting, 1000); // 1ms, well within.
        }
        let alerts = pm.check_alerts(42);
        assert!(alerts.is_empty());
    }

    #[test]
    fn perf_monitor_report_all_covers_every_path() {
        let pm = PerformanceMonitor::new(100);
        let reports = pm.report_all();
        assert_eq!(reports.len(), HotPath::all().len());
    }

    #[test]
    fn perf_monitor_circular_buffer() {
        let mut pm = PerformanceMonitor::new(10);
        // Record 20 samples; only 10 should be retained.
        for i in 0..20 {
            pm.record(HotPath::StateCommit, i * 100);
        }
        let stats = pm.stats.get(&HotPath::StateCommit).unwrap();
        assert_eq!(stats.sample_count(), 10);
        assert_eq!(stats.total_observations, 20);
    }

    #[test]
    fn latency_stats_empty_returns_none() {
        let stats = LatencyStats::new(100);
        assert!(stats.percentile(50).is_none());
        assert!(stats.mean().is_none());
        assert!(stats.min().is_none());
        assert!(stats.max().is_none());
    }

    #[test]
    fn perf_monitor_reset_clears_all() {
        let mut pm = PerformanceMonitor::new(100);
        pm.record(HotPath::BlockProduction, 1000);
        pm.check_alerts(1);
        pm.reset();
        assert!(pm.stats.is_empty());
        assert!(pm.active_alerts.is_empty());
    }

    // ── Integration: All systems together ───────────────────────────────

    #[test]
    fn integration_all_systems_initialize() {
        let _rl = RateLimiter::new();
        let _cb = ChainCircuitBreaker::default();
        let _al = BlockchainAuditLog::new();
        let _iv = InvariantVerifier::new();
        let _pm = PerformanceMonitor::default();
        // All systems should construct without panicking.
    }

    #[test]
    fn integration_circuit_breaker_feeds_audit_log() {
        let mut cb = ChainCircuitBreaker::default();
        let mut log = BlockchainAuditLog::new();

        let bad = BlockMetrics {
            height: 42,
            tx_count: 20_000,
            total_gas: 100_000_000,
            max_oracle_deviation: 0.5,
            active_validators: 100,
            bridge_volume: 1_000_000,
        };
        cb.evaluate_block(&bad);

        // Log the circuit breaker status change.
        let entry = AuditEntry {
            timestamp: 1_700_000_042,
            block_height: 42,
            tx_hash: "system".into(),
            actor: "circuit_breaker".into(),
            action: format!("status_change:{:?}", cb.check_health()),
            before_state: "Healthy".into(),
            after_state: format!("{:?}", cb.check_health()),
            gas_used: 0,
            compliance_flags: vec!["system_event".into()],
            prev_hash: String::new(),
            self_hash: String::new(),
        };
        log.log_state_change(entry);
        assert_eq!(log.len(), 1);
        assert!(log.verify_chain_integrity().is_ok());
    }
}
