//! Risk Guard — Transaction Anomaly Detection
//!
//! Production-grade risk assessment with:
//! - EWMA-based behavioral profiling per address
//! - Whale detection with configurable thresholds
//! - Velocity checks (tx count + value per hour)
//! - Value anomaly detection (deviation from address average)
//! - Persistent alert history in JMT
//! - Automatic account freezing above block threshold
//! - Daily/weekly risk statistics

use anyhow::Result;
use cnidarium::{StateRead, StateWrite};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::amount;

/// Stored risk profile for an address (persisted in JMT).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRiskProfile {
    pub address: String,
    /// Total transactions observed.
    pub total_txs: u64,
    /// Average transaction value (EWMA).
    pub avg_value: f64,
    /// Standard deviation estimate (EWMA).
    pub std_value: f64,
    /// Maximum single transaction value ever seen.
    #[serde(with = "amount")]
    pub max_value: u128,
    /// Total value transacted.
    #[serde(with = "amount")]
    pub total_value: u128,
    /// Last transaction timestamp.
    pub last_tx_at: i64,
    /// Recent hourly tx count.
    pub recent_hourly_count: u32,
    /// Recent hourly value.
    #[serde(with = "amount")]
    pub recent_hourly_value: u128,
    /// Number of risk alerts triggered.
    pub alert_count: u32,
    /// Number of times this address was blocked.
    pub block_count: u32,
    /// Whether this address has been auto-frozen by risk guard.
    pub auto_frozen: bool,
    /// Unique recipients interacted with.
    pub unique_counterparties: u32,
    /// First transaction timestamp.
    pub first_tx_at: i64,
}

impl Default for StoredRiskProfile {
    fn default() -> Self {
        Self {
            address: String::new(),
            total_txs: 0,
            avg_value: 0.0,
            std_value: 0.0,
            max_value: 0,
            total_value: 0,
            last_tx_at: 0,
            recent_hourly_count: 0,
            recent_hourly_value: 0,
            alert_count: 0,
            block_count: 0,
            auto_frozen: false,
            unique_counterparties: 0,
            first_tx_at: 0,
        }
    }
}

/// A stored risk alert (persisted in JMT for audit trail).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAlert {
    /// Unique alert ID (SHA-256 of content).
    pub id: String,
    /// Address that triggered the alert.
    pub address: String,
    /// Transaction value that triggered it.
    #[serde(with = "amount")]
    pub value: u128,
    /// Risk score at time of alert.
    pub score: f64,
    /// Action taken.
    pub action: String,
    /// Reasons for the alert.
    pub reasons: Vec<String>,
    /// Timestamp.
    pub timestamp: i64,
    /// Whether this alert has been reviewed.
    pub reviewed: bool,
}

/// Risk assessment result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskAction {
    Allow,
    Flag,
    Hold,
    Block,
}

/// Risk assessment with score and reasoning.
#[derive(Debug, Clone)]
pub struct RiskAssessment {
    pub action: RiskAction,
    pub score: f64,
    pub reasons: Vec<String>,
}

/// Assess the risk of a transaction.
///
/// Checks: whale threshold, value anomaly (z-score), velocity (count + value),
/// new account behavior, and auto-freeze status.
pub async fn assess_transaction<S: StateRead>(
    state: &S,
    sender: &str,
    value: u128,
    whale_threshold: u128,
    max_tx_per_hour: u32,
) -> Result<RiskAssessment> {
    let profile = get_risk_profile(state, sender).await?;
    let mut score: f64 = 0.0;
    let mut reasons = Vec::new();

    // Check if auto-frozen
    if profile.auto_frozen {
        return Ok(RiskAssessment {
            action: RiskAction::Block,
            score: 1.0,
            reasons: vec!["Address auto-frozen by risk guard".into()],
        });
    }

    // 1. Whale check (30% weight)
    if whale_threshold > 0 && value > whale_threshold {
        let whale_score = (value as f64 / whale_threshold as f64).min(3.0) / 3.0;
        score += whale_score * 0.3;
        reasons.push(format!(
            "Whale alert: value {} exceeds threshold {} ({:.0}x)",
            value, whale_threshold, value as f64 / whale_threshold as f64
        ));
    }

    // 2. Value anomaly via z-score (25% weight)
    if profile.total_txs > 10 && profile.std_value > 0.0 {
        let z_score = (value as f64 - profile.avg_value) / profile.std_value;
        if z_score > 3.0 {
            let anomaly_score = ((z_score - 3.0) / 5.0).min(1.0);
            score += anomaly_score * 0.25;
            reasons.push(format!(
                "Value anomaly: z-score {:.2} (value={}, avg={:.0}, std={:.0})",
                z_score, value, profile.avg_value, profile.std_value
            ));
        }
    } else if profile.total_txs > 5 && profile.avg_value > 0.0 {
        // Fallback: simple ratio check if not enough data for z-score
        let ratio = value as f64 / profile.avg_value;
        if ratio > 10.0 {
            let anomaly_score = ((ratio - 10.0) / 20.0).min(0.5);
            score += anomaly_score * 0.25;
            reasons.push(format!("Value ratio: {:.1}x above average", ratio));
        }
    }

    // 3. Velocity check — tx count (15% weight)
    if max_tx_per_hour > 0 && profile.recent_hourly_count >= max_tx_per_hour {
        let excess = profile.recent_hourly_count as f64 / max_tx_per_hour as f64;
        score += (excess - 1.0).min(1.0) * 0.15;
        reasons.push(format!(
            "Velocity: {} txs/hour exceeds limit {} ({:.1}x)",
            profile.recent_hourly_count, max_tx_per_hour, excess
        ));
    }

    // 4. Velocity check — value per hour (15% weight)
    let hourly_value_limit = whale_threshold * 10; // 10x whale threshold per hour
    if hourly_value_limit > 0 && profile.recent_hourly_value + value > hourly_value_limit {
        let excess = (profile.recent_hourly_value + value) as f64 / hourly_value_limit as f64;
        score += (excess - 1.0).min(1.0) * 0.15;
        reasons.push(format!(
            "Hourly value: {} + {} exceeds limit {}",
            profile.recent_hourly_value, value, hourly_value_limit
        ));
    }

    // 5. New account risk (10% weight) — accounts with < 5 txs get extra scrutiny
    if profile.total_txs < 5 && value > whale_threshold / 10 {
        score += 0.1;
        reasons.push(format!(
            "New account: only {} prior txs, large value {}",
            profile.total_txs, value
        ));
    }

    // 6. Repeated blocks (5% weight) — addresses that have been blocked before
    if profile.block_count > 0 {
        let repeat_score = (profile.block_count as f64 / 5.0).min(1.0);
        score += repeat_score * 0.05;
        reasons.push(format!("Repeat offender: {} prior blocks", profile.block_count));
    }

    let score = score.min(1.0);
    let action = if score >= 0.9 {
        RiskAction::Block
    } else if score >= 0.6 {
        RiskAction::Hold
    } else if !reasons.is_empty() {
        RiskAction::Flag
    } else {
        RiskAction::Allow
    };

    Ok(RiskAssessment { action, score, reasons })
}

/// Update the risk profile and store alerts for an address.
pub async fn update_risk_profile<S: StateWrite + StateRead>(
    state: &mut S,
    sender: &str,
    value: u128,
    timestamp: i64,
) -> Result<()> {
    let mut profile = get_risk_profile(state, sender).await?;

    profile.address = sender.to_string();
    profile.total_txs += 1;
    profile.total_value += value;
    if value > profile.max_value {
        profile.max_value = value;
    }
    if profile.first_tx_at == 0 {
        profile.first_tx_at = timestamp;
    }

    // EWMA update for mean
    let alpha = if profile.total_txs < 10 { 0.3 } else { 0.05 };
    let old_avg = profile.avg_value;
    profile.avg_value = old_avg * (1.0 - alpha) + value as f64 * alpha;

    // EWMA update for standard deviation
    let diff = value as f64 - old_avg;
    let old_var = profile.std_value * profile.std_value;
    let new_var = old_var * (1.0 - alpha) + alpha * diff * diff;
    profile.std_value = new_var.sqrt();

    // Hourly count and value (reset if more than 1 hour since last tx)
    let elapsed = timestamp - profile.last_tx_at;
    if elapsed > 3600 || profile.last_tx_at == 0 {
        profile.recent_hourly_count = 1;
        profile.recent_hourly_value = value;
    } else {
        profile.recent_hourly_count += 1;
        profile.recent_hourly_value += value;
    }
    profile.last_tx_at = timestamp;

    put_risk_profile(state, sender, &profile);
    Ok(())
}

/// Store a risk alert in JMT for audit trail.
pub async fn store_alert<S: StateWrite>(
    state: &mut S,
    address: &str,
    value: u128,
    score: f64,
    action: RiskAction,
    reasons: &[String],
    timestamp: i64,
) {
    // Generate alert ID from content
    let mut hasher = Sha256::new();
    hasher.update(address.as_bytes());
    hasher.update(&value.to_le_bytes());
    hasher.update(&timestamp.to_le_bytes());
    let hash = hasher.finalize();
    let alert_id = hex::encode(&hash[..16]);

    let alert = StoredAlert {
        id: alert_id.clone(),
        address: address.to_string(),
        value,
        score,
        action: match action {
            RiskAction::Allow => "allow",
            RiskAction::Flag => "flag",
            RiskAction::Hold => "hold",
            RiskAction::Block => "block",
        }.to_string(),
        reasons: reasons.to_vec(),
        timestamp,
        reviewed: false,
    };

    let key = format!("isla/risk/alert/{}", alert_id);
    if let Ok(bytes) = serde_json::to_vec(&alert) {
        state.put_raw(key, bytes);
    }

    // Update alert counter
    let counter_key = "isla/risk/alert_count";
    let count: u64 = match state.get_raw(counter_key).await {
        Ok(Some(bytes)) => serde_json::from_slice(&bytes).unwrap_or(0),
        _ => 0,
    };
    if let Ok(bytes) = serde_json::to_vec(&(count + 1)) {
        state.put_raw(counter_key.to_string(), bytes);
    }
}

/// Auto-freeze an address that exceeds the block threshold.
pub async fn auto_freeze_if_needed<S: StateWrite + StateRead>(
    state: &mut S,
    address: &str,
    action: RiskAction,
) -> Result<bool> {
    if action != RiskAction::Block {
        return Ok(false);
    }

    let mut profile = get_risk_profile(state, address).await?;
    profile.block_count += 1;
    profile.alert_count += 1;

    // Auto-freeze after 3 blocks
    if profile.block_count >= 3 && !profile.auto_frozen {
        profile.auto_frozen = true;
        // Also freeze the account via the main account state
        use crate::component::StateWriteExt;
        state.put_isla_frozen(address, true);

        put_risk_profile(state, address, &profile);
        return Ok(true);
    }

    put_risk_profile(state, address, &profile);
    Ok(false)
}

/// Get risk profile from JMT.
pub async fn get_risk_profile<S: StateRead>(state: &S, address: &str) -> Result<StoredRiskProfile> {
    let key = format!("isla/risk/profile/{}", address);
    let raw = state.get_raw(&key).await?;
    match raw {
        Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
        None => Ok(StoredRiskProfile::default()),
    }
}

/// Store risk profile in JMT.
fn put_risk_profile<S: StateWrite>(state: &mut S, address: &str, profile: &StoredRiskProfile) {
    let key = format!("isla/risk/profile/{}", address);
    let bytes = serde_json::to_vec(profile).expect("profile serialization");
    state.put_raw(key, bytes);
}

/// Simple hex encoding (avoiding external dependency).
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
}

/// Pure scoring function (testable without async state).
/// Returns (score, reasons).
pub fn compute_risk_score(
    profile: &StoredRiskProfile,
    value: u128,
    whale_threshold: u128,
    max_tx_per_hour: u32,
) -> (f64, Vec<String>) {
    let mut score: f64 = 0.0;
    let mut reasons = Vec::new();

    if profile.auto_frozen {
        return (1.0, vec!["Address auto-frozen".into()]);
    }

    // Whale check (30%)
    if whale_threshold > 0 && value > whale_threshold {
        let ws = (value as f64 / whale_threshold as f64).min(3.0) / 3.0;
        score += ws * 0.3;
        reasons.push(format!("Whale: {:.0}x threshold", value as f64 / whale_threshold as f64));
    }

    // Z-score anomaly (25%)
    if profile.total_txs > 10 && profile.std_value > 0.0 {
        let z = (value as f64 - profile.avg_value) / profile.std_value;
        if z > 3.0 {
            score += ((z - 3.0) / 5.0).min(1.0) * 0.25;
            reasons.push(format!("Z-score: {:.2}", z));
        }
    } else if profile.total_txs > 5 && profile.avg_value > 0.0 {
        let ratio = value as f64 / profile.avg_value;
        if ratio > 10.0 {
            score += ((ratio - 10.0) / 20.0).min(0.5) * 0.25;
            reasons.push(format!("Ratio: {:.1}x avg", ratio));
        }
    }

    // Velocity count (15%)
    if max_tx_per_hour > 0 && profile.recent_hourly_count >= max_tx_per_hour {
        let excess = profile.recent_hourly_count as f64 / max_tx_per_hour as f64;
        score += (excess - 1.0).min(1.0) * 0.15;
        reasons.push(format!("Velocity: {}/hr", profile.recent_hourly_count));
    }

    // Velocity value (15%)
    let hourly_limit = whale_threshold * 10;
    if hourly_limit > 0 && profile.recent_hourly_value + value > hourly_limit {
        let excess = (profile.recent_hourly_value + value) as f64 / hourly_limit as f64;
        score += (excess - 1.0).min(1.0) * 0.15;
        reasons.push(format!("Hourly value: {} + {}", profile.recent_hourly_value, value));
    }

    // New account (10%)
    if profile.total_txs < 5 && whale_threshold > 0 && value > whale_threshold / 10 {
        score += 0.1;
        reasons.push(format!("New account: {} txs", profile.total_txs));
    }

    // Repeat offender (5%)
    if profile.block_count > 0 {
        score += (profile.block_count as f64 / 5.0).min(1.0) * 0.05;
        reasons.push(format!("Prior blocks: {}", profile.block_count));
    }

    (score.min(1.0), reasons)
}

/// Determine action from score.
pub fn score_to_action(score: f64, reasons: &[String]) -> RiskAction {
    if score >= 0.9 { RiskAction::Block }
    else if score >= 0.6 { RiskAction::Hold }
    else if !reasons.is_empty() { RiskAction::Flag }
    else { RiskAction::Allow }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_profile() -> StoredRiskProfile {
        StoredRiskProfile::default()
    }

    fn mature_profile() -> StoredRiskProfile {
        StoredRiskProfile {
            address: "test".into(),
            total_txs: 100,
            avg_value: 1_000_000.0,
            std_value: 200_000.0,
            max_value: 5_000_000,
            total_value: 100_000_000,
            last_tx_at: 1000,
            recent_hourly_count: 5,
            recent_hourly_value: 5_000_000,
            alert_count: 0,
            block_count: 0,
            auto_frozen: false,
            unique_counterparties: 10,
            first_tx_at: 500,
        }
    }

    #[test]
    fn normal_transaction_scores_zero() {
        let profile = mature_profile();
        let (score, reasons) = compute_risk_score(&profile, 1_000_000, 10_000_000_000, 100);
        assert!(score < 0.01, "Normal tx should score near 0, got {}", score);
        assert!(reasons.is_empty());
    }

    #[test]
    fn whale_transaction_flags() {
        let profile = mature_profile();
        let (score, reasons) = compute_risk_score(&profile, 50_000_000_000, 10_000_000_000, 100);
        assert!(score > 0.0);
        assert!(reasons.iter().any(|r| r.contains("Whale")));
    }

    #[test]
    fn z_score_anomaly_detected() {
        let profile = mature_profile(); // avg=1M, std=200K
        // Value 10x std above mean: 1M + 10*200K = 3M
        let (score, reasons) = compute_risk_score(&profile, 3_000_000, 10_000_000_000, 100);
        assert!(score > 0.0, "Z-score anomaly should be detected");
        assert!(reasons.iter().any(|r| r.contains("Z-score")));
    }

    #[test]
    fn velocity_limit_triggers() {
        let mut profile = mature_profile();
        profile.recent_hourly_count = 150; // Over limit of 100
        let (score, reasons) = compute_risk_score(&profile, 1_000, 10_000_000_000, 100);
        assert!(score > 0.0);
        assert!(reasons.iter().any(|r| r.contains("Velocity")));
    }

    #[test]
    fn auto_frozen_blocks_immediately() {
        let mut profile = mature_profile();
        profile.auto_frozen = true;
        let (score, reasons) = compute_risk_score(&profile, 1, 10_000_000_000, 100);
        assert_eq!(score, 1.0);
        assert!(reasons[0].contains("frozen"));
    }

    #[test]
    fn new_account_high_value_flagged() {
        let profile = StoredRiskProfile { total_txs: 2, ..default_profile() };
        let (score, reasons) = compute_risk_score(&profile, 5_000_000_000, 10_000_000_000, 100);
        assert!(score > 0.0);
        assert!(reasons.iter().any(|r| r.contains("New account")));
    }

    #[test]
    fn repeat_offender_penalized() {
        let mut profile = mature_profile();
        profile.block_count = 5;
        let (score, reasons) = compute_risk_score(&profile, 1_000, 10_000_000_000, 100);
        assert!(score > 0.0);
        assert!(reasons.iter().any(|r| r.contains("Prior blocks")));
    }

    #[test]
    fn score_to_action_thresholds() {
        assert_eq!(score_to_action(0.0, &[]), RiskAction::Allow);
        assert_eq!(score_to_action(0.3, &["test".into()]), RiskAction::Flag);
        assert_eq!(score_to_action(0.7, &["test".into()]), RiskAction::Hold);
        assert_eq!(score_to_action(0.95, &["test".into()]), RiskAction::Block);
    }

    #[test]
    fn hex_encoding() {
        assert_eq!(hex::encode(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        assert_eq!(hex::encode(&[0x00, 0xff]), "00ff");
    }

    #[test]
    fn stored_alert_serialization() {
        let alert = StoredAlert {
            id: "test123".into(),
            address: "isla1alice".into(),
            value: 1_000_000,
            score: 0.75,
            action: "hold".into(),
            reasons: vec!["whale".into()],
            timestamp: 1000,
            reviewed: false,
        };
        let json = serde_json::to_string(&alert).unwrap();
        let parsed: StoredAlert = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.id, "test123");
        assert_eq!(parsed.score, 0.75);
    }
}
