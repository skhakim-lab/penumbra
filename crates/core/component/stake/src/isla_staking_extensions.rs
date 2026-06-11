//! ISLA Staking Extensions
//!
//! Extends Penumbra's staking with DAG validator management,
//! Islamic Mudarabah staking pools, reputation scoring,
//! geographic distribution enforcement, and DAG slashing.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ── DAG Validator Management ──

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagValidatorProfile {
    pub identity_key: String,
    pub dag_public_key: [u8; 32],
    pub worker_count: u32,
    pub worker_addresses: Vec<String>,
    pub region: String,
    pub country: String,
    pub latency_ms_avg: u64,
    pub uptime_pct: f64,
    pub dag_rounds_participated: u64,
    pub dag_rounds_missed: u64,
    pub dag_vertices_produced: u64,
    pub reputation_score: f64,
    pub sharia_board_certified: bool,
    pub last_attestation_round: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagValidatorSet {
    pub epoch: u64,
    pub validators: Vec<DagValidatorProfile>,
    pub total_stake: u128,
    pub quorum_stake: u128,
    pub min_validators: u32,
    pub max_validators: u32,
    pub geographic_distribution: HashMap<String, u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagPerformanceMetrics {
    pub validator_id: String,
    pub epoch: u64,
    pub vertices_proposed: u64,
    pub vertices_included: u64,
    pub inclusion_rate: f64,
    pub avg_vertex_size: u64,
    pub avg_latency_ms: u64,
    pub equivocations_detected: u32,
    pub downtime_rounds: u64,
    pub rewards_earned: u128,
    pub penalties_incurred: u128,
}

pub fn create_dag_validator_profile(identity_key: &str, region: &str, country: &str, workers: u32) -> DagValidatorProfile {
    DagValidatorProfile {
        identity_key: identity_key.to_string(),
        dag_public_key: [0u8; 32],
        worker_count: workers,
        worker_addresses: (0..workers).map(|i| format!("{}:worker-{}", identity_key, i)).collect(),
        region: region.to_string(),
        country: country.to_string(),
        latency_ms_avg: 0,
        uptime_pct: 100.0,
        dag_rounds_participated: 0,
        dag_rounds_missed: 0,
        dag_vertices_produced: 0,
        reputation_score: 100.0,
        sharia_board_certified: false,
        last_attestation_round: 0,
    }
}

/// Reputation score: 40% inclusion + 30% uptime + 20% latency + 10% honesty
pub fn calculate_reputation_score(metrics: &DagPerformanceMetrics) -> f64 {
    let inclusion = metrics.inclusion_rate * 40.0;
    let uptime = if metrics.vertices_proposed > 0 {
        (1.0 - (metrics.downtime_rounds as f64 / metrics.vertices_proposed as f64)) * 30.0
    } else {
        0.0
    };
    let latency = if metrics.avg_latency_ms < 100 { 20.0 }
    else if metrics.avg_latency_ms < 200 { 15.0 }
    else if metrics.avg_latency_ms < 500 { 10.0 }
    else { 5.0 };
    let honesty = if metrics.equivocations_detected == 0 { 10.0 } else { 0.0 };
    (inclusion + uptime + latency + honesty).min(100.0).max(0.0)
}

pub fn check_geographic_distribution(set: &DagValidatorSet) -> Vec<String> {
    let mut warnings = Vec::new();
    let total = set.validators.len() as f64;
    if total == 0.0 { return warnings; }
    for (region, count) in &set.geographic_distribution {
        let pct = *count as f64 / total * 100.0;
        if pct > 50.0 {
            warnings.push(format!("Region {} has {:.0}% of validators (max 50%)", region, pct));
        }
    }
    if set.geographic_distribution.len() < 3 {
        warnings.push("Less than 3 geographic regions represented".to_string());
    }
    warnings
}

pub fn calculate_quorum_stake(total_stake: u128) -> u128 {
    (total_stake * 2 / 3) + 1
}

/// Progressive slashing: 0.1% → 1% → 10%, with concentration multiplier
pub fn calculate_dag_slashing_penalty(equivocations: u32, validator_stake: u128, total_stake: u128) -> u128 {
    let rate_bps: u128 = match equivocations {
        0 => 0,
        1 => 10,
        2 => 100,
        _ => 1000,
    };
    let stake_pct = if total_stake > 0 { validator_stake * 10000 / total_stake } else { 0 };
    let concentration_multiplier: u128 = if stake_pct > 3000 { 2 } else { 1 };
    validator_stake * rate_bps * concentration_multiplier / 10000
}

// ── Islamic Mudarabah Staking Pool ──

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IslamicStakingPool {
    pub pool_id: String,
    pub total_staked: u128,
    pub total_rewards_earned: u128,
    pub bank_mudarib_share_pct: f64,
    pub delegator_share_pct: f64,
    pub per_delegator: Vec<DelegatorShare>,
    pub epoch: u64,
    pub sharia_certified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegatorShare {
    pub delegator_id: String,
    pub staked_amount: u128,
    pub share_of_pool_pct: f64,
    pub rewards_earned: u128,
    pub rewards_pending: u128,
}

pub fn create_islamic_staking_pool(bank_share_pct: f64) -> IslamicStakingPool {
    IslamicStakingPool {
        pool_id: "isla-mudarabah-staking".to_string(),
        total_staked: 0,
        total_rewards_earned: 0,
        bank_mudarib_share_pct: bank_share_pct,
        delegator_share_pct: 100.0 - bank_share_pct,
        per_delegator: Vec::new(),
        epoch: 0,
        sharia_certified: true,
    }
}

pub fn add_delegator(pool: &mut IslamicStakingPool, delegator_id: &str, amount: u128) {
    pool.total_staked += amount;
    pool.per_delegator.push(DelegatorShare {
        delegator_id: delegator_id.to_string(),
        staked_amount: amount,
        share_of_pool_pct: 0.0,
        rewards_earned: 0,
        rewards_pending: 0,
    });
}

pub fn distribute_staking_rewards(pool: &mut IslamicStakingPool, total_rewards: u128) -> (u128, Vec<(String, u128)>) {
    if pool.total_staked == 0 || total_rewards == 0 {
        return (0, vec![]);
    }
    let bank_share = total_rewards * (pool.bank_mudarib_share_pct * 100.0) as u128 / 10000;
    let delegator_total = total_rewards - bank_share;
    let mut distributions = Vec::new();
    for d in &mut pool.per_delegator {
        let share = delegator_total * d.staked_amount / pool.total_staked;
        d.rewards_earned += share;
        d.rewards_pending += share;
        d.share_of_pool_pct = d.staked_amount as f64 / pool.total_staked as f64 * 100.0;
        distributions.push((d.delegator_id.clone(), share));
    }
    pool.total_rewards_earned += total_rewards;
    (bank_share, distributions)
}

pub fn build_default_isla_dag_validators() -> DagValidatorSet {
    let validators = vec![
        create_dag_validator_profile("isla1val_uae", "middle_east", "UAE", 4),
        create_dag_validator_profile("isla1val_saudi", "middle_east", "Saudi Arabia", 3),
        create_dag_validator_profile("isla1val_malaysia", "southeast_asia", "Malaysia", 3),
        create_dag_validator_profile("isla1val_bahrain", "middle_east", "Bahrain", 2),
        create_dag_validator_profile("isla1val_turkey", "europe", "Turkey", 2),
        create_dag_validator_profile("isla1val_indonesia", "southeast_asia", "Indonesia", 2),
        create_dag_validator_profile("isla1val_uk", "europe", "UK", 2),
    ];
    let total_stake: u128 = 7_000_000_000_000;
    let mut geo = HashMap::new();
    geo.insert("middle_east".to_string(), 3);
    geo.insert("southeast_asia".to_string(), 2);
    geo.insert("europe".to_string(), 2);
    DagValidatorSet {
        epoch: 0, validators, total_stake,
        quorum_stake: calculate_quorum_stake(total_stake),
        min_validators: 4, max_validators: 100,
        geographic_distribution: geo,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reputation_perfect_validator() {
        let m = DagPerformanceMetrics {
            validator_id: "test".into(), epoch: 1, vertices_proposed: 100,
            vertices_included: 100, inclusion_rate: 1.0, avg_vertex_size: 1000,
            avg_latency_ms: 50, equivocations_detected: 0, downtime_rounds: 0,
            rewards_earned: 1000, penalties_incurred: 0,
        };
        let score = calculate_reputation_score(&m);
        assert!((score - 100.0).abs() < 0.01);
    }

    #[test]
    fn test_reputation_poor_validator() {
        let m = DagPerformanceMetrics {
            validator_id: "test".into(), epoch: 1, vertices_proposed: 100,
            vertices_included: 50, inclusion_rate: 0.5, avg_vertex_size: 1000,
            avg_latency_ms: 600, equivocations_detected: 2, downtime_rounds: 30,
            rewards_earned: 100, penalties_incurred: 500,
        };
        let score = calculate_reputation_score(&m);
        assert!(score < 50.0);
    }

    #[test]
    fn test_quorum_calculation() {
        assert_eq!(calculate_quorum_stake(300), 201);
        assert_eq!(calculate_quorum_stake(100), 67);
    }

    #[test]
    fn test_slashing_progressive() {
        let s1 = calculate_dag_slashing_penalty(1, 1_000_000, 10_000_000);
        let s2 = calculate_dag_slashing_penalty(2, 1_000_000, 10_000_000);
        let s3 = calculate_dag_slashing_penalty(3, 1_000_000, 10_000_000);
        assert!(s1 < s2);
        assert!(s2 < s3);
    }

    #[test]
    fn test_slashing_concentration_multiplier() {
        let normal = calculate_dag_slashing_penalty(1, 1_000_000, 10_000_000); // 10%
        let concentrated = calculate_dag_slashing_penalty(1, 4_000_000, 10_000_000); // 40%
        assert!(concentrated > normal); // 2x multiplier
    }

    #[test]
    fn test_geographic_distribution_warning() {
        let set = build_default_isla_dag_validators();
        let warnings = check_geographic_distribution(&set);
        // 3 regions, none > 50% — should have no warnings about concentration
        // (3/7 = 43% for middle_east, which is under 50%)
        for w in &warnings {
            assert!(!w.contains("has") || !w.contains("50%"));
        }
    }

    #[test]
    fn test_islamic_pool_creation() {
        let pool = create_islamic_staking_pool(30.0);
        assert_eq!(pool.bank_mudarib_share_pct, 30.0);
        assert_eq!(pool.delegator_share_pct, 70.0);
        assert!(pool.sharia_certified);
    }

    #[test]
    fn test_staking_reward_distribution() {
        let mut pool = create_islamic_staking_pool(30.0);
        add_delegator(&mut pool, "alice", 700);
        add_delegator(&mut pool, "bob", 300);
        let (bank, dist) = distribute_staking_rewards(&mut pool, 1000);
        assert_eq!(bank, 300); // 30%
        let alice_share = dist.iter().find(|(id, _)| id == "alice").unwrap().1;
        let bob_share = dist.iter().find(|(id, _)| id == "bob").unwrap().1;
        assert_eq!(alice_share, 490); // 70% of 700 = 490
        assert_eq!(bob_share, 210);   // 70% of 300 = 210
    }

    #[test]
    fn test_default_validators() {
        let set = build_default_isla_dag_validators();
        assert_eq!(set.validators.len(), 7);
        assert!(set.quorum_stake > set.total_stake / 2);
        assert_eq!(set.geographic_distribution.len(), 3);
    }

    #[test]
    fn test_stake_concentration_check() {
        let result = StakeConcentrationGuard::check_concentration(
            340, // validator stake
            1000, // total stake
            MAX_SINGLE_VALIDATOR_STAKE_FRACTION,
        );
        assert!(result.is_err(), "validator with 34% of total stake should be rejected");

        let result = StakeConcentrationGuard::check_concentration(
            200,
            1000,
            MAX_SINGLE_VALIDATOR_STAKE_FRACTION,
        );
        assert!(result.is_ok(), "validator with 20% of total stake should be accepted");
    }

    #[test]
    fn test_unbonding_queue_overflow() {
        let mut queue = UnbondingQueueGuard::new(MAX_UNBONDING_QUEUE_SIZE);
        for _ in 0..MAX_UNBONDING_QUEUE_SIZE {
            assert!(queue.try_enqueue().is_ok());
        }
        assert!(queue.try_enqueue().is_err(), "queue should reject when full");
        queue.dequeue();
        assert!(queue.try_enqueue().is_ok(), "queue should accept after dequeue");
    }

    #[test]
    fn test_slashing_evidence_verification() {
        let valid_evidence = SlashingEvidence {
            validator_identity: "penumbravalid1test".to_string(),
            infraction_height: 100,
            evidence_hash: [0xAB; 32],
            double_sign_a: vec![1, 2, 3],
            double_sign_b: vec![4, 5, 6],
            timestamp_unix: 1700000000,
        };
        assert!(valid_evidence.verify_basic().is_ok());

        let invalid_evidence = SlashingEvidence {
            validator_identity: "penumbravalid1test".to_string(),
            infraction_height: 100,
            evidence_hash: [0; 32],
            double_sign_a: vec![1, 2, 3],
            double_sign_b: vec![1, 2, 3], // same as a
            timestamp_unix: 1700000000,
        };
        assert!(invalid_evidence.verify_basic().is_err());
    }
}

// ── Enterprise Staking Hardening ────────────────────────────────────────────
//
// These structures enforce critical invariants for validator set security:
//   - No single validator may hold > 33% of total stake (Byzantine fault threshold)
//   - Unbonding queue size is bounded to prevent memory exhaustion
//   - Slashing evidence must pass structural verification before processing

/// Maximum fraction of total stake any single validator may hold.
/// Set to 33% (one-third), the Byzantine fault tolerance threshold.
pub const MAX_SINGLE_VALIDATOR_STAKE_FRACTION: u64 = 33;

/// Maximum number of pending unbonding operations before new ones are rejected.
pub const MAX_UNBONDING_QUEUE_SIZE: usize = 100_000;

/// Enforces stake concentration limits to prevent any single validator from
/// controlling more than one-third of total stake (Byzantine fault threshold).
#[derive(Debug)]
pub struct StakeConcentrationGuard;

impl StakeConcentrationGuard {
    /// Check that a validator's stake does not exceed the maximum allowed fraction.
    ///
    /// Returns an error if `validator_stake / total_stake * 100 > max_fraction_pct`.
    pub fn check_concentration(
        validator_stake: u128,
        total_stake: u128,
        max_fraction_pct: u64,
    ) -> Result<(), String> {
        if total_stake == 0 {
            return Ok(());
        }
        // Use integer arithmetic to avoid floating point: validator_stake * 100 / total_stake
        let pct = validator_stake
            .checked_mul(100)
            .unwrap_or(u128::MAX)
            .checked_div(total_stake)
            .unwrap_or(0);
        if pct > max_fraction_pct as u128 {
            return Err(format!(
                "validator stake concentration {}% exceeds maximum {}%",
                pct, max_fraction_pct,
            ));
        }
        Ok(())
    }
}

/// Bounded unbonding queue that prevents memory exhaustion from unbonding floods.
#[derive(Debug)]
pub struct UnbondingQueueGuard {
    current_size: usize,
    max_size: usize,
}

impl UnbondingQueueGuard {
    pub fn new(max_size: usize) -> Self {
        Self {
            current_size: 0,
            max_size,
        }
    }

    pub fn with_current(current_size: usize, max_size: usize) -> Self {
        Self {
            current_size,
            max_size,
        }
    }

    /// Try to add a new unbonding entry. Returns error if the queue is full.
    pub fn try_enqueue(&mut self) -> Result<(), String> {
        if self.current_size >= self.max_size {
            return Err(format!(
                "unbonding queue overflow: {} entries (max {})",
                self.current_size, self.max_size
            ));
        }
        self.current_size += 1;
        Ok(())
    }

    /// Remove one entry from the queue.
    pub fn dequeue(&mut self) {
        self.current_size = self.current_size.saturating_sub(1);
    }

    pub fn len(&self) -> usize {
        self.current_size
    }

    pub fn is_full(&self) -> bool {
        self.current_size >= self.max_size
    }
}

/// Structured slashing evidence that must pass basic verification before
/// being processed by the slashing subsystem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlashingEvidence {
    pub validator_identity: String,
    pub infraction_height: u64,
    pub evidence_hash: [u8; 32],
    pub double_sign_a: Vec<u8>,
    pub double_sign_b: Vec<u8>,
    pub timestamp_unix: u64,
}

impl SlashingEvidence {
    /// Perform basic structural verification of the evidence.
    ///
    /// This does NOT verify cryptographic signatures -- that is done by the
    /// consensus layer. This checks that the evidence is well-formed.
    pub fn verify_basic(&self) -> Result<(), String> {
        if self.validator_identity.is_empty() {
            return Err("slashing evidence: validator identity is empty".into());
        }
        if self.infraction_height == 0 {
            return Err("slashing evidence: infraction height is zero".into());
        }
        if self.evidence_hash == [0u8; 32] {
            return Err("slashing evidence: evidence hash is all zeros".into());
        }
        if self.double_sign_a.is_empty() || self.double_sign_b.is_empty() {
            return Err("slashing evidence: double-sign data is empty".into());
        }
        if self.double_sign_a == self.double_sign_b {
            return Err("slashing evidence: double-sign data A and B are identical (not a double-sign)".into());
        }
        if self.timestamp_unix == 0 {
            return Err("slashing evidence: timestamp is zero".into());
        }
        Ok(())
    }
}
