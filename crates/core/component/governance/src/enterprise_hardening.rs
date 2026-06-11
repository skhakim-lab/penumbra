//! Enterprise/military-grade hardening for governance.
//!
//! Provides additional validation layers for:
//! - Quorum validation with overflow-safe arithmetic
//! - Voting power overflow protection
//! - Proposal spam prevention
//! - Emergency governance halt

use anyhow::{ensure, Result};

// ── Quorum Validation ──

/// Validates that a quorum is reachable given current voting parameters.
///
/// Checks that the total voting power is sufficient to meet quorum requirements,
/// preventing scenarios where governance is permanently deadlocked.
pub fn validate_quorum_reachable(
    total_voting_power: u64,
    quorum_numerator: u64,
    quorum_denominator: u64,
) -> Result<()> {
    ensure!(
        quorum_denominator > 0,
        "quorum denominator must be non-zero"
    );
    ensure!(
        quorum_numerator <= quorum_denominator,
        "quorum numerator {} cannot exceed denominator {}",
        quorum_numerator,
        quorum_denominator
    );
    ensure!(
        total_voting_power > 0,
        "total voting power must be non-zero for governance to function"
    );
    Ok(())
}

// ── Voting Power Overflow Protection ──

/// Safely adds voting power values, returning an error on overflow.
///
/// Standard u64 addition can silently overflow, which could allow
/// an attacker to manipulate tally results.
pub fn checked_voting_power_add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or_else(|| {
        anyhow::anyhow!(
            "voting power overflow: {} + {} exceeds u64::MAX, potential manipulation attempt",
            a,
            b
        )
    })
}

/// Validates that a tally's components don't overflow when summed.
pub fn validate_tally_integrity(yes: u64, no: u64, abstain: u64) -> Result<u64> {
    let partial = checked_voting_power_add(yes, no)?;
    checked_voting_power_add(partial, abstain)
}

/// Validates that individual voting power doesn't exceed total voting power.
///
/// A validator claiming more voting power than exists would indicate
/// state corruption or an exploit attempt.
pub fn validate_voting_power_bounds(
    validator_power: u64,
    total_voting_power: u64,
) -> Result<()> {
    ensure!(
        validator_power <= total_voting_power,
        "validator voting power {} exceeds total voting power {}, indicating state corruption",
        validator_power,
        total_voting_power
    );
    Ok(())
}

// ── Proposal Spam Prevention ──

/// Maximum number of active proposals allowed simultaneously.
///
/// Prevents resource exhaustion from excessive proposal creation.
pub const MAX_ACTIVE_PROPOSALS: u64 = 256;

/// Maximum length for proposal titles.
pub const MAX_PROPOSAL_TITLE_LENGTH: usize = 256;

/// Maximum length for proposal descriptions.
pub const MAX_PROPOSAL_DESCRIPTION_LENGTH: usize = 10_000;

/// Validates proposal content to prevent spam and resource exhaustion.
pub fn validate_proposal_content(title: &str, description: &str) -> Result<()> {
    ensure!(
        !title.is_empty(),
        "proposal title must not be empty"
    );
    ensure!(
        title.len() <= MAX_PROPOSAL_TITLE_LENGTH,
        "proposal title length {} exceeds maximum {}",
        title.len(),
        MAX_PROPOSAL_TITLE_LENGTH
    );
    ensure!(
        !description.is_empty(),
        "proposal description must not be empty"
    );
    ensure!(
        description.len() <= MAX_PROPOSAL_DESCRIPTION_LENGTH,
        "proposal description length {} exceeds maximum {}",
        description.len(),
        MAX_PROPOSAL_DESCRIPTION_LENGTH
    );
    Ok(())
}

/// Validates that the number of active proposals hasn't exceeded the limit.
pub fn validate_active_proposal_count(active_count: u64) -> Result<()> {
    ensure!(
        active_count < MAX_ACTIVE_PROPOSALS,
        "active proposal count {} has reached the maximum limit of {}, \
         new proposals are blocked until existing ones are resolved",
        active_count,
        MAX_ACTIVE_PROPOSALS
    );
    Ok(())
}

// ── Emergency Governance Halt ──

/// Reasons for triggering an emergency governance halt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmergencyHaltReason {
    /// Detected voting power overflow or manipulation.
    VotingPowerAnomaly,
    /// Detected state corruption in proposal storage.
    StateCorruption,
    /// Quorum parameters are invalid (governance deadlocked).
    InvalidQuorumParameters,
    /// Manual halt triggered by emergency proposal.
    ManualHalt,
}

impl std::fmt::Display for EmergencyHaltReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VotingPowerAnomaly => write!(f, "voting power anomaly detected"),
            Self::StateCorruption => write!(f, "proposal state corruption detected"),
            Self::InvalidQuorumParameters => write!(f, "invalid quorum parameters"),
            Self::ManualHalt => write!(f, "manual emergency halt"),
        }
    }
}

/// Checks whether an emergency halt condition is present.
///
/// Returns `Ok(())` if governance is healthy, or `Err` with the halt reason.
pub fn check_governance_health(
    total_voting_power: u64,
    active_proposals: u64,
    quorum_numerator: u64,
    quorum_denominator: u64,
) -> Result<()> {
    // Check quorum parameters are valid
    if quorum_denominator == 0 || quorum_numerator > quorum_denominator {
        anyhow::bail!(
            "emergency halt: {} (quorum={}/{})",
            EmergencyHaltReason::InvalidQuorumParameters,
            quorum_numerator,
            quorum_denominator
        );
    }

    // Check for suspiciously high proposal counts that could indicate spam
    if active_proposals > MAX_ACTIVE_PROPOSALS * 2 {
        anyhow::bail!(
            "emergency halt: {} (active_proposals={})",
            EmergencyHaltReason::StateCorruption,
            active_proposals
        );
    }

    // Check total voting power is sane
    if total_voting_power == 0 {
        anyhow::bail!(
            "emergency halt: {} (total_voting_power=0)",
            EmergencyHaltReason::VotingPowerAnomaly,
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quorum_validation() {
        assert!(validate_quorum_reachable(1000, 40, 100).is_ok());
        assert!(validate_quorum_reachable(1000, 0, 100).is_ok());
        assert!(validate_quorum_reachable(0, 40, 100).is_err());
        assert!(validate_quorum_reachable(1000, 40, 0).is_err());
        assert!(validate_quorum_reachable(1000, 101, 100).is_err());
    }

    #[test]
    fn voting_power_overflow_detected() {
        assert!(checked_voting_power_add(u64::MAX, 1).is_err());
        assert!(checked_voting_power_add(u64::MAX, u64::MAX).is_err());
        assert!(checked_voting_power_add(100, 200).is_ok());
    }

    #[test]
    fn tally_integrity() {
        assert!(validate_tally_integrity(100, 200, 300).is_ok());
        assert!(validate_tally_integrity(u64::MAX, 1, 0).is_err());
        assert!(validate_tally_integrity(u64::MAX / 2, u64::MAX / 2, 2).is_err());
    }

    #[test]
    fn voting_power_bounds() {
        assert!(validate_voting_power_bounds(100, 1000).is_ok());
        assert!(validate_voting_power_bounds(1000, 1000).is_ok());
        assert!(validate_voting_power_bounds(1001, 1000).is_err());
    }

    #[test]
    fn proposal_content_validation() {
        assert!(validate_proposal_content("Title", "Description").is_ok());
        assert!(validate_proposal_content("", "Description").is_err());
        assert!(validate_proposal_content("Title", "").is_err());
        let long_title = "x".repeat(MAX_PROPOSAL_TITLE_LENGTH + 1);
        assert!(validate_proposal_content(&long_title, "Description").is_err());
        let long_desc = "x".repeat(MAX_PROPOSAL_DESCRIPTION_LENGTH + 1);
        assert!(validate_proposal_content("Title", &long_desc).is_err());
    }

    #[test]
    fn active_proposal_limit() {
        assert!(validate_active_proposal_count(0).is_ok());
        assert!(validate_active_proposal_count(MAX_ACTIVE_PROPOSALS - 1).is_ok());
        assert!(validate_active_proposal_count(MAX_ACTIVE_PROPOSALS).is_err());
    }

    #[test]
    fn governance_health_checks() {
        assert!(check_governance_health(1000, 10, 40, 100).is_ok());
        assert!(check_governance_health(0, 10, 40, 100).is_err());
        assert!(check_governance_health(1000, 10, 40, 0).is_err());
        assert!(check_governance_health(1000, 10, 101, 100).is_err());
        assert!(check_governance_health(1000, MAX_ACTIVE_PROPOSALS * 2 + 1, 40, 100).is_err());
    }

    #[test]
    fn emergency_halt_reason_display() {
        assert_eq!(
            EmergencyHaltReason::VotingPowerAnomaly.to_string(),
            "voting power anomaly detected"
        );
        assert_eq!(
            EmergencyHaltReason::ManualHalt.to_string(),
            "manual emergency halt"
        );
    }
}
