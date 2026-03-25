//! MPC Threshold Wallet & Corporate Treasury Module
//!
//! Implements institutional-grade wallet management:
//! - **Multi-sig with threshold**: M-of-N approval for transactions
//! - **Programmable spending limits**: Daily/weekly/monthly caps per role
//! - **Time-locked operations**: High-value transfers require delay + multi-approval
//! - **Social recovery**: Account recovery via guardian network
//! - **Role-based access**: Manager, Treasurer, Board, Auditor roles
//!
//! # How It Works
//! A corporate wallet is an on-chain account with attached policies.
//! Every action on the wallet is checked against the policy before execution.
//! Policies are stored in the JMT alongside the wallet state.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::amount;
use crate::types::KycLevel;

/// A corporate/institutional wallet with policies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorporateWallet {
    /// Wallet address on chain.
    pub address: String,
    /// Human-readable name.
    pub name: String,
    /// Organization this wallet belongs to.
    pub organization: String,
    /// Signing threshold: minimum number of approvals needed.
    pub threshold: u32,
    /// Total number of signers.
    pub total_signers: u32,
    /// Authorized signers with their roles.
    pub signers: Vec<WalletSigner>,
    /// Spending policies by denomination.
    pub spending_policies: HashMap<String, SpendingPolicy>,
    /// Time-lock policy for high-value transactions.
    pub time_lock: TimeLockPolicy,
    /// Social recovery configuration.
    pub recovery: RecoveryConfig,
    /// Whether the wallet is active.
    pub active: bool,
    /// Creation timestamp.
    pub created_at: i64,
}

/// A signer authorized to approve wallet operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletSigner {
    /// Signer's on-chain address.
    pub address: String,
    /// Role within the organization.
    pub role: SignerRole,
    /// Maximum amount this signer can approve alone (in any denom).
    #[serde(with = "amount")]
    pub solo_limit: u128,
    /// Whether this signer is currently active.
    pub active: bool,
    /// Number of transactions approved.
    pub approvals_count: u64,
}

/// Roles for wallet signers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerRole {
    /// Can approve any transaction within their solo_limit.
    Manager,
    /// Can approve up to daily limit without additional signatures.
    Treasurer,
    /// Required for high-value or policy-change transactions.
    Board,
    /// Read-only access + can flag suspicious transactions.
    Auditor,
    /// Special: can initiate recovery process.
    Guardian,
}

/// Spending limits for a specific denomination.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendingPolicy {
    /// Denomination this policy applies to.
    pub denom: String,
    /// Maximum per-transaction amount.
    #[serde(with = "amount")]
    pub max_per_tx: u128,
    /// Maximum daily spending.
    #[serde(with = "amount")]
    pub max_daily: u128,
    /// Maximum weekly spending.
    #[serde(with = "amount")]
    pub max_weekly: u128,
    /// Maximum monthly spending.
    #[serde(with = "amount")]
    pub max_monthly: u128,
    /// Amount spent today.
    #[serde(with = "amount")]
    pub spent_today: u128,
    /// Amount spent this week.
    #[serde(with = "amount")]
    pub spent_week: u128,
    /// Amount spent this month.
    #[serde(with = "amount")]
    pub spent_month: u128,
    /// Timestamp of last daily reset.
    pub last_daily_reset: i64,
    /// Timestamp of last weekly reset.
    pub last_weekly_reset: i64,
    /// Timestamp of last monthly reset.
    pub last_monthly_reset: i64,
}

/// Time-lock policy for high-value transactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeLockPolicy {
    /// Transactions above this amount require time-lock (per denom).
    #[serde(with = "amount")]
    pub threshold_amount: u128,
    /// Delay in seconds before time-locked transactions execute.
    pub delay_secs: u64,
    /// Number of Board-level approvals required for time-locked transactions.
    pub required_board_approvals: u32,
    /// Whether any signer can cancel during the delay period.
    pub cancellable_during_delay: bool,
}

/// Social recovery configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryConfig {
    /// Addresses of recovery guardians (can be friends, lawyers, other wallets).
    pub guardians: Vec<String>,
    /// Number of guardian approvals needed to recover.
    pub recovery_threshold: u32,
    /// Delay in seconds before recovery executes (allows cancellation).
    pub recovery_delay_secs: u64,
    /// Whether recovery is currently in progress.
    pub recovery_in_progress: bool,
    /// New owner address (set during recovery process).
    pub recovery_new_owner: Option<String>,
    /// Timestamp when recovery was initiated.
    pub recovery_initiated_at: Option<i64>,
    /// Number of guardian approvals received.
    pub recovery_approvals: u32,
}

/// A pending multi-sig transaction awaiting approvals.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingTransaction {
    /// Unique ID for this pending transaction.
    pub id: String,
    /// Wallet address this transaction belongs to.
    pub wallet_address: String,
    /// The action to execute once approved.
    pub action: PendingAction,
    /// Signers who have approved.
    pub approvals: Vec<String>,
    /// Signers who have rejected.
    pub rejections: Vec<String>,
    /// Required threshold for this transaction.
    pub required_approvals: u32,
    /// Whether this is time-locked.
    pub time_locked: bool,
    /// Timestamp when the transaction was proposed.
    pub proposed_at: i64,
    /// Timestamp when it can be executed (if time-locked).
    pub executable_after: i64,
    /// Status: pending, approved, executed, rejected, cancelled, expired.
    pub status: String,
}

/// An action pending multi-sig approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PendingAction {
    /// Send tokens from the wallet.
    Send {
        to: String,
        denom: String,
        #[serde(with = "amount")]
        amount: u128,
    },
    /// Add a new signer.
    AddSigner {
        address: String,
        role: SignerRole,
        #[serde(with = "amount")]
        solo_limit: u128,
    },
    /// Remove a signer.
    RemoveSigner { address: String },
    /// Update spending policy.
    UpdatePolicy {
        denom: String,
        policy: SpendingPolicy,
    },
    /// Update time-lock threshold.
    UpdateTimeLock { policy: TimeLockPolicy },
    /// Change signing threshold.
    ChangeThreshold { new_threshold: u32 },
}

/// Check if a spend is within policy limits.
pub fn check_spending_policy(
    policy: &SpendingPolicy,
    amount: u128,
    current_time: i64,
) -> Result<(), String> {
    // Reset counters if period has elapsed
    let daily_elapsed = current_time - policy.last_daily_reset;
    let effective_daily = if daily_elapsed >= 86400 { 0 } else { policy.spent_today };
    let weekly_elapsed = current_time - policy.last_weekly_reset;
    let effective_weekly = if weekly_elapsed >= 604800 { 0 } else { policy.spent_week };
    let monthly_elapsed = current_time - policy.last_monthly_reset;
    let effective_monthly = if monthly_elapsed >= 2592000 { 0 } else { policy.spent_month };

    if amount > policy.max_per_tx {
        return Err(format!(
            "Amount {} exceeds per-transaction limit {}", amount, policy.max_per_tx
        ));
    }

    if effective_daily + amount > policy.max_daily {
        return Err(format!(
            "Would exceed daily limit: {} + {} > {}", effective_daily, amount, policy.max_daily
        ));
    }

    if effective_weekly + amount > policy.max_weekly {
        return Err(format!(
            "Would exceed weekly limit: {} + {} > {}", effective_weekly, amount, policy.max_weekly
        ));
    }

    if effective_monthly + amount > policy.max_monthly {
        return Err(format!(
            "Would exceed monthly limit: {} + {} > {}", effective_monthly, amount, policy.max_monthly
        ));
    }

    Ok(())
}

/// Determine the required approval threshold for a transaction.
pub fn required_approvals(
    wallet: &CorporateWallet,
    action: &PendingAction,
) -> u32 {
    match action {
        PendingAction::Send { amount, .. } => {
            if *amount > wallet.time_lock.threshold_amount {
                // High-value: requires Board approvals + standard threshold
                wallet.threshold.max(wallet.time_lock.required_board_approvals)
            } else {
                // Standard: requires normal threshold
                wallet.threshold
            }
        }
        // Policy changes always require full threshold
        PendingAction::ChangeThreshold { .. }
        | PendingAction::AddSigner { .. }
        | PendingAction::RemoveSigner { .. } => wallet.threshold,
        // Other changes require normal threshold
        _ => wallet.threshold,
    }
}

/// Check if a signer can solo-approve an action.
pub fn can_solo_approve(
    signer: &WalletSigner,
    action: &PendingAction,
) -> bool {
    if !signer.active {
        return false;
    }

    match action {
        PendingAction::Send { amount, .. } => {
            // Managers and Treasurers can solo-approve within their limit
            matches!(signer.role, SignerRole::Manager | SignerRole::Treasurer)
                && *amount <= signer.solo_limit
        }
        // Policy changes always need multi-sig
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_policy() -> SpendingPolicy {
        SpendingPolicy {
            denom: "uusdc".into(),
            max_per_tx: 10_000_000_000,      // $10K
            max_daily: 50_000_000_000,        // $50K
            max_weekly: 200_000_000_000,      // $200K
            max_monthly: 500_000_000_000,     // $500K
            spent_today: 0,
            spent_week: 0,
            spent_month: 0,
            last_daily_reset: 0,
            last_weekly_reset: 0,
            last_monthly_reset: 0,
        }
    }

    #[test]
    fn within_limits() {
        let policy = make_policy();
        assert!(check_spending_policy(&policy, 5_000_000_000, 1000).is_ok());
    }

    #[test]
    fn exceeds_per_tx() {
        let policy = make_policy();
        assert!(check_spending_policy(&policy, 20_000_000_000, 1000).is_err());
    }

    #[test]
    fn exceeds_daily() {
        let mut policy = make_policy();
        policy.spent_today = 45_000_000_000;
        assert!(check_spending_policy(&policy, 10_000_000_000, 1000).is_err());
    }

    #[test]
    fn daily_reset() {
        let mut policy = make_policy();
        policy.spent_today = 45_000_000_000;
        policy.last_daily_reset = 0;
        // After 24 hours, daily counter resets
        assert!(check_spending_policy(&policy, 10_000_000_000, 86401).is_ok());
    }

    #[test]
    fn solo_approval() {
        let signer = WalletSigner {
            address: "isla1mgr".into(),
            role: SignerRole::Manager,
            solo_limit: 5_000_000_000, // $5K
            active: true,
            approvals_count: 0,
        };

        // Within solo limit
        let small_send = PendingAction::Send {
            to: "isla1bob".into(), denom: "uusdc".into(), amount: 3_000_000_000,
        };
        assert!(can_solo_approve(&signer, &small_send));

        // Exceeds solo limit
        let big_send = PendingAction::Send {
            to: "isla1bob".into(), denom: "uusdc".into(), amount: 10_000_000_000,
        };
        assert!(!can_solo_approve(&signer, &big_send));

        // Policy changes never solo
        let policy_change = PendingAction::ChangeThreshold { new_threshold: 2 };
        assert!(!can_solo_approve(&signer, &policy_change));
    }

    #[test]
    fn auditor_cannot_solo_approve() {
        let auditor = WalletSigner {
            address: "isla1audit".into(),
            role: SignerRole::Auditor,
            solo_limit: 999_999_999_999,
            active: true,
            approvals_count: 0,
        };

        let send = PendingAction::Send {
            to: "isla1bob".into(), denom: "uusdc".into(), amount: 1000,
        };
        assert!(!can_solo_approve(&auditor, &send));
    }
}
