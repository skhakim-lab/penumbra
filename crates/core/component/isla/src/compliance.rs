//! Programmable Compliance Oracle — Jurisdictional Routing
//!
//! Automatically enforces regulatory requirements based on:
//! - Token type (security, utility, stablecoin, RWA)
//! - Sender/receiver jurisdiction
//! - KYC level
//! - Transaction amount
//! - Accredited investor status
//!
//! # Legal Matrix
//! A configurable matrix that maps (token_type, jurisdiction, operation) → rules.
//! For example:
//! - US Security + non-accredited investor → BLOCK
//! - EU MiCA token + amount > €10K + KYC < Enhanced → BLOCK
//! - Sanctioned jurisdiction (OFAC) → BLOCK always

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::amount;
use crate::types::KycLevel;

/// A compliance rule in the legal matrix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceRule {
    /// Rule identifier.
    pub id: String,
    /// Human-readable description.
    pub description: String,
    /// Which token types this rule applies to (empty = all).
    pub token_types: Vec<String>,
    /// Which jurisdictions this rule applies to (empty = all).
    pub jurisdictions: Vec<String>,
    /// Minimum KYC level required.
    pub min_kyc: KycLevel,
    /// Maximum transaction amount (0 = unlimited).
    #[serde(with = "amount")]
    pub max_amount: u128,
    /// Whether accredited investor status is required.
    pub accredited_only: bool,
    /// Whether this rule blocks or just flags.
    pub action: ComplianceAction,
    /// Regulation reference (e.g., "SEC Reg D 506(c)", "MiCA Art 6").
    pub regulation_ref: String,
    /// Whether this rule is active.
    pub active: bool,
}

/// Action to take when a compliance rule triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceAction {
    /// Allow the transaction.
    Allow,
    /// Allow but flag for review.
    Flag,
    /// Block the transaction.
    Block,
    /// Require additional verification before proceeding.
    RequireVerification,
}

/// Compliance check request.
#[derive(Debug, Clone)]
pub struct ComplianceCheckRequest {
    pub sender_address: String,
    pub receiver_address: String,
    pub sender_kyc: KycLevel,
    pub receiver_kyc: KycLevel,
    pub sender_jurisdiction: String,
    pub receiver_jurisdiction: String,
    pub token_type: String,
    pub denom: String,
    pub amount: u128,
    pub sender_accredited: bool,
    pub receiver_accredited: bool,
}

/// Result of a compliance check.
#[derive(Debug, Clone)]
pub struct ComplianceCheckResult {
    /// Overall action (most restrictive rule wins).
    pub action: ComplianceAction,
    /// Rules that were triggered.
    pub triggered_rules: Vec<TriggeredRule>,
    /// Whether the transaction should proceed.
    pub approved: bool,
    /// Composite risk score [0.0, 1.0].
    pub risk_score: f64,
}

/// A rule that was triggered during compliance check.
#[derive(Debug, Clone)]
pub struct TriggeredRule {
    pub rule_id: String,
    pub description: String,
    pub action: ComplianceAction,
    pub regulation_ref: String,
}

/// The compliance oracle with its rule matrix.
pub struct ComplianceOracle {
    /// All registered compliance rules.
    rules: Vec<ComplianceRule>,
    /// Sanctioned jurisdictions (OFAC SDN).
    sanctioned_jurisdictions: Vec<String>,
    /// Sanctioned addresses.
    sanctioned_addresses: Vec<String>,
}

impl ComplianceOracle {
    pub fn new() -> Self {
        Self {
            rules: default_rules(),
            sanctioned_jurisdictions: vec![
                "KP".into(), // North Korea
                "IR".into(), // Iran
                "SY".into(), // Syria
                "CU".into(), // Cuba
                "RU".into(), // Russia (partial)
            ],
            sanctioned_addresses: Vec::new(),
        }
    }

    /// Check a transaction against all compliance rules.
    pub fn check(&self, req: &ComplianceCheckRequest) -> ComplianceCheckResult {
        let mut triggered = Vec::new();
        let mut worst_action = ComplianceAction::Allow;
        let mut risk_score = 0.0;

        // Check sanctions first (always block)
        if self.sanctioned_jurisdictions.contains(&req.sender_jurisdiction)
            || self.sanctioned_jurisdictions.contains(&req.receiver_jurisdiction)
        {
            triggered.push(TriggeredRule {
                rule_id: "sanctions-jurisdiction".into(),
                description: "Transaction involves sanctioned jurisdiction".into(),
                action: ComplianceAction::Block,
                regulation_ref: "OFAC SDN / EO 13722".into(),
            });
            worst_action = ComplianceAction::Block;
            risk_score = 1.0;
        }

        if self.sanctioned_addresses.contains(&req.sender_address)
            || self.sanctioned_addresses.contains(&req.receiver_address)
        {
            triggered.push(TriggeredRule {
                rule_id: "sanctions-address".into(),
                description: "Transaction involves sanctioned address".into(),
                action: ComplianceAction::Block,
                regulation_ref: "OFAC SDN".into(),
            });
            worst_action = ComplianceAction::Block;
            risk_score = 1.0;
        }

        // Check each rule
        for rule in &self.rules {
            if !rule.active {
                continue;
            }

            // Check if rule applies to this token type
            if !rule.token_types.is_empty()
                && !rule.token_types.contains(&req.token_type)
            {
                continue;
            }

            // Check if rule applies to these jurisdictions
            if !rule.jurisdictions.is_empty()
                && !rule.jurisdictions.contains(&req.sender_jurisdiction)
                && !rule.jurisdictions.contains(&req.receiver_jurisdiction)
            {
                continue;
            }

            // Check KYC level
            if req.receiver_kyc < rule.min_kyc {
                triggered.push(TriggeredRule {
                    rule_id: rule.id.clone(),
                    description: format!(
                        "Receiver KYC {:?} below required {:?} for {}",
                        req.receiver_kyc, rule.min_kyc, rule.regulation_ref
                    ),
                    action: rule.action,
                    regulation_ref: rule.regulation_ref.clone(),
                });
                worst_action = worst_of(worst_action, rule.action);
                risk_score = (risk_score + 0.3f64).min(1.0f64);
            }

            // Check accredited status
            if rule.accredited_only && !req.receiver_accredited {
                triggered.push(TriggeredRule {
                    rule_id: rule.id.clone(),
                    description: format!(
                        "Accredited investor required for {} ({})",
                        req.denom, rule.regulation_ref
                    ),
                    action: rule.action,
                    regulation_ref: rule.regulation_ref.clone(),
                });
                worst_action = worst_of(worst_action, rule.action);
                risk_score = (risk_score + 0.5f64).min(1.0f64);
            }

            // Check amount limit
            if rule.max_amount > 0 && req.amount > rule.max_amount {
                triggered.push(TriggeredRule {
                    rule_id: rule.id.clone(),
                    description: format!(
                        "Amount {} exceeds limit {} for {}",
                        req.amount, rule.max_amount, rule.regulation_ref
                    ),
                    action: ComplianceAction::RequireVerification,
                    regulation_ref: rule.regulation_ref.clone(),
                });
                worst_action = worst_of(worst_action, ComplianceAction::RequireVerification);
                risk_score = (risk_score + 0.2f64).min(1.0f64);
            }
        }

        let approved = !matches!(worst_action, ComplianceAction::Block);

        ComplianceCheckResult {
            action: worst_action,
            triggered_rules: triggered,
            approved,
            risk_score,
        }
    }

    /// Add a sanctions address.
    pub fn add_sanction(&mut self, address: String) {
        if !self.sanctioned_addresses.contains(&address) {
            self.sanctioned_addresses.push(address);
        }
    }

    /// Add a custom rule.
    pub fn add_rule(&mut self, rule: ComplianceRule) {
        self.rules.push(rule);
    }
}

impl Default for ComplianceOracle {
    fn default() -> Self {
        Self::new()
    }
}

/// Return the more restrictive of two compliance actions.
fn worst_of(a: ComplianceAction, b: ComplianceAction) -> ComplianceAction {
    match (a, b) {
        (ComplianceAction::Block, _) | (_, ComplianceAction::Block) => ComplianceAction::Block,
        (ComplianceAction::RequireVerification, _) | (_, ComplianceAction::RequireVerification) => ComplianceAction::RequireVerification,
        (ComplianceAction::Flag, _) | (_, ComplianceAction::Flag) => ComplianceAction::Flag,
        _ => ComplianceAction::Allow,
    }
}

/// Default regulatory rules.
fn default_rules() -> Vec<ComplianceRule> {
    vec![
        ComplianceRule {
            id: "us-security-accredited".into(),
            description: "US securities require accredited investor status".into(),
            token_types: vec!["security".into(), "rwa".into()],
            jurisdictions: vec!["US".into()],
            min_kyc: KycLevel::Enhanced,
            max_amount: 0,
            accredited_only: true,
            action: ComplianceAction::Block,
            regulation_ref: "SEC Reg D 506(c)".into(),
            active: true,
        },
        ComplianceRule {
            id: "eu-mica-kyc".into(),
            description: "EU MiCA requires Enhanced KYC for crypto transfers > €1000".into(),
            token_types: vec![],
            jurisdictions: vec!["EU".into(), "DE".into(), "FR".into(), "IT".into(), "ES".into()],
            min_kyc: KycLevel::Enhanced,
            max_amount: 1_000_000_000, // €1000 in micro-units
            accredited_only: false,
            action: ComplianceAction::Block,
            regulation_ref: "MiCA Art 68(2)".into(),
            active: true,
        },
        ComplianceRule {
            id: "travel-rule".into(),
            description: "FATF Travel Rule: transfers > $3000 require full identity info".into(),
            token_types: vec![],
            jurisdictions: vec![],
            min_kyc: KycLevel::Full,
            max_amount: 3_000_000_000, // $3000
            accredited_only: false,
            action: ComplianceAction::RequireVerification,
            regulation_ref: "FATF Recommendation 16".into(),
            active: true,
        },
        ComplianceRule {
            id: "sg-mas-rwa".into(),
            description: "Singapore MAS: RWA tokens require Institutional KYC".into(),
            token_types: vec!["rwa".into()],
            jurisdictions: vec!["SG".into()],
            min_kyc: KycLevel::Institutional,
            max_amount: 0,
            accredited_only: false,
            action: ComplianceAction::Block,
            regulation_ref: "MAS SFA Div 2".into(),
            active: true,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_request(token_type: &str, jurisdiction: &str, kyc: KycLevel, amount: u128) -> ComplianceCheckRequest {
        ComplianceCheckRequest {
            sender_address: "isla1alice".into(),
            receiver_address: "isla1bob".into(),
            sender_kyc: kyc,
            receiver_kyc: kyc,
            sender_jurisdiction: jurisdiction.into(),
            receiver_jurisdiction: jurisdiction.into(),
            token_type: token_type.into(),
            denom: "test".into(),
            amount,
            sender_accredited: false,
            receiver_accredited: false,
        }
    }

    #[test]
    fn sanctions_always_block() {
        let oracle = ComplianceOracle::new();
        let req = make_request("utility", "KP", KycLevel::Full, 100);
        let result = oracle.check(&req);
        assert!(!result.approved);
        assert_eq!(result.action, ComplianceAction::Block);
    }

    #[test]
    fn us_security_needs_accredited() {
        let oracle = ComplianceOracle::new();
        let req = make_request("security", "US", KycLevel::Enhanced, 1000);
        let result = oracle.check(&req);
        // Should be blocked (not accredited)
        assert!(!result.approved);
    }

    #[test]
    fn us_security_accredited_passes() {
        let oracle = ComplianceOracle::new();
        let mut req = make_request("security", "US", KycLevel::Enhanced, 1000);
        req.receiver_accredited = true;
        let result = oracle.check(&req);
        assert!(result.approved);
    }

    #[test]
    fn normal_transfer_passes() {
        let oracle = ComplianceOracle::new();
        let req = make_request("utility", "CH", KycLevel::Basic, 100_000);
        let result = oracle.check(&req);
        assert!(result.approved);
    }

    #[test]
    fn custom_rule() {
        let mut oracle = ComplianceOracle::new();
        oracle.add_rule(ComplianceRule {
            id: "custom-1".into(),
            description: "Custom rule".into(),
            token_types: vec!["custom".into()],
            jurisdictions: vec![],
            min_kyc: KycLevel::Full,
            max_amount: 0,
            accredited_only: false,
            action: ComplianceAction::Block,
            regulation_ref: "Internal Policy".into(),
            active: true,
        });

        let req = make_request("custom", "US", KycLevel::Basic, 100);
        let result = oracle.check(&req);
        assert!(!result.approved);
    }
}
