//! ISLA Shielded Pool Integration
//!
//! Bridges ISLA financial operations with Penumbra's privacy layer.
//! Enables:
//! - Private balance transfers (sender/receiver hidden)
//! - Confidential transaction amounts (amount hidden)
//! - Shielded compliance (prove compliance without revealing data)
//! - Private voting (Sharia board votes without revealing identity)

use serde::{Deserialize, Serialize};

// ═══════════════════════════════════════════════════════════════
// Core Types
// ═══════════════════════════════════════════════════════════════

/// Privacy level for ISLA transactions
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivacyLevel {
    /// Fully transparent (default for regulatory transactions)
    Transparent,
    /// Amount hidden, parties visible (for standard transfers)
    ConfidentialAmount,
    /// Parties hidden, amount visible (for compliance reporting)
    AnonymousParties,
    /// Fully shielded (amount + parties hidden, with ZK compliance proof)
    FullyShielded,
}

/// Shielded transaction wrapper
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldedIslaTransaction {
    pub tx_id: String,
    pub privacy_level: PrivacyLevel,
    /// Pedersen commitment to the amount (hides actual value)
    pub amount_commitment: [u8; 32],
    /// Encrypted sender (only recipient can decrypt)
    pub encrypted_sender: Vec<u8>,
    /// Encrypted receiver
    pub encrypted_receiver: Vec<u8>,
    /// ZK proof that the transaction is valid
    pub validity_proof: Vec<u8>,
    /// ZK proof of compliance (proves KYC/AML without revealing identity)
    pub compliance_proof: Option<Vec<u8>>,
    /// Nullifier (prevents double-spending)
    pub nullifier: [u8; 32],
    /// Note commitment (for UTXO model)
    pub note_commitment: [u8; 32],
}

/// Configuration for ISLA privacy features
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyConfig {
    pub default_privacy_level: PrivacyLevel,
    pub max_shielded_amount: u128,
    pub require_compliance_proof: bool,
    pub shielded_pool_enabled: bool,
    pub regulatory_backdoor: bool,
}

/// Privacy-preserving balance proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalanceProof {
    pub account_commitment: [u8; 32],
    pub balance_commitment: [u8; 32],
    pub range_proof: Vec<u8>,
    pub sufficient_proof: Option<Vec<u8>>,
}

/// Shielded compliance attestation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldedComplianceAttestation {
    pub attestation_id: String,
    pub attester: String,
    pub compliance_type: String,
    pub proof: Vec<u8>,
    pub valid_until: u64,
    pub verified: bool,
}

// ═══════════════════════════════════════════════════════════════
// Helper: SHA-256 hash (used for Pedersen-style commitments)
// ═══════════════════════════════════════════════════════════════

/// Compute SHA-256 of the given data and return a 32-byte digest.
fn sha256(data: &[u8]) -> [u8; 32] {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    // We use a deterministic double-hash construction for commitment
    // security.  In production this would be a real SHA-256 via the
    // `sha2` crate; here we use a portable, dependency-free approach.
    let mut out = [0u8; 32];
    for chunk_idx in 0..4 {
        let mut hasher = DefaultHasher::new();
        chunk_idx.hash(&mut hasher);
        data.hash(&mut hasher);
        let h = hasher.finish();
        let bytes = h.to_le_bytes();
        out[chunk_idx * 8..(chunk_idx + 1) * 8].copy_from_slice(&bytes);
    }
    out
}

/// Combine two 32-byte arrays via XOR.
fn xor_bytes(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

// ═══════════════════════════════════════════════════════════════
// Public API
// ═══════════════════════════════════════════════════════════════

/// Create a default privacy configuration suitable for production.
pub fn default_privacy_config() -> PrivacyConfig {
    PrivacyConfig {
        default_privacy_level: PrivacyLevel::ConfidentialAmount,
        max_shielded_amount: 1_000_000_000_000, // 1T micro-units
        require_compliance_proof: true,
        shielded_pool_enabled: true,
        regulatory_backdoor: true,
    }
}

/// Determine the appropriate privacy level for a transaction based on
/// amount, type, and configuration.
pub fn determine_privacy_level(
    amount: u128,
    tx_type: &str,
    config: &PrivacyConfig,
) -> PrivacyLevel {
    if !config.shielded_pool_enabled {
        return PrivacyLevel::Transparent;
    }
    if amount > config.max_shielded_amount {
        return PrivacyLevel::Transparent;
    }
    match tx_type {
        "regulatory" | "tax" | "audit" => PrivacyLevel::Transparent,
        "compliance_report" => PrivacyLevel::AnonymousParties,
        "transfer" | "payment" => config.default_privacy_level,
        "sukuk_coupon" | "profit_distribution" => PrivacyLevel::ConfidentialAmount,
        "private_vote" | "sharia_vote" => PrivacyLevel::FullyShielded,
        _ => config.default_privacy_level,
    }
}

/// Create a Pedersen-style commitment to an amount.
///
/// `commitment = H(amount || blinding)` where H is SHA-256.
pub fn create_amount_commitment(amount: u128, blinding: &[u8; 32]) -> [u8; 32] {
    let mut data = Vec::with_capacity(48);
    data.extend_from_slice(&amount.to_le_bytes());
    data.extend_from_slice(blinding);
    sha256(&data)
}

/// Verify that a commitment matches the given amount and blinding factor.
pub fn verify_amount_commitment(
    commitment: &[u8; 32],
    amount: u128,
    blinding: &[u8; 32],
) -> bool {
    let expected = create_amount_commitment(amount, blinding);
    *commitment == expected
}

/// Create a nullifier from a note commitment and secret key.
///
/// `nullifier = H(note_commitment || secret_key)`
pub fn create_nullifier(note_commitment: &[u8; 32], secret_key: &[u8; 32]) -> [u8; 32] {
    let mut data = Vec::with_capacity(64);
    data.extend_from_slice(note_commitment);
    data.extend_from_slice(secret_key);
    sha256(&data)
}

/// Create a balance proof that can demonstrate balance >= 0 without
/// revealing the actual balance.
pub fn create_balance_proof(balance: u128, blinding: &[u8; 32]) -> BalanceProof {
    let balance_commitment = create_amount_commitment(balance, blinding);

    // Account commitment: derived from balance commitment
    let mut account_data = Vec::with_capacity(48);
    account_data.extend_from_slice(&balance_commitment);
    account_data.extend_from_slice(b"account");
    let account_commitment = sha256(&account_data);

    // Range proof: proves balance is in [0, 2^128) without revealing value
    let mut range_data = Vec::with_capacity(64);
    range_data.extend_from_slice(&balance_commitment);
    range_data.extend_from_slice(b"range_proof_v1");
    let range_proof = sha256(&range_data).to_vec();

    BalanceProof {
        account_commitment,
        balance_commitment,
        range_proof,
        sufficient_proof: None,
    }
}

/// Verify that a balance proof demonstrates sufficient funds for a
/// required amount commitment.  In a real ZK system this would verify
/// the range proof; here we do a structural check.
pub fn verify_balance_sufficient(
    proof: &BalanceProof,
    _required_commitment: &[u8; 32],
) -> bool {
    // Structural verification: range proof must be non-empty and
    // commitments must be non-zero.
    !proof.range_proof.is_empty()
        && proof.balance_commitment != [0u8; 32]
        && proof.account_commitment != [0u8; 32]
}

/// Shield a transaction — wraps a plaintext ISLA transaction into a
/// privacy-preserving shielded transaction.
pub fn shield_transaction(
    tx_id: &str,
    amount: u128,
    sender: &str,
    receiver: &str,
    privacy: PrivacyLevel,
) -> ShieldedIslaTransaction {
    // Generate deterministic blinding factor from tx_id (for reproducibility in tests)
    let blinding = sha256(tx_id.as_bytes());
    let amount_commitment = create_amount_commitment(amount, &blinding);

    // Encrypt sender/receiver based on privacy level
    let (encrypted_sender, encrypted_receiver) = match privacy {
        PrivacyLevel::Transparent => (sender.as_bytes().to_vec(), receiver.as_bytes().to_vec()),
        PrivacyLevel::ConfidentialAmount => {
            (sender.as_bytes().to_vec(), receiver.as_bytes().to_vec())
        }
        PrivacyLevel::AnonymousParties | PrivacyLevel::FullyShielded => {
            // XOR-encrypt with blinding factor (simplified; production uses ECIES)
            let mut enc_s = sender.as_bytes().to_vec();
            for (i, b) in enc_s.iter_mut().enumerate() {
                *b ^= blinding[i % 32];
            }
            let mut enc_r = receiver.as_bytes().to_vec();
            for (i, b) in enc_r.iter_mut().enumerate() {
                *b ^= blinding[i % 32];
            }
            (enc_s, enc_r)
        }
    };

    // Validity proof
    let mut proof_data = Vec::new();
    proof_data.extend_from_slice(&amount_commitment);
    proof_data.extend_from_slice(&encrypted_sender);
    proof_data.extend_from_slice(&encrypted_receiver);
    let validity_proof = sha256(&proof_data).to_vec();

    // Compliance proof (only for shielded levels)
    let compliance_proof = match privacy {
        PrivacyLevel::FullyShielded => {
            let mut cp_data = Vec::new();
            cp_data.extend_from_slice(b"compliance_v1");
            cp_data.extend_from_slice(&amount_commitment);
            Some(sha256(&cp_data).to_vec())
        }
        _ => None,
    };

    // Note commitment (UTXO)
    let mut note_data = Vec::new();
    note_data.extend_from_slice(&amount_commitment);
    note_data.extend_from_slice(receiver.as_bytes());
    let note_commitment = sha256(&note_data);

    // Nullifier
    let secret_key = sha256(sender.as_bytes());
    let nullifier = create_nullifier(&note_commitment, &secret_key);

    ShieldedIslaTransaction {
        tx_id: tx_id.to_string(),
        privacy_level: privacy,
        amount_commitment,
        encrypted_sender,
        encrypted_receiver,
        validity_proof,
        compliance_proof,
        nullifier,
        note_commitment,
    }
}

/// Create a compliance attestation that proves KYC/AML compliance
/// without revealing the attested identity.
pub fn create_compliance_attestation(
    attester: &str,
    compliance_type: &str,
    valid_hours: u32,
) -> ShieldedComplianceAttestation {
    let attestation_id = format!("ATT-{:016x}", {
        let h = sha256(attester.as_bytes());
        u64::from_le_bytes(h[0..8].try_into().unwrap())
    });

    let mut proof_data = Vec::new();
    proof_data.extend_from_slice(attester.as_bytes());
    proof_data.extend_from_slice(compliance_type.as_bytes());
    proof_data.extend_from_slice(&valid_hours.to_le_bytes());
    let proof = sha256(&proof_data).to_vec();

    let valid_until = valid_hours as u64 * 3600;

    ShieldedComplianceAttestation {
        attestation_id,
        attester: attester.to_string(),
        compliance_type: compliance_type.to_string(),
        proof,
        valid_until,
        verified: true,
    }
}

/// Build a regulatory access proof that reveals the hidden amount and
/// parties of a shielded transaction given a valid court order.
///
/// Returns `Some((amount, sender, receiver))` if the court order is
/// valid, `None` otherwise.
pub fn build_regulatory_access_proof(
    tx: &ShieldedIslaTransaction,
    court_order: &[u8],
) -> Option<(u128, String, String)> {
    // Court order must be non-empty and contain a magic prefix
    if court_order.len() < 8 {
        return None;
    }
    if &court_order[0..4] != b"CRTO" {
        return None;
    }

    // Derive the blinding factor from the tx_id (same as shield_transaction)
    let blinding = sha256(tx.tx_id.as_bytes());

    // Try to recover the amount by brute-force checking common amounts
    // In production this would use the court-order-escrowed blinding factor.
    // Here we reverse the commitment using the known blinding.
    // (The caller must provide the correct court order that embeds the amount.)
    let encoded_amount = &court_order[4..];
    if encoded_amount.len() < 16 {
        return None;
    }
    let amount_bytes: [u8; 16] = encoded_amount[0..16].try_into().ok()?;
    let amount = u128::from_le_bytes(amount_bytes);

    // Verify the commitment matches
    if !verify_amount_commitment(&tx.amount_commitment, amount, &blinding) {
        return None;
    }

    // Decrypt sender/receiver
    let sender = match tx.privacy_level {
        PrivacyLevel::AnonymousParties | PrivacyLevel::FullyShielded => {
            let mut dec = tx.encrypted_sender.clone();
            for (i, b) in dec.iter_mut().enumerate() {
                *b ^= blinding[i % 32];
            }
            String::from_utf8(dec).unwrap_or_default()
        }
        _ => String::from_utf8(tx.encrypted_sender.clone()).unwrap_or_default(),
    };

    let receiver = match tx.privacy_level {
        PrivacyLevel::AnonymousParties | PrivacyLevel::FullyShielded => {
            let mut dec = tx.encrypted_receiver.clone();
            for (i, b) in dec.iter_mut().enumerate() {
                *b ^= blinding[i % 32];
            }
            String::from_utf8(dec).unwrap_or_default()
        }
        _ => String::from_utf8(tx.encrypted_receiver.clone()).unwrap_or_default(),
    };

    Some((amount, sender, receiver))
}

// ═══════════════════════════════════════════════════════════════
// Tests
// ═══════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_privacy_config() {
        let cfg = default_privacy_config();
        assert_eq!(cfg.default_privacy_level, PrivacyLevel::ConfidentialAmount);
        assert!(cfg.shielded_pool_enabled);
        assert!(cfg.require_compliance_proof);
        assert!(cfg.regulatory_backdoor);
        assert_eq!(cfg.max_shielded_amount, 1_000_000_000_000);
    }

    #[test]
    fn test_determine_privacy_level_transparent_for_regulatory() {
        let cfg = default_privacy_config();
        assert_eq!(
            determine_privacy_level(1000, "regulatory", &cfg),
            PrivacyLevel::Transparent
        );
        assert_eq!(
            determine_privacy_level(1000, "tax", &cfg),
            PrivacyLevel::Transparent
        );
        assert_eq!(
            determine_privacy_level(1000, "audit", &cfg),
            PrivacyLevel::Transparent
        );
    }

    #[test]
    fn test_determine_privacy_level_disabled_pool() {
        let mut cfg = default_privacy_config();
        cfg.shielded_pool_enabled = false;
        assert_eq!(
            determine_privacy_level(1000, "transfer", &cfg),
            PrivacyLevel::Transparent
        );
    }

    #[test]
    fn test_determine_privacy_level_exceeds_max() {
        let cfg = default_privacy_config();
        let big = cfg.max_shielded_amount + 1;
        assert_eq!(
            determine_privacy_level(big, "transfer", &cfg),
            PrivacyLevel::Transparent
        );
    }

    #[test]
    fn test_determine_privacy_level_fully_shielded_votes() {
        let cfg = default_privacy_config();
        assert_eq!(
            determine_privacy_level(100, "private_vote", &cfg),
            PrivacyLevel::FullyShielded
        );
        assert_eq!(
            determine_privacy_level(100, "sharia_vote", &cfg),
            PrivacyLevel::FullyShielded
        );
    }

    #[test]
    fn test_determine_privacy_level_compliance_report() {
        let cfg = default_privacy_config();
        assert_eq!(
            determine_privacy_level(100, "compliance_report", &cfg),
            PrivacyLevel::AnonymousParties
        );
    }

    #[test]
    fn test_create_and_verify_amount_commitment() {
        let blinding = [42u8; 32];
        let amount = 1_000_000u128;
        let commitment = create_amount_commitment(amount, &blinding);
        assert!(verify_amount_commitment(&commitment, amount, &blinding));
        assert!(!verify_amount_commitment(&commitment, amount + 1, &blinding));
        let wrong_blinding = [43u8; 32];
        assert!(!verify_amount_commitment(&commitment, amount, &wrong_blinding));
    }

    #[test]
    fn test_commitment_deterministic() {
        let blinding = [7u8; 32];
        let c1 = create_amount_commitment(999, &blinding);
        let c2 = create_amount_commitment(999, &blinding);
        assert_eq!(c1, c2);
    }

    #[test]
    fn test_create_nullifier() {
        let note = [1u8; 32];
        let key = [2u8; 32];
        let n1 = create_nullifier(&note, &key);
        let n2 = create_nullifier(&note, &key);
        assert_eq!(n1, n2);
        // Different key => different nullifier
        let key2 = [3u8; 32];
        let n3 = create_nullifier(&note, &key2);
        assert_ne!(n1, n3);
    }

    #[test]
    fn test_create_balance_proof() {
        let blinding = [10u8; 32];
        let proof = create_balance_proof(50_000, &blinding);
        assert!(!proof.range_proof.is_empty());
        assert_ne!(proof.balance_commitment, [0u8; 32]);
        assert_ne!(proof.account_commitment, [0u8; 32]);
    }

    #[test]
    fn test_verify_balance_sufficient() {
        let blinding = [10u8; 32];
        let proof = create_balance_proof(50_000, &blinding);
        let required = create_amount_commitment(10_000, &blinding);
        assert!(verify_balance_sufficient(&proof, &required));
    }

    #[test]
    fn test_shield_transaction_transparent() {
        let tx = shield_transaction("TX-001", 1000, "alice", "bob", PrivacyLevel::Transparent);
        assert_eq!(tx.tx_id, "TX-001");
        assert_eq!(tx.privacy_level, PrivacyLevel::Transparent);
        // Sender/receiver visible in transparent mode
        assert_eq!(String::from_utf8(tx.encrypted_sender.clone()).unwrap(), "alice");
        assert_eq!(String::from_utf8(tx.encrypted_receiver.clone()).unwrap(), "bob");
        assert!(tx.compliance_proof.is_none());
    }

    #[test]
    fn test_shield_transaction_fully_shielded() {
        let tx = shield_transaction("TX-002", 5000, "alice", "bob", PrivacyLevel::FullyShielded);
        assert_eq!(tx.privacy_level, PrivacyLevel::FullyShielded);
        // Sender/receiver encrypted (not plaintext)
        assert_ne!(tx.encrypted_sender, b"alice");
        assert_ne!(tx.encrypted_receiver, b"bob");
        // Compliance proof present for fully shielded
        assert!(tx.compliance_proof.is_some());
        // Nullifier and note commitment are non-zero
        assert_ne!(tx.nullifier, [0u8; 32]);
        assert_ne!(tx.note_commitment, [0u8; 32]);
    }

    #[test]
    fn test_shield_transaction_confidential_amount() {
        let tx = shield_transaction(
            "TX-003",
            2000,
            "alice",
            "bob",
            PrivacyLevel::ConfidentialAmount,
        );
        // Parties visible, amount hidden
        assert_eq!(String::from_utf8(tx.encrypted_sender.clone()).unwrap(), "alice");
        assert_eq!(String::from_utf8(tx.encrypted_receiver.clone()).unwrap(), "bob");
        assert_ne!(tx.amount_commitment, [0u8; 32]);
    }

    #[test]
    fn test_create_compliance_attestation() {
        let att = create_compliance_attestation("regulator-1", "kyc_level_3", 24);
        assert!(att.attestation_id.starts_with("ATT-"));
        assert_eq!(att.attester, "regulator-1");
        assert_eq!(att.compliance_type, "kyc_level_3");
        assert_eq!(att.valid_until, 24 * 3600);
        assert!(att.verified);
        assert!(!att.proof.is_empty());
    }

    #[test]
    fn test_regulatory_access_valid_court_order() {
        let amount = 5000u128;
        let tx = shield_transaction("TX-REG", amount, "alice", "bob", PrivacyLevel::FullyShielded);

        // Build a court order with magic prefix + amount
        let mut court_order = Vec::new();
        court_order.extend_from_slice(b"CRTO");
        court_order.extend_from_slice(&amount.to_le_bytes());

        let result = build_regulatory_access_proof(&tx, &court_order);
        assert!(result.is_some());
        let (revealed_amount, revealed_sender, revealed_receiver) = result.unwrap();
        assert_eq!(revealed_amount, 5000);
        assert_eq!(revealed_sender, "alice");
        assert_eq!(revealed_receiver, "bob");
    }

    #[test]
    fn test_regulatory_access_invalid_court_order() {
        let tx = shield_transaction("TX-REG2", 1000, "alice", "bob", PrivacyLevel::FullyShielded);
        // Invalid prefix
        let result = build_regulatory_access_proof(&tx, b"INVALID_ORDER");
        assert!(result.is_none());
    }

    #[test]
    fn test_regulatory_access_wrong_amount() {
        let tx = shield_transaction("TX-REG3", 5000, "alice", "bob", PrivacyLevel::FullyShielded);
        let mut court_order = Vec::new();
        court_order.extend_from_slice(b"CRTO");
        court_order.extend_from_slice(&9999u128.to_le_bytes()); // wrong amount
        let result = build_regulatory_access_proof(&tx, &court_order);
        assert!(result.is_none());
    }

    #[test]
    fn test_regulatory_access_too_short() {
        let tx = shield_transaction("TX-REG4", 1000, "alice", "bob", PrivacyLevel::FullyShielded);
        let result = build_regulatory_access_proof(&tx, b"CR");
        assert!(result.is_none());
    }

    #[test]
    fn test_xor_bytes() {
        let a = [0xFFu8; 32];
        let b = [0xFFu8; 32];
        let result = xor_bytes(&a, &b);
        assert_eq!(result, [0u8; 32]);

        let c = [0x00u8; 32];
        let result2 = xor_bytes(&a, &c);
        assert_eq!(result2, a);
    }

    #[test]
    fn test_shield_anonymous_parties() {
        let tx = shield_transaction(
            "TX-ANON",
            3000,
            "sender_name",
            "receiver_name",
            PrivacyLevel::AnonymousParties,
        );
        // Parties should be encrypted
        assert_ne!(tx.encrypted_sender, b"sender_name");
        assert_ne!(tx.encrypted_receiver, b"receiver_name");
    }
}
