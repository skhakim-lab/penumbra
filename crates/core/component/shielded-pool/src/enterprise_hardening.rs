//! Enterprise/military-grade hardening for the shielded pool.
//!
//! Provides additional validation layers for:
//! - Transaction amount range proof validation
//! - Double-spend prevention (nullifier set integrity)
//! - Nullifier set integrity verification

use anyhow::{ensure, Result};
use penumbra_sdk_sct::Nullifier;
use std::collections::BTreeSet;

/// Maximum allowed amount per transaction output (prevents overflow in downstream accounting).
/// This is u64::MAX / 2 to provide headroom for aggregation without overflow.
pub const MAX_TRANSACTION_AMOUNT: u128 = (u64::MAX as u128) / 2;

/// Validates that a transaction amount is within the acceptable range.
///
/// Range proofs ensure amounts are non-negative (guaranteed by u128 representation)
/// and below a protocol-defined ceiling to prevent overflow in balance calculations.
pub fn validate_amount_range(amount: u128) -> Result<()> {
    ensure!(
        amount <= MAX_TRANSACTION_AMOUNT,
        "transaction amount {} exceeds maximum allowed amount {}",
        amount,
        MAX_TRANSACTION_AMOUNT
    );
    Ok(())
}

/// Validates that a set of nullifiers contains no duplicates (within a single transaction).
///
/// A double-spend within a single transaction would present duplicate nullifiers
/// in the spend actions. This check complements the on-chain nullifier set check
/// which prevents cross-transaction double-spends.
pub fn validate_no_duplicate_nullifiers(nullifiers: &[Nullifier]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for nullifier in nullifiers {
        ensure!(
            seen.insert(nullifier),
            "duplicate nullifier detected within transaction: potential double-spend attempt"
        );
    }
    Ok(())
}

/// Verifies nullifier set integrity by checking that all nullifiers are
/// well-formed (non-zero field elements).
///
/// A zero nullifier could theoretically collide across unrelated notes,
/// which would be a critical integrity violation.
pub fn verify_nullifier_integrity(nullifier: &Nullifier) -> Result<()> {
    let bytes = nullifier.0.to_bytes();
    let is_zero = bytes.iter().all(|&b| b == 0);
    ensure!(
        !is_zero,
        "nullifier is the zero element, which violates integrity constraints"
    );
    Ok(())
}

/// Validates the balance commitment is non-trivial (not the identity element).
///
/// A trivial balance commitment could indicate a malformed transaction.
pub fn validate_balance_commitment_nontrivial(
    commitment: &penumbra_sdk_asset::balance::Commitment,
) -> Result<()> {
    ensure!(
        commitment.0 != decaf377::Element::default(),
        "balance commitment is the identity element, indicating a potentially malformed transaction"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use decaf377::Fq;

    #[test]
    fn valid_amount_passes() {
        assert!(validate_amount_range(1000).is_ok());
        assert!(validate_amount_range(0).is_ok());
        assert!(validate_amount_range(MAX_TRANSACTION_AMOUNT).is_ok());
    }

    #[test]
    fn excessive_amount_fails() {
        assert!(validate_amount_range(MAX_TRANSACTION_AMOUNT + 1).is_err());
        assert!(validate_amount_range(u128::MAX).is_err());
    }

    #[test]
    fn no_duplicate_nullifiers() {
        let n1 = Nullifier(Fq::from(1u64));
        let n2 = Nullifier(Fq::from(2u64));
        assert!(validate_no_duplicate_nullifiers(&[n1, n2]).is_ok());
    }

    #[test]
    fn duplicate_nullifiers_detected() {
        let n1 = Nullifier(Fq::from(1u64));
        assert!(validate_no_duplicate_nullifiers(&[n1, n1]).is_err());
    }

    #[test]
    fn zero_nullifier_rejected() {
        let zero = Nullifier(Fq::from(0u64));
        assert!(verify_nullifier_integrity(&zero).is_err());
    }

    #[test]
    fn nonzero_nullifier_accepted() {
        let nonzero = Nullifier(Fq::from(42u64));
        assert!(verify_nullifier_integrity(&nonzero).is_ok());
    }

    #[test]
    fn identity_balance_commitment_rejected() {
        let identity = penumbra_sdk_asset::balance::Commitment(decaf377::Element::default());
        assert!(validate_balance_commitment_nontrivial(&identity).is_err());
    }
}
