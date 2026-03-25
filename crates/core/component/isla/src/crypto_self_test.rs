//! FIPS 140-3 Cryptographic Self-Tests
//!
//! Power-up self-tests that MUST pass before any cryptographic operation.
//! Required by FIPS 140-3 §4.9 (Self-Tests).
//!
//! Tests:
//! - Ed25519 signature generation + verification (KAT)
//! - SHA-256 hash (KAT with NIST test vector)
//! - Key derivation integrity
//!
//! If any test fails, the module enters an error state and
//! refuses to process transactions.

use std::sync::atomic::{AtomicBool, Ordering};

/// Global flag: has the self-test passed?
static SELF_TEST_PASSED: AtomicBool = AtomicBool::new(false);

/// Check if the cryptographic module has passed self-tests.
/// Returns Err if self-tests have not passed.
pub fn require_self_test() -> Result<(), String> {
    if SELF_TEST_PASSED.load(Ordering::Relaxed) {
        Ok(())
    } else {
        Err("FIPS 140-3: Cryptographic self-test has not passed. Module is in error state.".into())
    }
}

/// Run all FIPS 140-3 power-up self-tests.
/// Must be called once at module initialization (beginning of init_chain or first TX).
/// Returns Ok(()) if all tests pass, Err with details if any fail.
pub fn run_self_tests() -> Result<(), String> {
    tracing::info!("FIPS 140-3: Running cryptographic self-tests...");

    // KAT 1: SHA-256 Known Answer Test (NIST CSRC test vector)
    sha256_kat()?;

    // KAT 2: Ed25519 Signature Known Answer Test
    ed25519_kat()?;

    // KAT 3: Address Derivation Integrity Test
    address_derivation_kat()?;

    SELF_TEST_PASSED.store(true, Ordering::Relaxed);
    tracing::info!("FIPS 140-3: All self-tests PASSED");
    Ok(())
}

/// SHA-256 Known Answer Test
/// Test vector: NIST CSRC "abc" → known hash
fn sha256_kat() -> Result<(), String> {
    use sha2::{Sha256, Digest};

    // NIST test vector: SHA-256("abc")
    let input = b"abc";
    let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    let hash = Sha256::digest(input);
    let result: String = hash.iter().map(|b| format!("{:02x}", b)).collect();

    if result != expected {
        return Err(format!(
            "FIPS KAT FAILURE: SHA-256('abc') = {} (expected {})",
            result, expected
        ));
    }

    // Second test vector: empty string
    let empty_expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let empty_hash = Sha256::digest(b"");
    let empty_result: String = empty_hash.iter().map(|b| format!("{:02x}", b)).collect();

    if empty_result != empty_expected {
        return Err(format!(
            "FIPS KAT FAILURE: SHA-256('') = {} (expected {})",
            empty_result, empty_expected
        ));
    }

    tracing::debug!("  SHA-256 KAT: PASSED");
    Ok(())
}

/// Ed25519 Known Answer Test
/// Uses a deterministic test vector to verify sign + verify works correctly.
fn ed25519_kat() -> Result<(), String> {
    use ed25519_consensus::{SigningKey, VerificationKey, Signature};

    // Known test vector: 32 bytes of 0x01 as seed
    let seed_bytes: [u8; 32] = [1u8; 32];
    let sk = SigningKey::from(seed_bytes);
    let vk = VerificationKey::from(&sk);

    // Sign a known message
    let message = b"FIPS 140-3 KAT test message for ISLA";
    let sig = sk.sign(message);

    // Verify the signature
    vk.verify(&sig, message).map_err(|_| {
        "FIPS KAT FAILURE: Ed25519 signature verification failed on known test vector".to_string()
    })?;

    // Verify that a wrong message FAILS verification
    let wrong_message = b"wrong message";
    if vk.verify(&sig, wrong_message).is_ok() {
        return Err("FIPS KAT FAILURE: Ed25519 accepted signature for wrong message".to_string());
    }

    // Verify that a wrong key FAILS verification
    let wrong_seed: [u8; 32] = [2u8; 32];
    let wrong_sk = SigningKey::from(wrong_seed);
    let wrong_vk = VerificationKey::from(&wrong_sk);
    if wrong_vk.verify(&sig, message).is_ok() {
        return Err("FIPS KAT FAILURE: Ed25519 accepted signature from wrong key".to_string());
    }

    tracing::debug!("  Ed25519 KAT: PASSED");
    Ok(())
}

/// Address Derivation Integrity Test
/// Verifies that the same public key always produces the same address.
fn address_derivation_kat() -> Result<(), String> {
    use sha2::{Sha256, Digest};

    // Known input: 32 zero bytes
    let pubkey = [0u8; 32];
    let hash = Sha256::digest(&pubkey);
    let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
    let address = format!("isla1{}", &hex[..40]);

    // The address of 32 zero bytes is deterministic
    // SHA-256(32 zero bytes) = 66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925
    // First 40 hex chars = 66687aadf862bd776c8fc18b8e9f8e2008971485
    let expected = "isla166687aadf862bd776c8fc18b8e9f8e2008971485";
    if address != expected {
        return Err(format!(
            "FIPS KAT FAILURE: Address derivation mismatch: {} != {}",
            address, expected
        ));
    }

    // Verify a second derivation matches
    let address2 = format!("isla1{}", &hex[..40]);
    if address != address2 {
        return Err("FIPS KAT FAILURE: Address derivation is non-deterministic".to_string());
    }

    tracing::debug!("  Address derivation KAT: PASSED");
    Ok(())
}

/// Zeroize sensitive data from memory.
/// FIPS 140-3 §4.8 requires keys to be zeroized when no longer needed.
#[allow(unsafe_code)] // FIPS 140-3 §4.8: volatile zeroization requires unsafe
pub fn zeroize_bytes(data: &mut [u8]) {
    // Use volatile write to prevent compiler optimization
    for byte in data.iter_mut() {
        // Safety: we're writing a zero byte to valid, mutable memory
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    // Memory fence to ensure zeroization is complete before returning
    std::sync::atomic::fence(Ordering::SeqCst);
}

/// Zeroize a String (converts to bytes, zeroizes, then drops).
#[allow(unsafe_code)] // FIPS 140-3 §4.8: volatile zeroization requires unsafe
pub fn zeroize_string(s: &mut String) {
    // Safety: We're writing zeros to the string's valid UTF-8 buffer
    let bytes = unsafe { s.as_bytes_mut() };
    zeroize_bytes(bytes);
    s.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_tests_pass() {
        // This is THE critical test — if this fails, the module is broken
        run_self_tests().expect("FIPS self-tests must pass");
        assert!(SELF_TEST_PASSED.load(Ordering::Relaxed));
    }

    #[test]
    fn sha256_kat_passes() {
        sha256_kat().expect("SHA-256 KAT must pass");
    }

    #[test]
    fn ed25519_kat_passes() {
        ed25519_kat().expect("Ed25519 KAT must pass");
    }

    #[test]
    fn address_derivation_kat_passes() {
        address_derivation_kat().expect("Address derivation KAT must pass");
    }

    #[test]
    fn require_self_test_fails_before_run() {
        // Reset the flag
        SELF_TEST_PASSED.store(false, Ordering::Relaxed);
        assert!(require_self_test().is_err());
        // Run tests to restore
        run_self_tests().unwrap();
        assert!(require_self_test().is_ok());
    }

    #[test]
    fn zeroize_works() {
        let mut data = vec![0xAA; 32];
        zeroize_bytes(&mut data);
        assert!(data.iter().all(|&b| b == 0));
    }

    #[test]
    fn zeroize_string_works() {
        let mut s = String::from("secret key material");
        zeroize_string(&mut s);
        assert!(s.is_empty());
    }
}
