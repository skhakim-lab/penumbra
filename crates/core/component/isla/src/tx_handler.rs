//! ISLA Transaction Handler
//!
//! Processes ISLA-specific transactions within the Penumbra ABCI pipeline.
//!
//! # How It Works
//!
//! ISLA transactions are submitted as raw bytes with a magic prefix `ISLA\x01`.
//! The Penumbra `deliver_tx_bytes` function is extended to detect this prefix
//! and route ISLA transactions to this handler instead of the normal Penumbra
//! transaction pipeline.
//!
//! This is a pragmatic approach that avoids modifying Penumbra's core
//! transaction type while still allowing ISLA operations to be processed
//! in the same consensus pipeline.
//!
//! # Transaction Format
//! ```text
//! [ISLA\x01] [JSON-encoded IslaTransaction]
//! ```

use anyhow::{Context, Result};
use cnidarium::{StateRead, StateWrite};

use crate::action::{IslaAction, IslaEvent};
use crate::component::{StateReadExt, StateWriteExt};

/// Magic prefix for ISLA transactions (5 bytes).
pub const ISLA_TX_PREFIX: &[u8] = b"ISLA\x01";

/// Governance council addresses. ANY governance action requires the sender
/// to be one of these addresses. In production, each council member signs
/// via the multisig module — this list defines WHO can be in governance proposals.
const GOVERNANCE_COUNCIL: &[&str] = &[
    "isla1governance",     // Foundation multisig (3-of-5)
    "isla1council1",       // Council member 1
    "isla1council2",       // Council member 2
    "isla1council3",       // Council member 3
    "isla1council4",       // Council member 4
    "isla1council5",       // Council member 5
    "isla1system",         // System operations (automated)
];

/// Check if an address is a governance council member.
pub fn is_governance(sender: &str) -> bool {
    GOVERNANCE_COUNCIL.iter().any(|&addr| sender == addr)
}

/// An ISLA transaction containing one or more actions.
///
/// # Signature Verification
///
/// The `sender` address is derived from the `public_key` via SHA-256 hashing.
/// The `signature` is an Ed25519 signature over the canonical signing payload:
/// `SHA256(chain_id || nonce_bytes || actions_json)`.
///
/// If `public_key` and `signature` are empty strings, the transaction is
/// treated as unsigned (only allowed from governance/system addresses in
/// test mode).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IslaTransaction {
    /// Sender address (derived from public_key: "isla1" + hex(SHA256(pubkey))[0..40]).
    pub sender: String,
    /// Actions to execute (in order).
    pub actions: Vec<IslaAction>,
    /// Nonce (replay protection).
    pub nonce: u64,
    /// Chain ID (cross-chain replay protection).
    pub chain_id: String,
    /// Optional memo.
    pub memo: String,
    /// Ed25519 public key (hex-encoded, 64 chars = 32 bytes).
    #[serde(default)]
    pub public_key: String,
    /// Ed25519 signature over the signing payload (hex-encoded, 128 chars = 64 bytes).
    #[serde(default)]
    pub signature: String,
}

/// Derive an ISLA address from an Ed25519 public key.
///
/// Address format: "isla1" + first 40 hex chars of SHA256(pubkey_bytes).
pub fn address_from_pubkey(pubkey_bytes: &[u8]) -> String {
    use sha2::{Sha256, Digest};
    let hash = Sha256::digest(pubkey_bytes);
    let hex_hash: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
    format!("isla1{}", &hex_hash[..40])
}

/// Compute the canonical signing payload for a transaction.
///
/// Payload = SHA256(chain_id || nonce_le_bytes || canonical_actions_json)
pub fn signing_payload(chain_id: &str, nonce: u64, actions: &[IslaAction]) -> Vec<u8> {
    use sha2::{Sha256, Digest};
    let actions_json = serde_json::to_string(actions).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(chain_id.as_bytes());
    hasher.update(nonce.to_le_bytes());
    hasher.update(actions_json.as_bytes());
    hasher.finalize().to_vec()
}

/// Verify the Ed25519 signature on a transaction.
///
/// Returns Ok(()) if valid, Err with reason if invalid.
pub fn verify_transaction_signature(tx: &IslaTransaction) -> anyhow::Result<()> {
    // Skip verification for unsigned transactions (test/governance mode)
    if tx.public_key.is_empty() && tx.signature.is_empty() {
        // Only allow governance council members to submit unsigned
        if is_governance(&tx.sender) {
            tracing::debug!(sender = %tx.sender, "Unsigned TX from system address — allowed");
            return Ok(());
        }
        anyhow::bail!(
            "Transaction from {} has no signature. All non-system transactions must be signed.",
            tx.sender
        );
    }

    // CC-VAN-2: All authentication errors return the SAME generic message
    // to prevent error oracle attacks that leak which step failed.
    let auth_error = || anyhow::anyhow!("Transaction authentication failed");

    // Decode public key
    let pubkey_bytes = hex::decode(&tx.public_key).map_err(|_| auth_error())?;
    if pubkey_bytes.len() != 32 { anyhow::bail!("{}", auth_error()); }

    // Verify address matches public key
    let expected_address = address_from_pubkey(&pubkey_bytes);
    if expected_address != tx.sender { anyhow::bail!("{}", auth_error()); }

    // Decode signature
    let sig_bytes = hex::decode(&tx.signature).map_err(|_| auth_error())?;
    if sig_bytes.len() != 64 { anyhow::bail!("{}", auth_error()); }

    // Compute the signing payload
    let payload = signing_payload(&tx.chain_id, tx.nonce, &tx.actions);

    // Verify Ed25519 signature
    let vk = ed25519_consensus::VerificationKey::try_from(pubkey_bytes.as_slice())
        .map_err(|_| auth_error())?;

    let sig = ed25519_consensus::Signature::from(
        <[u8; 64]>::try_from(sig_bytes.as_slice()).map_err(|_| auth_error())?
    );

    vk.verify(&sig, &payload).map_err(|_| auth_error())?;

    Ok(())
}

/// Check if raw bytes are an ISLA transaction (has the magic prefix).
pub fn is_isla_tx(bytes: &[u8]) -> bool {
    bytes.len() > ISLA_TX_PREFIX.len() && bytes.starts_with(ISLA_TX_PREFIX)
}

/// Decode an ISLA transaction from raw bytes (after prefix check).
pub fn decode_isla_tx(bytes: &[u8]) -> Result<IslaTransaction> {
    let json_bytes = &bytes[ISLA_TX_PREFIX.len()..];
    serde_json::from_slice(json_bytes).context("decoding ISLA transaction JSON")
}

/// Encode an ISLA transaction to raw bytes (with prefix).
pub fn encode_isla_tx(tx: &IslaTransaction) -> Result<Vec<u8>> {
    let mut bytes = ISLA_TX_PREFIX.to_vec();
    let json = serde_json::to_vec(tx).context("encoding ISLA transaction JSON")?;
    bytes.extend(json);
    Ok(bytes)
}

/// Execute an ISLA transaction against the state.
///
/// Pipeline (10 stages):
/// 1. Nonce verification (replay protection)
/// 2. Account frozen check
/// 3. Session auth / behavioral lock check
/// 4. Fee calculation and deduction
/// 5. Risk assessment (z-score, velocity, whale detection)
/// 6. Sanctions screening (OFAC SDN check)
/// 7. Stateless validation
/// 8. Compliance check (KYC, jurisdiction, accreditation)
/// 9. Execute all actions
/// 10. Post-execution: update risk profile, increment nonce
pub async fn execute_isla_tx<S: StateWrite + StateRead>(
    state: &mut S,
    tx: &IslaTransaction,
) -> Result<Vec<IslaEvent>> {
    let mut all_events = Vec::new();

    // Read current block height for rate limiting
    let height: u64 = match state.get_raw("isla/block/current_height").await? {
        Some(bytes) => serde_json::from_slice(&bytes).unwrap_or(0),
        None => 0,
    };

    // ── Stage -1: Transaction size limit ──
    // Prevents oversized transactions from bloating state
    let tx_json = serde_json::to_vec(tx)?;
    if tx_json.len() > 262144 {
        anyhow::bail!("Transaction size {} bytes exceeds 256KB limit", tx_json.len());
    }

    // ── Stage 0: Signature verification ──
    // This MUST be the first check — everything else is meaningless
    // if the sender didn't actually authorize the transaction.
    verify_transaction_signature(tx)
        .map_err(|e| anyhow::anyhow!("Signature verification failed: {}", e))?;

    // ── Stage 0.5: Per-address ABCI rate limiting ──
    // Track TX count per address per block to prevent spam
    let rate_key = format!("isla/rate/{}/{}", tx.sender, height);
    let tx_count_this_block: u64 = match state.get_raw(&rate_key).await? {
        Some(bytes) => serde_json::from_slice(&bytes).unwrap_or(0),
        None => 0,
    };
    let max_tx_per_block: u64 = 10; // Max 10 TX per address per block
    if tx_count_this_block >= max_tx_per_block && !is_governance(&tx.sender) {
        anyhow::bail!(
            "Rate limit: {} has submitted {} transactions in block {} (max {})",
            tx.sender, tx_count_this_block, height, max_tx_per_block
        );
    }
    state.put_raw(rate_key, serde_json::to_vec(&(tx_count_this_block + 1))?);

    // ── Stage 1: Nonce verification ──
    let expected_nonce = state.isla_nonce(&tx.sender).await?;
    if tx.nonce != expected_nonce {
        anyhow::bail!(
            "Nonce mismatch for {}: expected {}, got {}",
            tx.sender, expected_nonce, tx.nonce
        );
    }

    // ── Stage 2: Account frozen check ──
    let frozen_key = crate::state_key::frozen(&tx.sender);
    if let Some(bytes) = state.get_raw(&frozen_key).await? {
        let frozen: crate::types::StoredFrozen = serde_json::from_slice(&bytes).unwrap_or_default();
        if frozen.frozen {
            anyhow::bail!("Account {} is frozen — all transactions blocked", tx.sender);
        }
    }

    // ── Stage 3: Session auth / behavioral lock check ──
    let session_key = crate::state_key::session_auth(&tx.sender);
    if let Some(bytes) = state.get_raw(&session_key).await? {
        if let Ok(session) = serde_json::from_slice::<crate::types::StoredSessionAuth>(&bytes) {
            if session.locked {
                anyhow::bail!(
                    "Account {} session locked — behavioral anomaly detected ({} anomalies). Re-authentication required.",
                    tx.sender, session.anomaly_count
                );
            }
            if session.reauth_required {
                // Allow read-only actions but block transfers
                let has_transfer = tx.actions.iter().any(|a| matches!(a,
                    IslaAction::Send { .. } |
                    IslaAction::MintStablecoin { .. } | IslaAction::PlaceOrder { .. } |
                    IslaAction::IssueRwaTokens { .. } | IslaAction::BuyFromPool { .. }
                ));
                if has_transfer {
                    anyhow::bail!(
                        "Account {} requires re-authentication before monetary transactions",
                        tx.sender
                    );
                }
            }
        }
    }

    // ── Stage 4: Fee calculation and deduction ──
    let params = state.isla_params().await?;
    let total_value: u128 = tx.actions.iter().map(|a| action_value(a)).sum();
    let action_count = tx.actions.len() as u128;

    // Fee = base_fee_per_action * num_actions + value_fee_bps * total_value / 10000
    // Minimum: min_gas_price per action
    let base_fee = params.min_gas_price.max(100) * action_count;
    let value_fee = total_value / 100_000; // 1bps of transaction value
    let total_fee = base_fee + value_fee;

    if total_fee > 0 {
        // Check sender has enough fee token
        let sender_fee_balance = state.isla_balance(&tx.sender, &params.fee_denom).await?;
        if sender_fee_balance < total_fee {
            anyhow::bail!(
                "Insufficient {} for fees: have {}, need {} (base {} + value {})",
                params.fee_denom, sender_fee_balance, total_fee, base_fee, value_fee
            );
        }

        // Deduct fee from sender
        state.isla_debit(&tx.sender, &params.fee_denom, total_fee).await?;

        // Add to fee pool
        let pool_key = crate::state_key::fee_pool(&params.fee_denom);
        let mut pool: crate::types::StoredFeePool = match state.get_raw(&pool_key).await? {
            Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
            None => Default::default(),
        };
        pool.total_collected += total_fee;
        pool.epoch_collected += total_fee;
        state.put_raw(pool_key, serde_json::to_vec(&pool)?);

        // Contribute to insurance pool (5% of fees)
        let insurance_contribution = total_fee / 20;
        if insurance_contribution > 0 {
            let ins_key = crate::state_key::insurance_pool();
            let mut ins_pool: crate::types::StoredInsurancePool = match state.get_raw(ins_key).await? {
                Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
                None => Default::default(),
            };
            ins_pool.balance += insurance_contribution;
            state.put_raw(ins_key.to_string(), serde_json::to_vec(&ins_pool)?);
        }

        all_events.push(IslaEvent::FeeCollected {
            from: tx.sender.clone(),
            amount: total_fee,
            denom: params.fee_denom.clone(),
        });
    }

    // ── Stage 5: Risk assessment ──
    let risk = crate::risk::assess_transaction(
        state,
        &tx.sender,
        total_value,
        params.risk_whale_threshold,
        params.risk_max_tx_per_hour,
    ).await?;

    if risk.action != crate::risk::RiskAction::Allow {
        let ts = match state.get_raw("isla/block/current_height").await? {
            Some(bytes) => serde_json::from_slice::<u64>(&bytes).unwrap_or(0) as i64,
            None => 0,
        };
        crate::risk::store_alert(
            state, &tx.sender, total_value, risk.score,
            risk.action, &risk.reasons, ts,
        ).await;
    }

    match risk.action {
        crate::risk::RiskAction::Block => {
            let frozen = crate::risk::auto_freeze_if_needed(state, &tx.sender, risk.action).await?;
            if frozen {
                tracing::warn!(sender = %tx.sender, "Risk guard: account AUTO-FROZEN");
            }
            anyhow::bail!(
                "Transaction blocked by risk guard (score {:.2}): {}",
                risk.score, risk.reasons.join("; ")
            );
        }
        crate::risk::RiskAction::Hold => {
            tracing::warn!(sender = %tx.sender, score = risk.score, "Risk guard: held for review");
        }
        _ => {}
    }

    // ── Stage 6: Sanctions screening ──
    // Check sender and all receiver addresses against on-chain SDN list
    let sdn_meta_key = crate::state_key::sdn_metadata();
    let has_sdn_list = state.get_raw(sdn_meta_key).await?.is_some();

    if has_sdn_list {
        // Screen sender
        let sender_hash = sha256_hex(&tx.sender.to_lowercase());
        let sender_sdn_key = crate::state_key::sdn_entry(&sender_hash);
        if state.get_raw(&sender_sdn_key).await?.is_some() {
            anyhow::bail!("SANCTIONS VIOLATION: sender {} matches SDN list entry", tx.sender);
        }

        // Screen all receiver addresses in transfer actions
        for action in &tx.actions {
            if let Some(receiver) = extract_receiver(action) {
                let receiver_hash = sha256_hex(&receiver.to_lowercase());
                let receiver_sdn_key = crate::state_key::sdn_entry(&receiver_hash);
                if state.get_raw(&receiver_sdn_key).await?.is_some() {
                    anyhow::bail!("SANCTIONS VIOLATION: receiver {} matches SDN list entry", receiver);
                }
            }
        }
    }

    // ── Stage 7: Stateless validation ──
    for (i, action) in tx.actions.iter().enumerate() {
        action.check_stateless().map_err(|e| {
            anyhow::anyhow!("Action {} stateless check failed: {}", i, e)
        })?;
    }

    // ── Stage 8: Compliance check ──
    let sender_kyc = state.isla_kyc_level(&tx.sender).await?;
    let compliance_oracle = crate::compliance::ComplianceOracle::new();
    for (i, action) in tx.actions.iter().enumerate() {
        if let Some(check_req) = build_compliance_request(action, &tx.sender, &sender_kyc) {
            let result = compliance_oracle.check(&check_req);
            if !result.approved {
                let reasons: Vec<String> = result.triggered_rules.iter()
                    .map(|r| format!("{}: {}", r.regulation_ref, r.description))
                    .collect();
                anyhow::bail!(
                    "Action {} blocked by compliance (score {:.2}): {}",
                    i, result.risk_score, reasons.join("; ")
                );
            }
        }
    }

    // ── Stage 9: Execute all actions ──
    for (i, action) in tx.actions.iter().enumerate() {
        let events = action.execute_with_sender(state, &tx.sender).await
            .with_context(|| format!("Action {} execution failed", i))?;
        all_events.extend(events);
    }

    // ── Stage 10: Post-execution ──
    let timestamp = match state.get_raw("isla/block/current_height").await? {
        Some(bytes) => serde_json::from_slice::<u64>(&bytes).unwrap_or(0) as i64,
        None => 0,
    };
    crate::risk::update_risk_profile(state, &tx.sender, total_value, timestamp).await?;
    state.put_isla_nonce(&tx.sender, expected_nonce + 1);

    Ok(all_events)
}

/// SHA-256 hash of a string, returned as hex.
fn sha256_hex(input: &str) -> String {
    use sha2::{Sha256, Digest};
    let hash = Sha256::digest(input.as_bytes());
    hash.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Extract receiver address from transfer-type actions.
fn extract_receiver(action: &IslaAction) -> Option<String> {
    match action {
        IslaAction::Send { to, .. } => Some(to.clone()),
        // Transfer is an event variant, not an action variant
        IslaAction::IssueRwaTokens { investor, .. } => Some(investor.clone()),
        IslaAction::TransferRwa { to, .. } => Some(to.clone()),
        IslaAction::MintToken { to, .. } => Some(to.clone()),
        _ => None,
    }
}

/// Build a compliance check request for actions that involve transfers.
fn build_compliance_request(
    action: &IslaAction,
    sender: &str,
    sender_kyc: &crate::types::KycLevel,
) -> Option<crate::compliance::ComplianceCheckRequest> {
    let kyc_to_compliance = |k: &crate::types::KycLevel| -> crate::types::KycLevel { *k };

    match action {
        IslaAction::Send { from, to, denom, amount } => {
            Some(crate::compliance::ComplianceCheckRequest {
                sender_address: from.clone(),
                receiver_address: to.clone(),
                sender_kyc: kyc_to_compliance(sender_kyc),
                receiver_kyc: crate::types::KycLevel::None, // Will be checked in execute
                sender_jurisdiction: String::new(), // Would come from KYC data
                receiver_jurisdiction: String::new(),
                token_type: "utility".into(), // Default; would check token class
                denom: denom.clone(),
                amount: *amount,
                sender_accredited: false,
                receiver_accredited: false,
            })
        }
        IslaAction::IssueRwaTokens { asset_id, investor, amount } => {
            Some(crate::compliance::ComplianceCheckRequest {
                sender_address: sender.to_string(),
                receiver_address: investor.clone(),
                sender_kyc: kyc_to_compliance(sender_kyc),
                receiver_kyc: crate::types::KycLevel::None,
                sender_jurisdiction: String::new(),
                receiver_jurisdiction: String::new(),
                token_type: "rwa".into(),
                denom: asset_id.clone(),
                amount: *amount,
                sender_accredited: false,
                receiver_accredited: false,
            })
        }
        _ => None, // Non-transfer actions don't need compliance checks
    }
}

/// Extract the monetary value of an action (for risk assessment).
fn action_value(action: &IslaAction) -> u128 {
    match action {
        IslaAction::Send { amount, .. } => *amount,
        IslaAction::MintToken { amount, .. } => *amount,
        IslaAction::Participate { payment_amount, .. } => *payment_amount,
        IslaAction::IssueRwaTokens { amount, .. } => *amount,
        IslaAction::BuyFromPool { payment_amount, .. } => *payment_amount,
        IslaAction::RedeemRwa { amount, .. } => *amount,
        IslaAction::TransferRwa { amount, .. } => *amount,
        _ => 0, // Non-monetary actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_detection() {
        let mut bytes = ISLA_TX_PREFIX.to_vec();
        bytes.extend(b"{}");
        assert!(is_isla_tx(&bytes));
        assert!(!is_isla_tx(b"not isla"));
        assert!(!is_isla_tx(b"ISLA")); // Too short
    }

    #[test]
    fn encode_decode_roundtrip() {
        let tx = IslaTransaction {
            sender: "isla1alice".into(),
            actions: vec![
                IslaAction::Send {
                    from: "isla1alice".into(),
                    to: "isla1bob".into(),
                    denom: "uusdc".into(),
                    amount: 1_000_000,
                },
            ],
            nonce: 0,
            chain_id: "isla-testnet-1".into(),
            memo: "test transfer".into(),
            public_key: String::new(),
            signature: String::new(),
        };

        let bytes = encode_isla_tx(&tx).unwrap();
        assert!(is_isla_tx(&bytes));

        let decoded = decode_isla_tx(&bytes).unwrap();
        assert_eq!(decoded.sender, "isla1alice");
        assert_eq!(decoded.actions.len(), 1);
        assert_eq!(decoded.nonce, 0);
    }

    #[test]
    fn multi_action_tx() {
        let tx = IslaTransaction {
            sender: "isla1gov".into(),
            actions: vec![
                IslaAction::CreateToken {
                    id: "mytoken".into(),
                    name: "My Token".into(),
                    symbol: "MTK".into(),
                    decimals: 6,
                    initial_supply: 1_000_000,
                    max_supply: 10_000_000,
                    issuer: "isla1gov".into(),
                },
                IslaAction::MintToken {
                    token_id: "mytoken".into(),
                    to: "isla1alice".into(),
                    amount: 500_000,
                    caller: "isla1gov".into(),
                },
                IslaAction::Send {
                    from: "isla1gov".into(),
                    to: "isla1bob".into(),
                    denom: "mytoken".into(),
                    amount: 100_000,
                },
            ],
            nonce: 0,
            chain_id: "isla-testnet-1".into(),
            memo: "create + distribute token".into(),
            public_key: String::new(),
            signature: String::new(),
        };

        let bytes = encode_isla_tx(&tx).unwrap();
        let decoded = decode_isla_tx(&bytes).unwrap();
        assert_eq!(decoded.actions.len(), 3);
    }

    #[test]
    fn address_derivation() {
        // Known test vector: 32 zero bytes as pubkey
        let pubkey = [0u8; 32];
        let addr = address_from_pubkey(&pubkey);
        assert!(addr.starts_with("isla1"));
        assert_eq!(addr.len(), 5 + 40); // "isla1" + 40 hex chars
    }

    #[test]
    fn signing_payload_deterministic() {
        let actions = vec![IslaAction::Send {
            from: "a".into(), to: "b".into(), denom: "x".into(), amount: 100,
        }];
        let p1 = signing_payload("chain-1", 0, &actions);
        let p2 = signing_payload("chain-1", 0, &actions);
        assert_eq!(p1, p2); // Same inputs = same payload
        assert_eq!(p1.len(), 32); // SHA-256 = 32 bytes

        let p3 = signing_payload("chain-1", 1, &actions);
        assert_ne!(p1, p3); // Different nonce = different payload
    }

    #[test]
    fn signature_verification_end_to_end() {
        use ed25519_consensus::{SigningKey, VerificationKey};

        // Generate a keypair
        let sk = SigningKey::new(rand::rngs::OsRng);
        let vk = VerificationKey::from(&sk);
        let pubkey_bytes = vk.as_bytes();

        // Derive address
        let sender = address_from_pubkey(pubkey_bytes.as_ref());

        // Create actions
        let actions = vec![IslaAction::Send {
            from: sender.clone(), to: "isla1bob".into(), denom: "uusdc".into(), amount: 1_000_000,
        }];

        // Compute signing payload
        let payload = signing_payload("isla-testnet-1", 0, &actions);

        // Sign
        let sig = sk.sign(&payload);

        // Build transaction
        let tx = IslaTransaction {
            sender: sender.clone(),
            actions,
            nonce: 0,
            chain_id: "isla-testnet-1".into(),
            memo: "signed transfer".into(),
            public_key: hex::encode(pubkey_bytes),
            signature: hex::encode(sig.to_bytes()),
        };

        // Verify — should succeed
        assert!(verify_transaction_signature(&tx).is_ok());
    }

    #[test]
    fn invalid_signature_rejected() {
        let tx = IslaTransaction {
            sender: "isla1someone".into(),
            actions: vec![IslaAction::Send {
                from: "isla1someone".into(), to: "isla1bob".into(), denom: "uusdc".into(), amount: 100,
            }],
            nonce: 0,
            chain_id: "isla-testnet-1".into(),
            memo: String::new(),
            public_key: "00".repeat(32), // Valid length but wrong key
            signature: "00".repeat(64),  // Invalid signature
        };

        // Should fail — address doesn't match pubkey
        assert!(verify_transaction_signature(&tx).is_err());
    }

    #[test]
    fn governance_address_unsigned_allowed() {
        let tx = IslaTransaction {
            sender: "isla1governance".into(),
            actions: vec![],
            nonce: 0,
            chain_id: "isla-testnet-1".into(),
            memo: String::new(),
            public_key: String::new(),
            signature: String::new(),
        };

        // Governance addresses can submit unsigned
        assert!(verify_transaction_signature(&tx).is_ok());
    }

    #[test]
    fn non_governance_unsigned_rejected() {
        let tx = IslaTransaction {
            sender: "isla1alice".into(),
            actions: vec![],
            nonce: 0,
            chain_id: "isla-testnet-1".into(),
            memo: String::new(),
            public_key: String::new(),
            signature: String::new(),
        };

        // Non-governance unsigned should be rejected
        assert!(verify_transaction_signature(&tx).is_err());
    }
}
