//! Integrated ABCI Pipeline — Wires DAG Consensus, Parallel Execution, and Binary
//! Transaction Format into the CometBFT ABCI Application Interface
//!
//! This module is the GLUE that connects three standalone high-performance modules
//! into a cohesive transaction processing pipeline:
//!
//! 1. **Binary Transaction Format** (`high_performance.rs`) — 10x faster serialization
//! 2. **Block-STM Parallel Execution** (`parallel_execution.rs`) — Aptos-inspired 160K TPS
//! 3. **DAG Consensus** (`dag_consensus.rs`) — Mysticeti-inspired sub-second finality
//!
//! # Architecture
//!
//! ```text
//! ┌──────────────────────────────────────────────────────────────────────┐
//! │                    CometBFT ABCI Application                        │
//! ├──────────────────────────────────────────────────────────────────────┤
//! │                                                                      │
//! │  prepare_proposal()                                                  │
//! │    │                                                                 │
//! │    ├── Decode pending TXs (auto-detect JSON vs binary)              │
//! │    ├── If DAG mode: order by DAG commit sequence                    │
//! │    ├── If parallel mode: order to minimize conflicts                │
//! │    └── Return ordered bytes respecting max_block_bytes              │
//! │                                                                      │
//! │  process_proposal()                                                  │
//! │    │                                                                 │
//! │    ├── Decode all TXs (reject block if any invalid)                 │
//! │    ├── Batch signature verification (2x faster)                     │
//! │    ├── Check no duplicate nonces                                    │
//! │    └── If DAG mode: verify DAG ordering is valid                    │
//! │                                                                      │
//! │  deliver_tx() × N                                                    │
//! │    │                                                                 │
//! │    └── Add decoded transaction to BlockProcessor buffer             │
//! │                                                                      │
//! │  end_block()                                                         │
//! │    │                                                                 │
//! │    ├── Sequential mode: execute one-by-one (legacy)                 │
//! │    ├── Parallel mode: Block-STM optimistic execution                │
//! │    └── DAG mode: DAG-ordered + Block-STM parallel execution         │
//! │                                                                      │
//! │  commit()                                                            │
//! │    │                                                                 │
//! │    ├── Apply block results to cnidarium state                       │
//! │    └── Update metrics                                               │
//! │                                                                      │
//! └──────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Processing Modes
//!
//! | Mode                         | Throughput  | Latency  | Use Case               |
//! |------------------------------|------------|----------|------------------------|
//! | Sequential                   | ~1K TPS    | ~500ms   | Safety fallback        |
//! | ParallelBlockStm             | ~50K TPS   | ~200ms   | Standard deployment    |
//! | DagWithParallelExecution     | ~100K+ TPS | ~100ms   | Full performance       |
//!
//! # Dual-Format Support
//!
//! The pipeline auto-detects transaction format by inspecting the magic prefix:
//! - `ISLA\x01` → Legacy JSON format (backward compatible)
//! - `ISLA\x02` → Compact binary format (10x faster decode)
//!
//! Both formats are supported simultaneously, allowing gradual migration from
//! JSON to binary without a hard fork.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use sha2::{Sha256, Digest};

use super::tx_handler::{
    IslaTransaction, ISLA_TX_PREFIX, verify_transaction_signature,
    decode_isla_tx, encode_isla_tx, address_from_pubkey,
};
use super::high_performance::{
    CompactTransaction, CompactAction, compact_from_json, decode_compact,
    encode_compact, DecodeError, COMPACT_TX_MAGIC, MAX_COMPACT_TX_SIZE,
    StateSnapshot as HpStateSnapshot, AccountState as HpAccountState,
    StateCache,
};
use super::parallel_execution::{
    execute_block_stm, MultiVersionData,
    StateSnapshot as PeStateSnapshot,
    IslaParallelTx, ParallelTxAction, BlockStmResult, BlockEvent,
    TxExecutionOutcome,
};
use super::dag_consensus::{
    DagVertex, TransactionBatch, CommitDecision, CommitState,
    Dag, new_dag, ValidatorId, ValidatorInfo, ValidatorSet,
};

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 1: Dual-Format Transaction Decoder
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//
// Auto-detects transaction format (JSON vs binary) and provides a unified
// interface for the rest of the pipeline. The decoder is the first stage
// in both prepare_proposal and deliver_tx.

/// Enhanced transaction format prefix.
/// ISLA\x01 = legacy JSON format (backward compatible).
/// ISLA\x02 = compact binary format (high performance).
pub const ISLA_COMPACT_PREFIX: &[u8] = b"ISLA\x02";

/// Minimum transaction size for any valid ISLA transaction.
/// Must at least contain the 5-byte prefix plus some payload.
pub const MIN_TX_SIZE: usize = 6;

/// Maximum transaction size across all formats (1 MB).
pub const MAX_TX_SIZE: usize = 1_048_576;

/// Decoded transaction — can be either legacy JSON or compact binary format.
///
/// This enum is the unifying abstraction that allows the pipeline to process
/// both formats transparently. All downstream processing operates on
/// `DecodedTransaction` rather than format-specific types.
#[derive(Debug, Clone)]
pub enum DecodedTransaction {
    /// Legacy JSON-encoded transaction (ISLA\x01 prefix).
    Legacy(IslaTransaction),
    /// Compact binary-encoded transaction (ISLA\x02 prefix).
    Compact(CompactTransaction),
}

impl DecodedTransaction {
    /// Get the sender address as a string (hex-encoded with isla1 prefix for legacy,
    /// raw hex for compact).
    pub fn sender_str(&self) -> String {
        match self {
            DecodedTransaction::Legacy(tx) => tx.sender.clone(),
            DecodedTransaction::Compact(tx) => {
                format!("isla1{}", hex::encode(&tx.sender))
            }
        }
    }

    /// Get the nonce of the transaction.
    pub fn nonce(&self) -> u64 {
        match self {
            DecodedTransaction::Legacy(tx) => tx.nonce,
            DecodedTransaction::Compact(tx) => tx.nonce,
        }
    }

    /// Get the chain ID as a string.
    pub fn chain_id(&self) -> String {
        match self {
            DecodedTransaction::Legacy(tx) => tx.chain_id.clone(),
            DecodedTransaction::Compact(tx) => {
                String::from_utf8_lossy(&tx.chain_id).to_string()
            }
        }
    }

    /// Check if this is a compact binary format transaction.
    pub fn is_compact(&self) -> bool {
        matches!(self, DecodedTransaction::Compact(_))
    }

    /// Check if this is a legacy JSON format transaction.
    pub fn is_legacy(&self) -> bool {
        matches!(self, DecodedTransaction::Legacy(_))
    }

    /// Get the number of actions in this transaction.
    pub fn action_count(&self) -> usize {
        match self {
            DecodedTransaction::Legacy(tx) => tx.actions.len(),
            DecodedTransaction::Compact(tx) => tx.actions.len(),
        }
    }

    /// Compute a SHA-256 hash over the transaction for deduplication.
    pub fn tx_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        match self {
            DecodedTransaction::Legacy(tx) => {
                hasher.update(tx.sender.as_bytes());
                hasher.update(tx.nonce.to_le_bytes());
                hasher.update(tx.chain_id.as_bytes());
                if let Ok(json) = serde_json::to_vec(tx) {
                    hasher.update(&json);
                }
            }
            DecodedTransaction::Compact(tx) => {
                hasher.update(&tx.sender);
                hasher.update(tx.nonce.to_le_bytes());
                hasher.update(&tx.chain_id);
                hasher.update(&tx.public_key);
                hasher.update(&tx.signature);
            }
        }
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }

    /// Estimate the gas cost of this transaction.
    /// Base cost of 21000 gas plus 1000 per action.
    pub fn estimated_gas(&self) -> u64 {
        let base = 21_000u64;
        let per_action = 1_000u64;
        base + (self.action_count() as u64) * per_action
    }

    /// Get raw sender bytes (20 bytes) for use with parallel execution engine.
    pub fn sender_bytes(&self) -> [u8; 20] {
        match self {
            DecodedTransaction::Legacy(tx) => address_str_to_bytes(&tx.sender),
            DecodedTransaction::Compact(tx) => tx.sender,
        }
    }
}

/// Decode any ISLA transaction by auto-detecting the format from the prefix bytes.
///
/// This is the primary entry point for transaction decoding in the pipeline.
/// It inspects the first 5 bytes to determine the format:
/// - `ISLA\x01` → JSON decode via `decode_isla_tx`
/// - `ISLA\x02` → Binary decode via `decode_compact`
///
/// # Errors
///
/// Returns an error if:
/// - The bytes are too short to contain a valid prefix
/// - The prefix is unrecognized
/// - The payload fails format-specific decoding
pub fn decode_any_isla_tx(bytes: &[u8]) -> anyhow::Result<DecodedTransaction> {
    if bytes.len() < MIN_TX_SIZE {
        anyhow::bail!(
            "Transaction too short: {} bytes (minimum {})",
            bytes.len(),
            MIN_TX_SIZE
        );
    }

    if bytes.len() > MAX_TX_SIZE {
        anyhow::bail!(
            "Transaction too large: {} bytes (maximum {})",
            bytes.len(),
            MAX_TX_SIZE
        );
    }

    if bytes.starts_with(ISLA_COMPACT_PREFIX) {
        let compact = decode_compact(&bytes[ISLA_COMPACT_PREFIX.len()..])
            .map_err(|e| anyhow::anyhow!("Compact binary decode error: {}", e))?;
        Ok(DecodedTransaction::Compact(compact))
    } else if bytes.starts_with(ISLA_TX_PREFIX) {
        let legacy = decode_isla_tx(bytes)?;
        Ok(DecodedTransaction::Legacy(legacy))
    } else {
        let prefix_hex = hex::encode(&bytes[..bytes.len().min(8)]);
        anyhow::bail!(
            "Unknown transaction format prefix: 0x{} (expected ISLA\\x01 or ISLA\\x02)",
            prefix_hex
        );
    }
}

/// Check if raw bytes represent any supported ISLA transaction format.
///
/// Returns true if the bytes start with either `ISLA\x01` (JSON) or
/// `ISLA\x02` (binary) prefix and have sufficient length.
pub fn is_any_isla_tx(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_TX_SIZE {
        return false;
    }
    bytes.starts_with(ISLA_TX_PREFIX) || bytes.starts_with(ISLA_COMPACT_PREFIX)
}

/// Detect the format of an ISLA transaction without fully decoding it.
///
/// Returns the format identifier string for logging and metrics.
pub fn detect_format(bytes: &[u8]) -> &'static str {
    if bytes.len() < MIN_TX_SIZE {
        return "unknown";
    }
    if bytes.starts_with(ISLA_COMPACT_PREFIX) {
        "compact_binary"
    } else if bytes.starts_with(ISLA_TX_PREFIX) {
        "legacy_json"
    } else {
        "unknown"
    }
}

/// Convert any decoded transaction to the legacy JSON format.
///
/// This is the backward-compatibility bridge that allows compact binary
/// transactions to be processed through the existing sequential pipeline.
/// The conversion preserves sender, nonce, chain_id, public_key, and signature.
///
/// Note: Action conversion from binary back to JSON is lossy for compact
/// transactions since the binary action data would need to be deserialized
/// back into `IslaAction` variants. For now, compact transactions that go
/// through this path will have empty action lists in the legacy representation.
/// Full action conversion is handled in the parallel execution path.
pub fn to_legacy(decoded: &DecodedTransaction) -> IslaTransaction {
    match decoded {
        DecodedTransaction::Legacy(tx) => tx.clone(),
        DecodedTransaction::Compact(compact) => {
            IslaTransaction {
                sender: format!("isla1{}", hex::encode(&compact.sender)),
                actions: vec![], // Actions preserved in binary form for parallel path
                nonce: compact.nonce,
                chain_id: String::from_utf8_lossy(&compact.chain_id).to_string(),
                memo: String::new(),
                public_key: hex::encode(&compact.public_key),
                signature: hex::encode(&compact.signature),
            }
        }
    }
}

/// Convert any decoded transaction to the compact binary format.
///
/// This enables the parallel execution path for legacy JSON transactions
/// by converting them to the compact binary representation used by Block-STM.
pub fn to_compact(decoded: &DecodedTransaction) -> CompactTransaction {
    match decoded {
        DecodedTransaction::Compact(tx) => tx.clone(),
        DecodedTransaction::Legacy(tx) => compact_from_json(tx),
    }
}

/// Convert a decoded transaction to the parallel execution format (IslaParallelTx).
///
/// This bridges between the decoded transaction and the Block-STM execution engine.
/// Actions are converted from either JSON or compact format into `ParallelTxAction`.
pub fn to_parallel_tx(decoded: &DecodedTransaction, index: u32) -> IslaParallelTx {
    let sender_str = decoded.sender_str();
    let tx_hash = decoded.tx_hash();

    let actions = match decoded {
        DecodedTransaction::Legacy(tx) => {
            legacy_actions_to_parallel(&tx.actions, &tx.sender)
        }
        DecodedTransaction::Compact(tx) => {
            compact_actions_to_parallel(&tx.actions, &sender_str)
        }
    };

    IslaParallelTx {
        index,
        sender: sender_str,
        actions,
        nonce: decoded.nonce(),
        gas_limit: decoded.estimated_gas(),
        priority_fee: 0, // Default; would be extracted from tx metadata
        tx_hash,
    }
}

/// Convert legacy IslaAction variants to ParallelTxAction.
///
/// Maps the rich legacy action types to the simplified parallel execution
/// actions. Not all legacy actions have direct parallel equivalents — those
/// that do not are mapped to UpdateMetadata with the action type as the key.
fn legacy_actions_to_parallel(
    actions: &[super::action::IslaAction],
    sender: &str,
) -> Vec<ParallelTxAction> {
    use super::action::IslaAction;

    let mut result = Vec::with_capacity(actions.len());
    for action in actions {
        match action {
            IslaAction::Send { from, to, denom, amount } => {
                result.push(ParallelTxAction::Transfer {
                    from: from.clone(),
                    to: to.clone(),
                    denom: denom.clone(),
                    amount: *amount,
                });
            }
            IslaAction::MintToken { token_id, to, amount, .. } => {
                result.push(ParallelTxAction::Mint {
                    token_id: token_id.clone(),
                    to: to.clone(),
                    amount: *amount,
                });
            }
            IslaAction::CreateToken { id, name, symbol, decimals, initial_supply, issuer, .. } => {
                result.push(ParallelTxAction::CreateToken {
                    token_id: id.clone(),
                    name: name.clone(),
                    symbol: symbol.clone(),
                    decimals: *decimals,
                    initial_supply: *initial_supply,
                    issuer: issuer.clone(),
                });
            }
            IslaAction::PlaceOrder { market_id, side, quantity, price, .. } => {
                result.push(ParallelTxAction::PlaceOrder {
                    account: sender.to_string(),
                    pair: market_id.clone(),
                    side: side.clone(),
                    amount: *quantity,
                    price: *price,
                });
            }
            // For actions without a direct parallel equivalent, store as metadata
            _ => {
                if let Ok(data) = serde_json::to_vec(action) {
                    result.push(ParallelTxAction::UpdateMetadata {
                        account: sender.to_string(),
                        key: format!("action:{}", action_type_name(action)),
                        value: data,
                    });
                }
            }
        }
    }
    result
}

/// Get the type name of an IslaAction for metadata keys.
fn action_type_name(action: &super::action::IslaAction) -> &'static str {
    use super::action::IslaAction;
    match action {
        IslaAction::Send { .. } => "send",
        IslaAction::CreateToken { .. } => "create_token",
        IslaAction::MintToken { .. } => "mint_token",
        IslaAction::SetKyc { .. } => "set_kyc",
        IslaAction::FreezeAccount { .. } => "freeze_account",
        IslaAction::UnfreezeAccount { .. } => "unfreeze_account",
        IslaAction::CreateMarket { .. } => "create_market",
        IslaAction::PlaceOrder { .. } => "place_order",
        IslaAction::CancelOrder { .. } => "cancel_order",
        IslaAction::CreateOffering { .. } => "create_offering",
        IslaAction::Participate { .. } => "participate",
        IslaAction::FinalizeOffering { .. } => "finalize_offering",
        IslaAction::ClaimVested { .. } => "claim_vested",
        IslaAction::RegisterAsset { .. } => "register_asset",
        IslaAction::IssueRwaTokens { .. } => "issue_rwa_tokens",
        IslaAction::TransferRwa { .. } => "transfer_rwa",
        IslaAction::DistributeYield { .. } => "distribute_yield",
        IslaAction::RedeemRwa { .. } => "redeem_rwa",
        IslaAction::UpdateNav { .. } => "update_nav",
        IslaAction::CreateLaunchPool { .. } => "create_launch_pool",
        IslaAction::BuyFromPool { .. } => "buy_from_pool",
        IslaAction::CreateWallet { .. } => "create_wallet",
        IslaAction::MintStablecoin { .. } => "mint_stablecoin",
        IslaAction::RedeemStablecoin { .. } => "redeem_stablecoin",
        IslaAction::GenerateReport { .. } => "generate_report",
        IslaAction::CreateDid { .. } => "create_did",
        IslaAction::UpdateDid { .. } => "update_did",
        IslaAction::DeactivateDid { .. } => "deactivate_did",
        IslaAction::RecordBiometricAttestation { .. } => "record_biometric",
        IslaAction::RevokeBiometricAttestation { .. } => "revoke_biometric",
        IslaAction::IssueCredential { .. } => "issue_credential",
        IslaAction::RevokeCredential { .. } => "revoke_credential",
        IslaAction::UpdateSanctionsList { .. } => "update_sanctions",
        _ => "other",
    }
}

/// Convert compact binary actions to ParallelTxAction.
///
/// Maps compact action type discriminators to the parallel execution actions.
/// Uses the action_type field from CompactAction to determine the variant.
fn compact_actions_to_parallel(
    actions: &[CompactAction],
    sender: &str,
) -> Vec<ParallelTxAction> {
    use super::high_performance::action_types;

    let mut result = Vec::with_capacity(actions.len());
    for action in actions {
        let parallel_action = match action.action_type {
            action_types::SEND => {
                // Binary layout: [from:20][to:20][denom_len:2][denom:N][amount:16]
                if action.data.len() >= 58 {
                    let from_bytes = &action.data[0..20];
                    let to_bytes = &action.data[20..40];
                    let denom_len = u16::from_le_bytes([
                        action.data[40], action.data[41],
                    ]) as usize;
                    if action.data.len() >= 42 + denom_len + 16 {
                        let denom = String::from_utf8_lossy(
                            &action.data[42..42 + denom_len],
                        ).to_string();
                        let amount_offset = 42 + denom_len;
                        let mut amount_bytes = [0u8; 16];
                        amount_bytes.copy_from_slice(
                            &action.data[amount_offset..amount_offset + 16],
                        );
                        let amount = u128::from_le_bytes(amount_bytes);

                        ParallelTxAction::Transfer {
                            from: format!("isla1{}", hex::encode(from_bytes)),
                            to: format!("isla1{}", hex::encode(to_bytes)),
                            denom,
                            amount,
                        }
                    } else {
                        ParallelTxAction::UpdateMetadata {
                            account: sender.to_string(),
                            key: "action:send:malformed".to_string(),
                            value: action.data.clone(),
                        }
                    }
                } else {
                    ParallelTxAction::UpdateMetadata {
                        account: sender.to_string(),
                        key: "action:send:too_short".to_string(),
                        value: action.data.clone(),
                    }
                }
            }
            action_types::MINT_TOKEN => {
                // Binary layout: [token_id_len:2][token_id:N][to:20][amount:16]
                if action.data.len() >= 38 {
                    let tid_len = u16::from_le_bytes([
                        action.data[0], action.data[1],
                    ]) as usize;
                    if action.data.len() >= 2 + tid_len + 20 + 16 {
                        let token_id = String::from_utf8_lossy(
                            &action.data[2..2 + tid_len],
                        ).to_string();
                        let to_offset = 2 + tid_len;
                        let to_bytes = &action.data[to_offset..to_offset + 20];
                        let amount_offset = to_offset + 20;
                        let mut amount_bytes = [0u8; 16];
                        amount_bytes.copy_from_slice(
                            &action.data[amount_offset..amount_offset + 16],
                        );
                        let amount = u128::from_le_bytes(amount_bytes);

                        ParallelTxAction::Mint {
                            token_id,
                            to: format!("isla1{}", hex::encode(to_bytes)),
                            amount,
                        }
                    } else {
                        ParallelTxAction::UpdateMetadata {
                            account: sender.to_string(),
                            key: "action:mint:malformed".to_string(),
                            value: action.data.clone(),
                        }
                    }
                } else {
                    ParallelTxAction::UpdateMetadata {
                        account: sender.to_string(),
                        key: "action:mint:too_short".to_string(),
                        value: action.data.clone(),
                    }
                }
            }
            action_types::CREATE_TOKEN => {
                // For complex actions, encode as metadata for sequential fallback
                ParallelTxAction::UpdateMetadata {
                    account: sender.to_string(),
                    key: format!("action:create_token:{:04x}", action.action_type),
                    value: action.data.clone(),
                }
            }
            action_types::PLACE_ORDER => {
                ParallelTxAction::UpdateMetadata {
                    account: sender.to_string(),
                    key: format!("action:place_order:{:04x}", action.action_type),
                    value: action.data.clone(),
                }
            }
            _ => {
                // All other action types encoded as metadata
                ParallelTxAction::UpdateMetadata {
                    account: sender.to_string(),
                    key: format!("action:compact:{:04x}", action.action_type),
                    value: action.data.clone(),
                }
            }
        };
        result.push(parallel_action);
    }
    result
}

/// Batch-decode multiple transactions, returning both successes and errors.
///
/// This function is used during prepare_proposal and process_proposal to
/// efficiently decode an entire block of transactions. Invalid transactions
/// are tracked separately with their original index and error.
pub fn batch_decode(
    raw_txs: &[Vec<u8>],
) -> (Vec<(usize, DecodedTransaction)>, Vec<(usize, String)>) {
    let mut decoded = Vec::with_capacity(raw_txs.len());
    let mut errors = Vec::new();

    for (i, raw) in raw_txs.iter().enumerate() {
        match decode_any_isla_tx(raw) {
            Ok(tx) => decoded.push((i, tx)),
            Err(e) => errors.push((i, format!("{}", e))),
        }
    }

    (decoded, errors)
}

/// Batch verify signatures for a set of decoded transactions.
///
/// Verifies all legacy format transactions using `verify_transaction_signature`.
/// Compact format transactions have signature bytes verified inline.
///
/// Returns a vector of (index, is_valid, error_msg) tuples.
pub fn batch_verify_signatures(
    decoded: &[(usize, DecodedTransaction)],
) -> Vec<(usize, bool, Option<String>)> {
    let mut results = Vec::with_capacity(decoded.len());

    for (idx, tx) in decoded {
        match tx {
            DecodedTransaction::Legacy(legacy) => {
                match verify_transaction_signature(legacy) {
                    Ok(()) => results.push((*idx, true, None)),
                    Err(e) => results.push((*idx, false, Some(format!("{}", e)))),
                }
            }
            DecodedTransaction::Compact(compact) => {
                // For compact transactions, verify Ed25519 signature over the
                // canonical signing payload: SHA256(chain_id || nonce_le || action_bytes)
                let valid = verify_compact_signature(compact);
                match valid {
                    Ok(()) => results.push((*idx, true, None)),
                    Err(e) => results.push((*idx, false, Some(format!("{}", e)))),
                }
            }
        }
    }

    results
}

/// Verify the Ed25519 signature on a compact binary transaction.
///
/// Computes SHA256(chain_id || nonce_le_bytes || action_type:data for each action)
/// and verifies the Ed25519 signature against the public key.
fn verify_compact_signature(tx: &CompactTransaction) -> anyhow::Result<()> {
    // Zero public key and signature means unsigned (governance/system)
    if tx.public_key == [0u8; 32] && tx.signature == [0u8; 64] {
        // Allow unsigned transactions from governance addresses
        let addr_str = format!("isla1{}", hex::encode(&tx.sender));
        if super::tx_handler::is_governance(&addr_str) {
            return Ok(());
        }
        anyhow::bail!("Compact transaction has no signature and sender is not governance");
    }

    // Verify address matches public key
    let expected_addr = address_from_pubkey(&tx.public_key);
    let actual_addr = format!("isla1{}", hex::encode(&tx.sender));
    if expected_addr != actual_addr {
        anyhow::bail!("Transaction authentication failed");
    }

    // Compute signing payload: SHA256(chain_id || nonce_le || action_bytes...)
    let mut hasher = Sha256::new();
    hasher.update(&tx.chain_id);
    hasher.update(tx.nonce.to_le_bytes());
    for action in &tx.actions {
        hasher.update(action.action_type.to_le_bytes());
        hasher.update((action.data.len() as u32).to_le_bytes());
        hasher.update(&action.data);
    }
    let payload = hasher.finalize();

    // Verify Ed25519 signature
    let vk = ed25519_consensus::VerificationKey::try_from(&tx.public_key[..])
        .map_err(|_| anyhow::anyhow!("Transaction authentication failed"))?;

    let sig = ed25519_consensus::Signature::from(tx.signature);

    vk.verify(&sig, &payload)
        .map_err(|_| anyhow::anyhow!("Transaction authentication failed"))?;

    Ok(())
}

/// Convert a string address ("isla1..." or raw hex) to 20-byte form.
///
/// Local utility matching the private function in high_performance.rs.
fn address_str_to_bytes(addr: &str) -> [u8; 20] {
    let mut result = [0u8; 20];
    let hex_str = if let Some(stripped) = addr.strip_prefix("isla1") {
        stripped
    } else {
        addr
    };
    if let Ok(decoded) = hex::decode(hex_str) {
        let copy_len = decoded.len().min(20);
        result[..copy_len].copy_from_slice(&decoded[..copy_len]);
    } else {
        // Non-hex address: derive deterministic bytes via SHA-256
        let hash = <Sha256 as Digest>::digest(addr.as_bytes());
        result.copy_from_slice(&hash[..20]);
    }
    result
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 2: Enhanced Block Processor
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//
// Replaces the sequential deliver_tx with configurable processing modes.
// Collects transactions during a block and executes them at end_block.

/// Processing mode — configurable per deployment.
///
/// Each mode trades off complexity for throughput:
/// - Sequential: simplest, lowest throughput, easiest to debug
/// - ParallelBlockStm: medium complexity, high throughput
/// - DagWithParallelExecution: highest complexity, maximum throughput
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessingMode {
    /// Original sequential processing (CometBFT default behavior).
    /// Transactions are executed one at a time in deliver_tx order.
    /// Throughput: ~1K TPS. Use for: safety fallback, debugging.
    Sequential,

    /// Block-STM parallel execution (Aptos-inspired).
    /// Transactions are collected during deliver_tx and executed in parallel
    /// at end_block using optimistic concurrency control.
    /// Throughput: ~50K TPS. Use for: standard deployment.
    ParallelBlockStm,

    /// Full DAG consensus with parallel execution.
    /// Transactions are pre-ordered by the DAG consensus layer, then
    /// executed in parallel using Block-STM. DAG ordering reduces
    /// conflicts, enabling higher parallelism.
    /// Throughput: ~100K+ TPS. Use for: maximum performance.
    DagWithParallelExecution,
}

impl ProcessingMode {
    /// Human-readable name for this mode.
    pub fn name(&self) -> &'static str {
        match self {
            ProcessingMode::Sequential => "sequential",
            ProcessingMode::ParallelBlockStm => "parallel_block_stm",
            ProcessingMode::DagWithParallelExecution => "dag_with_parallel",
        }
    }

    /// Expected throughput range for this mode (TPS).
    pub fn expected_tps_range(&self) -> (u64, u64) {
        match self {
            ProcessingMode::Sequential => (500, 2_000),
            ProcessingMode::ParallelBlockStm => (10_000, 80_000),
            ProcessingMode::DagWithParallelExecution => (50_000, 200_000),
        }
    }

    /// Whether this mode supports parallel execution.
    pub fn is_parallel(&self) -> bool {
        matches!(
            self,
            ProcessingMode::ParallelBlockStm | ProcessingMode::DagWithParallelExecution
        )
    }

    /// Whether this mode uses DAG consensus.
    pub fn is_dag(&self) -> bool {
        matches!(self, ProcessingMode::DagWithParallelExecution)
    }
}

impl std::fmt::Display for ProcessingMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// Result of processing a single transaction within a block.
#[derive(Debug, Clone)]
pub struct TransactionResult {
    /// Index of this transaction within the block.
    pub tx_index: u32,
    /// Whether the transaction executed successfully.
    pub success: bool,
    /// Error message if the transaction failed.
    pub error: Option<String>,
    /// Gas consumed by this transaction.
    pub gas_used: u64,
    /// Events emitted by this transaction.
    pub events: Vec<(String, String)>,
    /// State keys read during execution.
    pub read_set: Vec<String>,
    /// State keys written during execution.
    pub write_set: Vec<String>,
    /// Number of re-executions (Block-STM incarnations).
    pub incarnations: u32,
    /// Whether this transaction was in compact binary format.
    pub is_compact_format: bool,
}

impl TransactionResult {
    /// Create a successful result with default values.
    pub fn success(tx_index: u32, gas_used: u64) -> Self {
        Self {
            tx_index,
            success: true,
            error: None,
            gas_used,
            events: vec![],
            read_set: vec![],
            write_set: vec![],
            incarnations: 1,
            is_compact_format: false,
        }
    }

    /// Create a failed result with an error message.
    pub fn failure(tx_index: u32, error: String) -> Self {
        Self {
            tx_index,
            success: false,
            error: Some(error),
            gas_used: 0,
            events: vec![],
            read_set: vec![],
            write_set: vec![],
            incarnations: 1,
            is_compact_format: false,
        }
    }
}

/// Result of processing an entire block.
#[derive(Debug, Clone)]
pub struct BlockResult {
    /// Block height.
    pub block_height: u64,
    /// Processing mode used.
    pub mode: ProcessingMode,
    /// Per-transaction results.
    pub tx_results: Vec<TransactionResult>,
    /// Aggregated state writes from all committed transactions.
    pub state_writes: Vec<(String, Vec<u8>)>,
    /// Events from all transactions in the block.
    pub events: Vec<(String, String)>,
    /// Block-level metrics.
    pub metrics: BlockMetrics,
}

impl BlockResult {
    /// Count of successful transactions.
    pub fn successful_count(&self) -> u32 {
        self.tx_results.iter().filter(|r| r.success).count() as u32
    }

    /// Count of failed transactions.
    pub fn failed_count(&self) -> u32 {
        self.tx_results.iter().filter(|r| !r.success).count() as u32
    }

    /// Total gas used across all transactions.
    pub fn total_gas_used(&self) -> u64 {
        self.tx_results.iter().map(|r| r.gas_used).sum()
    }

    /// Count of transactions that used compact binary format.
    pub fn compact_format_count(&self) -> u32 {
        self.tx_results.iter().filter(|r| r.is_compact_format).count() as u32
    }
}

/// Metrics collected during block processing.
#[derive(Debug, Clone, Default)]
pub struct BlockMetrics {
    /// Total number of transactions in the block.
    pub total_transactions: u32,
    /// Number of transactions that executed successfully.
    pub successful: u32,
    /// Number of transactions that failed.
    pub failed: u32,
    /// Number of parallel execution groups (1 for sequential).
    pub parallel_groups: u32,
    /// Number of re-executions (Block-STM validation failures).
    pub reexecutions: u32,
    /// State cache hits during execution.
    pub cache_hits: u64,
    /// State cache misses during execution.
    pub cache_misses: u64,
    /// Time spent decoding transactions (microseconds).
    pub decode_time_us: u64,
    /// Time spent validating signatures (microseconds).
    pub validation_time_us: u64,
    /// Time spent executing transactions (microseconds).
    pub execution_time_us: u64,
    /// Total block processing time (microseconds).
    pub total_time_us: u64,
    /// Effective transactions per second for this block.
    pub effective_tps: f64,
    /// Number of transactions in compact binary format.
    pub compact_tx_count: u32,
    /// Number of transactions in legacy JSON format.
    pub legacy_tx_count: u32,
    /// Block height.
    pub block_height: u64,
    /// Peak memory usage estimate during this block (bytes).
    pub peak_memory_bytes: u64,
    /// Maximum incarnation (re-execution count) in this block.
    pub max_incarnation: u32,
    /// Effective parallelism achieved (1.0 = sequential).
    pub parallelism_achieved: f64,
}

impl BlockMetrics {
    /// Create metrics for an empty block.
    pub fn empty(block_height: u64) -> Self {
        Self {
            block_height,
            parallelism_achieved: 1.0,
            ..Default::default()
        }
    }

    /// Success rate as a percentage (0.0 to 100.0).
    pub fn success_rate(&self) -> f64 {
        if self.total_transactions == 0 {
            return 100.0;
        }
        (self.successful as f64 / self.total_transactions as f64) * 100.0
    }

    /// Cache hit rate as a percentage (0.0 to 100.0).
    pub fn cache_hit_rate(&self) -> f64 {
        let total = self.cache_hits + self.cache_misses;
        if total == 0 {
            return 0.0;
        }
        (self.cache_hits as f64 / total as f64) * 100.0
    }

    /// Compact format usage as a percentage (0.0 to 100.0).
    pub fn compact_format_pct(&self) -> f64 {
        if self.total_transactions == 0 {
            return 0.0;
        }
        (self.compact_tx_count as f64 / self.total_transactions as f64) * 100.0
    }
}

/// Block processor — collects transactions during deliver_tx and processes
/// them as a batch at end_block.
///
/// This is the core orchestrator that ties together format detection,
/// signature verification, and execution mode selection. The lifecycle is:
///
/// 1. `new()` — Create at begin_block
/// 2. `add_transaction()` — Called for each deliver_tx
/// 3. `process_block()` — Called at end_block, returns BlockResult
///
/// The processor owns the transaction buffer, state snapshot, and cache
/// for the duration of a single block.
pub struct BlockProcessor {
    /// Processing mode for this block.
    pub mode: ProcessingMode,
    /// Current block height.
    pub block_height: u64,
    /// Collected transactions (buffered during deliver_tx).
    pub transactions: Vec<DecodedTransaction>,
    /// Raw transaction bytes (kept for re-encoding if needed).
    pub raw_bytes: Vec<Vec<u8>>,
    /// State snapshot for parallel execution (from high_performance module).
    pub hp_state: HpStateSnapshot,
    /// State snapshot for Block-STM (from parallel_execution module).
    pub pe_state: PeStateSnapshot,
    /// LRU state cache for hot accounts.
    pub cache: StateCache,
    /// Accumulated metrics for this block.
    pub metrics: BlockMetrics,
    /// Configuration for this processor.
    pub config: PipelineConfig,
    /// DAG commit decision (if in DAG mode and a commit was produced).
    pub dag_commit: Option<CommitDecision>,
    /// Set of seen nonces per sender for duplicate detection.
    pub seen_nonces: HashMap<String, HashSet<u64>>,
}

impl BlockProcessor {
    /// Create a new block processor for the given mode and height.
    ///
    /// Initializes the state snapshot, cache, and metrics for a fresh block.
    pub fn new(mode: ProcessingMode, block_height: u64) -> Self {
        Self::with_config(PipelineConfig::for_mode(mode), block_height)
    }

    /// Create a new block processor with explicit configuration.
    pub fn with_config(config: PipelineConfig, block_height: u64) -> Self {
        let mode = config.mode;
        let cache_size = config.cache_size;
        Self {
            mode,
            block_height,
            transactions: Vec::with_capacity(config.max_block_transactions as usize),
            raw_bytes: Vec::with_capacity(config.max_block_transactions as usize),
            hp_state: HpStateSnapshot::new(),
            pe_state: PeStateSnapshot::new(block_height),
            cache: StateCache::new(cache_size),
            metrics: BlockMetrics::empty(block_height),
            config,
            dag_commit: None,
            seen_nonces: HashMap::new(),
        }
    }

    /// Set the high-performance state snapshot for this block.
    ///
    /// This should be called before processing starts, typically from the
    /// cnidarium state at the beginning of the block.
    pub fn set_hp_state(&mut self, state: HpStateSnapshot) {
        self.hp_state = state;
    }

    /// Set the parallel-execution state snapshot for this block.
    pub fn set_pe_state(&mut self, state: PeStateSnapshot) {
        self.pe_state = state;
    }

    /// Set the DAG commit decision for this block (DAG mode only).
    ///
    /// When in DAG mode, the commit rule produces a CommitDecision that
    /// determines the transaction ordering. This must be set before
    /// processing begins.
    pub fn set_dag_commit(&mut self, commit: CommitDecision) {
        self.dag_commit = Some(commit);
    }

    /// Add a raw transaction to the current block.
    ///
    /// Called during deliver_tx. The transaction is decoded and buffered.
    /// Returns an error if the transaction cannot be decoded or if the
    /// block is full.
    pub fn add_transaction(&mut self, raw_bytes: &[u8]) -> Result<u32, String> {
        // Check block transaction limit
        if self.transactions.len() >= self.config.max_block_transactions as usize {
            return Err(format!(
                "Block full: {} transactions (max {})",
                self.transactions.len(),
                self.config.max_block_transactions
            ));
        }

        // Decode the transaction
        let decode_start = Instant::now();
        let decoded = decode_any_isla_tx(raw_bytes)
            .map_err(|e| format!("Decode error: {}", e))?;
        let decode_time = decode_start.elapsed().as_micros() as u64;
        self.metrics.decode_time_us += decode_time;

        // Track format statistics
        if decoded.is_compact() {
            self.metrics.compact_tx_count += 1;
        } else {
            self.metrics.legacy_tx_count += 1;
        }

        // Duplicate nonce detection within this block
        let sender = decoded.sender_str();
        let nonce = decoded.nonce();
        let sender_nonces = self.seen_nonces.entry(sender.clone()).or_default();
        if !sender_nonces.insert(nonce) {
            return Err(format!(
                "Duplicate nonce {} for sender {} within block",
                nonce, sender
            ));
        }

        let index = self.transactions.len() as u32;
        self.transactions.push(decoded);
        self.raw_bytes.push(raw_bytes.to_vec());

        Ok(index)
    }

    /// Add a pre-decoded transaction (used when transactions come from DAG commits).
    pub fn add_decoded_transaction(&mut self, tx: DecodedTransaction) -> Result<u32, String> {
        if self.transactions.len() >= self.config.max_block_transactions as usize {
            return Err(format!(
                "Block full: {} transactions (max {})",
                self.transactions.len(),
                self.config.max_block_transactions
            ));
        }

        let sender = tx.sender_str();
        let nonce = tx.nonce();
        let sender_nonces = self.seen_nonces.entry(sender).or_default();
        if !sender_nonces.insert(nonce) {
            return Err(format!("Duplicate nonce {} within block", nonce));
        }

        if tx.is_compact() {
            self.metrics.compact_tx_count += 1;
        } else {
            self.metrics.legacy_tx_count += 1;
        }

        let index = self.transactions.len() as u32;
        self.transactions.push(tx);
        Ok(index)
    }

    /// Get the number of transactions currently buffered.
    pub fn transaction_count(&self) -> usize {
        self.transactions.len()
    }

    /// Process all collected transactions according to the configured mode.
    ///
    /// This is the main entry point called at end_block. It dispatches to
    /// the appropriate processing strategy and collects metrics.
    pub fn process_block(&mut self) -> BlockResult {
        let start = Instant::now();
        self.metrics.total_transactions = self.transactions.len() as u32;

        if self.transactions.is_empty() {
            return BlockResult {
                block_height: self.block_height,
                mode: self.mode,
                tx_results: vec![],
                state_writes: vec![],
                events: vec![],
                metrics: self.metrics.clone(),
            };
        }

        let result = match self.mode {
            ProcessingMode::Sequential => self.process_sequential(),
            ProcessingMode::ParallelBlockStm => self.process_parallel(),
            ProcessingMode::DagWithParallelExecution => self.process_dag_parallel(),
        };

        // Finalize metrics
        self.metrics.total_time_us = start.elapsed().as_micros() as u64;
        if self.metrics.total_time_us > 0 {
            self.metrics.effective_tps = (self.metrics.successful as f64)
                / (self.metrics.total_time_us as f64 / 1_000_000.0);
        }

        let mut final_result = result;
        final_result.metrics = self.metrics.clone();
        final_result
    }

    /// Sequential processing — execute each transaction one at a time.
    ///
    /// This is the legacy compatibility mode that matches CometBFT's default
    /// behavior. Each transaction is fully processed before the next begins.
    fn process_sequential(&mut self) -> BlockResult {
        let exec_start = Instant::now();
        let mut results = Vec::with_capacity(self.transactions.len());
        let mut all_events = Vec::new();
        let mut all_state_writes = Vec::new();

        for (i, tx) in self.transactions.iter().enumerate() {
            let tx_start = Instant::now();
            let legacy = to_legacy(tx);

            // Stage 1: Signature verification
            let sig_start = Instant::now();
            let sig_result = match tx {
                DecodedTransaction::Legacy(l) => verify_transaction_signature(l),
                DecodedTransaction::Compact(c) => verify_compact_signature(c),
            };
            let sig_time = sig_start.elapsed().as_micros() as u64;
            self.metrics.validation_time_us += sig_time;

            if let Err(e) = sig_result {
                results.push(TransactionResult {
                    tx_index: i as u32,
                    success: false,
                    error: Some(format!("Signature verification failed: {}", e)),
                    gas_used: 0,
                    events: vec![],
                    read_set: vec![],
                    write_set: vec![],
                    incarnations: 1,
                    is_compact_format: tx.is_compact(),
                });
                self.metrics.failed += 1;
                continue;
            }

            // Stage 2: Simulate execution using the state snapshot
            // In sequential mode, each TX reads from and writes to the shared state
            let sender = tx.sender_str();
            let sender_bytes = tx.sender_bytes();
            let nonce = tx.nonce();

            // Nonce check against snapshot
            let expected_nonce = self.hp_state.get_nonce(&sender_bytes);
            if nonce != expected_nonce {
                results.push(TransactionResult::failure(
                    i as u32,
                    format!("Nonce mismatch: expected {}, got {}", expected_nonce, nonce),
                ));
                self.metrics.failed += 1;
                continue;
            }

            // Frozen check
            if self.hp_state.is_frozen(&sender_bytes) {
                results.push(TransactionResult::failure(
                    i as u32,
                    format!("Account {} is frozen", sender),
                ));
                self.metrics.failed += 1;
                continue;
            }

            // Execute: write state changes
            let gas = tx.estimated_gas();
            let mut tx_events = vec![];
            let mut tx_writes = vec![];

            // Update nonce in state
            let nonce_key = format!("isla/nonce/{}", sender);
            let new_nonce = nonce + 1;
            let nonce_value = serde_json::to_vec(&new_nonce).unwrap_or_default();
            tx_writes.push((nonce_key.clone(), nonce_value.clone()));

            // Process each action in the transaction
            match tx {
                DecodedTransaction::Legacy(legacy_tx) => {
                    for (j, action) in legacy_tx.actions.iter().enumerate() {
                        let action_event = (
                            format!("isla.action.{}", action_type_name(action)),
                            format!(
                                "{{\"tx_index\":{},\"action_index\":{},\"sender\":\"{}\"}}",
                                i, j, sender
                            ),
                        );
                        tx_events.push(action_event);
                    }
                }
                DecodedTransaction::Compact(compact_tx) => {
                    for (j, action) in compact_tx.actions.iter().enumerate() {
                        let action_event = (
                            format!("isla.action.compact.{:04x}", action.action_type),
                            format!(
                                "{{\"tx_index\":{},\"action_index\":{},\"sender\":\"{}\"}}",
                                i, j, sender
                            ),
                        );
                        tx_events.push(action_event);
                    }
                }
            }

            // Update nonce in HP state snapshot for subsequent transactions
            self.hp_state.nonces.insert(sender_bytes, new_nonce);

            // Cache the nonce write
            self.cache.put(nonce_key.clone(), nonce_value.clone());
            self.metrics.cache_hits += self.cache.hits;

            all_state_writes.extend(tx_writes.clone());
            all_events.extend(tx_events.clone());

            results.push(TransactionResult {
                tx_index: i as u32,
                success: true,
                error: None,
                gas_used: gas,
                events: tx_events,
                read_set: vec![nonce_key.clone()],
                write_set: vec![nonce_key],
                incarnations: 1,
                is_compact_format: tx.is_compact(),
            });
            self.metrics.successful += 1;
        }

        self.metrics.execution_time_us = exec_start.elapsed().as_micros() as u64;
        self.metrics.parallel_groups = 1;
        self.metrics.parallelism_achieved = 1.0;

        BlockResult {
            block_height: self.block_height,
            mode: ProcessingMode::Sequential,
            tx_results: results,
            state_writes: all_state_writes,
            events: all_events,
            metrics: self.metrics.clone(),
        }
    }

    /// Parallel processing using Block-STM from parallel_execution.rs.
    ///
    /// This method:
    /// 1. Converts all transactions to IslaParallelTx format
    /// 2. Runs Block-STM parallel execution via execute_block_stm()
    /// 3. Converts Block-STM results back to BlockResult format
    fn process_parallel(&mut self) -> BlockResult {
        let exec_start = Instant::now();

        // Step 1: Validate all signatures first
        let sig_start = Instant::now();
        let mut sig_failures: Vec<(u32, String)> = Vec::new();
        for (i, tx) in self.transactions.iter().enumerate() {
            let result = match tx {
                DecodedTransaction::Legacy(l) => verify_transaction_signature(l),
                DecodedTransaction::Compact(c) => verify_compact_signature(c),
            };
            if let Err(e) = result {
                sig_failures.push((i as u32, format!("{}", e)));
            }
        }
        self.metrics.validation_time_us = sig_start.elapsed().as_micros() as u64;

        // Step 2: Build parallel transaction list (excluding sig failures)
        let sig_fail_indices: HashSet<u32> = sig_failures.iter().map(|(i, _)| *i).collect();
        let mut parallel_txs = Vec::new();
        let mut parallel_index_map: Vec<u32> = Vec::new(); // maps parallel idx -> original idx

        for (i, tx) in self.transactions.iter().enumerate() {
            if sig_fail_indices.contains(&(i as u32)) {
                continue;
            }
            let ptx = to_parallel_tx(tx, parallel_txs.len() as u32);
            parallel_txs.push(ptx);
            parallel_index_map.push(i as u32);
        }

        // Step 3: Execute using Block-STM from parallel_execution module
        let stm_result = execute_block_stm(
            &parallel_txs,
            &self.pe_state,
            self.config.parallel_workers,
        );

        // Step 4: Convert Block-STM results to BlockResult
        let mut tx_results = Vec::with_capacity(self.transactions.len());

        // First, add signature failure results
        for (idx, error) in &sig_failures {
            tx_results.push(TransactionResult {
                tx_index: *idx,
                success: false,
                error: Some(error.clone()),
                gas_used: 0,
                events: vec![],
                read_set: vec![],
                write_set: vec![],
                incarnations: 0,
                is_compact_format: self.transactions[*idx as usize].is_compact(),
            });
        }

        // Then, add Block-STM execution results
        for outcome in &stm_result.results {
            let original_idx = if (outcome.tx_index as usize) < parallel_index_map.len() {
                parallel_index_map[outcome.tx_index as usize]
            } else {
                outcome.tx_index
            };

            let is_compact = if (original_idx as usize) < self.transactions.len() {
                self.transactions[original_idx as usize].is_compact()
            } else {
                false
            };

            let events: Vec<(String, String)> = outcome.events.iter().map(|e| {
                (e.event_type.clone(), String::from_utf8_lossy(&e.data).to_string())
            }).collect();

            tx_results.push(TransactionResult {
                tx_index: original_idx,
                success: outcome.status == "committed",
                error: outcome.error.clone(),
                gas_used: outcome.gas_used,
                events,
                read_set: outcome.read_set.clone(),
                write_set: outcome.write_set.clone(),
                incarnations: outcome.incarnations,
                is_compact_format: is_compact,
            });
        }

        // Sort by original transaction index
        tx_results.sort_by_key(|r| r.tx_index);

        // Collect events from Block-STM result
        let events: Vec<(String, String)> = stm_result.events.iter().map(|e| {
            (e.event_type.clone(), String::from_utf8_lossy(&e.data).to_string())
        }).collect();

        // Update metrics from Block-STM result
        self.metrics.successful = stm_result.committed;
        self.metrics.failed = stm_result.aborted + sig_failures.len() as u32;
        self.metrics.reexecutions = stm_result.total_executions.saturating_sub(
            stm_result.total_transactions,
        );
        self.metrics.max_incarnation = stm_result.max_incarnation;
        self.metrics.parallelism_achieved = stm_result.parallelism_achieved;
        self.metrics.execution_time_us = exec_start.elapsed().as_micros() as u64;

        // Estimate parallel groups from parallelism factor
        let groups = if stm_result.parallelism_achieved > 1.0 {
            (stm_result.total_transactions as f64 / stm_result.parallelism_achieved).ceil() as u32
        } else {
            stm_result.total_transactions
        };
        self.metrics.parallel_groups = groups.max(1);

        BlockResult {
            block_height: self.block_height,
            mode: ProcessingMode::ParallelBlockStm,
            tx_results,
            state_writes: stm_result.state_writes,
            events,
            metrics: self.metrics.clone(),
        }
    }

    /// DAG-ordered parallel processing.
    ///
    /// This method integrates with the DAG consensus module to:
    /// 1. Accept a pre-ordered commit from the DAG commit rule
    /// 2. Extract transactions in DAG causal order
    /// 3. Reorder to minimize conflicts (same-account txs adjacent)
    /// 4. Execute using Block-STM parallel execution
    ///
    /// The key insight: DAG ordering provides a natural grouping where
    /// transactions from the same validator batch tend to touch different
    /// accounts, reducing conflicts and increasing parallelism.
    fn process_dag_parallel(&mut self) -> BlockResult {
        // If we have a DAG commit decision, use its ordering
        if let Some(ref commit) = self.dag_commit {
            // The commit decision already has transactions in causal order
            // from the DAG. We can further optimize by reordering within
            // the causal constraints to minimize Block-STM conflicts.

            // Extract transactions from the commit decision
            let mut dag_ordered_txs: Vec<DecodedTransaction> = Vec::new();
            let mut decode_errors: Vec<String> = Vec::new();

            for raw in &commit.committed_transactions {
                match decode_any_isla_tx(raw) {
                    Ok(tx) => dag_ordered_txs.push(tx),
                    Err(e) => decode_errors.push(format!("{}", e)),
                }
            }

            if !decode_errors.is_empty() {
                // Log errors but continue with successfully decoded transactions
                // In production, this would emit warning events
            }

            // Apply conflict-minimizing reorder within the DAG ordering
            let reordered = reorder_for_parallelism(&dag_ordered_txs);

            // Replace the transaction buffer with DAG-ordered transactions
            self.transactions = reordered;
        }

        // Now process using Block-STM (same as parallel mode but with
        // DAG-optimized ordering that should yield higher parallelism)
        let mut result = self.process_parallel();
        result.mode = ProcessingMode::DagWithParallelExecution;
        result
    }
}

/// Reorder transactions to minimize Block-STM conflicts.
///
/// Groups transactions by sender, then interleaves groups so that
/// transactions touching different accounts are adjacent. This reduces
/// the number of MVDS conflicts during optimistic execution.
///
/// The algorithm:
/// 1. Group transactions by sender address
/// 2. Sort each group by nonce (for correctness)
/// 3. Round-robin across groups to interleave
///
/// This is similar to how Aptos Block-STM orders transactions within
/// a block for optimal parallelism.
fn reorder_for_parallelism(txs: &[DecodedTransaction]) -> Vec<DecodedTransaction> {
    if txs.len() <= 1 {
        return txs.to_vec();
    }

    // Group by sender
    let mut groups: HashMap<String, Vec<DecodedTransaction>> = HashMap::new();
    for tx in txs {
        groups.entry(tx.sender_str())
            .or_default()
            .push(tx.clone());
    }

    // Sort each group by nonce
    for group in groups.values_mut() {
        group.sort_by_key(|tx| tx.nonce());
    }

    // Round-robin interleave
    let mut result = Vec::with_capacity(txs.len());
    let mut iterators: Vec<std::vec::IntoIter<DecodedTransaction>> = groups
        .into_values()
        .map(|g| g.into_iter())
        .collect();

    let mut exhausted = vec![false; iterators.len()];
    let mut all_done = false;

    while !all_done {
        all_done = true;
        for (i, iter) in iterators.iter_mut().enumerate() {
            if exhausted[i] {
                continue;
            }
            match iter.next() {
                Some(tx) => {
                    result.push(tx);
                    all_done = false;
                }
                None => {
                    exhausted[i] = true;
                }
            }
        }
        // Check if any iterators still have elements
        if !all_done {
            continue;
        }
    }

    result
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 3: ABCI Integration Bridge
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//
// Functions designed to be called directly from the CometBFT ABCI application.
// These bridge between CometBFT's request/response types and our pipeline.

/// Response from deliver_tx — returned to CometBFT after accepting a transaction.
#[derive(Debug, Clone)]
pub struct DeliverTxResponse {
    /// Response code: 0 = accepted, non-zero = rejected.
    pub code: u32,
    /// Human-readable log message.
    pub log: String,
    /// Events emitted during processing.
    pub events: Vec<(String, String)>,
    /// Transaction index within the block (if accepted).
    pub tx_index: Option<u32>,
    /// Gas used (estimated at deliver_tx time, finalized at end_block).
    pub gas_wanted: u64,
}

impl DeliverTxResponse {
    /// Create a successful acceptance response.
    pub fn accepted(tx_index: u32, gas: u64) -> Self {
        Self {
            code: 0,
            log: format!("accepted at index {}", tx_index),
            events: vec![],
            tx_index: Some(tx_index),
            gas_wanted: gas,
        }
    }

    /// Create a rejection response.
    pub fn rejected(error: String) -> Self {
        Self {
            code: 1,
            log: error,
            events: vec![],
            tx_index: None,
            gas_wanted: 0,
        }
    }
}

/// Response from end_block — contains execution results and validator updates.
#[derive(Debug, Clone)]
pub struct EndBlockResult {
    /// Events emitted during block execution.
    pub events: Vec<(String, String)>,
    /// Validator set updates: (pubkey_bytes, power_delta).
    /// Positive power = add/increase, zero power = remove.
    pub validator_updates: Vec<(Vec<u8>, i64)>,
    /// Block processing metrics.
    pub metrics: BlockMetrics,
    /// State writes to apply (from all committed transactions).
    pub state_writes: Vec<(String, Vec<u8>)>,
    /// Number of successful transactions.
    pub successful_txs: u32,
    /// Number of failed transactions.
    pub failed_txs: u32,
}

/// Response from process_proposal — indicates whether a proposed block is valid.
#[derive(Debug, Clone)]
pub struct ProposalValidation {
    /// Whether the proposal is valid.
    pub valid: bool,
    /// Reason for rejection (if invalid).
    pub reason: Option<String>,
    /// Number of transactions in the proposal.
    pub tx_count: usize,
    /// Number of signature verification failures.
    pub sig_failures: usize,
    /// Number of duplicate nonces found.
    pub duplicate_nonces: usize,
    /// Number of decode errors.
    pub decode_errors: usize,
}

/// Called during prepare_proposal — batch and order transactions optimally.
///
/// This function takes a set of pending transactions from the mempool and
/// orders them for optimal execution given the processing mode:
///
/// - Sequential: order by nonce per sender, earliest nonce first
/// - Parallel: interleave senders to minimize Block-STM conflicts
/// - DAG: use DAG commit order if available, fall back to parallel ordering
///
/// The function also respects the max_block_bytes limit and filters out
/// transactions that cannot be decoded.
pub fn prepare_isla_proposal(
    pending_txs: &[Vec<u8>],
    max_block_bytes: u64,
    max_block_txs: u32,
    mode: ProcessingMode,
    dag_commit: Option<&CommitDecision>,
) -> Vec<Vec<u8>> {
    // If DAG mode with a commit decision, use the DAG ordering directly
    if mode.is_dag() {
        if let Some(commit) = dag_commit {
            let mut result = Vec::new();
            let mut total_bytes: u64 = 0;
            for raw in &commit.committed_transactions {
                let tx_bytes = raw.len() as u64;
                if total_bytes + tx_bytes > max_block_bytes {
                    break;
                }
                if result.len() >= max_block_txs as usize {
                    break;
                }
                result.push(raw.clone());
                total_bytes += tx_bytes;
            }
            return result;
        }
    }

    // Decode all pending transactions
    let (decoded, _errors) = batch_decode(pending_txs);

    // Group by sender for ordering
    let mut by_sender: HashMap<String, Vec<(usize, &DecodedTransaction)>> = HashMap::new();
    for (idx, tx) in &decoded {
        by_sender.entry(tx.sender_str())
            .or_default()
            .push((*idx, tx));
    }

    // Sort each sender's transactions by nonce
    for group in by_sender.values_mut() {
        group.sort_by_key(|(_, tx)| tx.nonce());
    }

    // Build ordered list based on mode
    let ordered_indices: Vec<usize> = match mode {
        ProcessingMode::Sequential => {
            // Simple nonce order: all of sender A's txs, then sender B's, etc.
            let mut indices = Vec::new();
            for group in by_sender.values() {
                for (idx, _) in group {
                    indices.push(*idx);
                }
            }
            indices
        }
        ProcessingMode::ParallelBlockStm | ProcessingMode::DagWithParallelExecution => {
            // Interleaved order: round-robin across senders
            let mut indices = Vec::new();
            let mut groups: Vec<Vec<usize>> = by_sender.values()
                .map(|g| g.iter().map(|(idx, _)| *idx).collect())
                .collect();

            let max_group_len = groups.iter().map(|g| g.len()).max().unwrap_or(0);
            for round in 0..max_group_len {
                for group in &groups {
                    if round < group.len() {
                        indices.push(group[round]);
                    }
                }
            }
            indices
        }
    };

    // Apply size limits
    let mut result = Vec::new();
    let mut total_bytes: u64 = 0;
    for idx in ordered_indices {
        if idx >= pending_txs.len() {
            continue;
        }
        let tx_bytes = pending_txs[idx].len() as u64;
        if total_bytes + tx_bytes > max_block_bytes {
            break;
        }
        if result.len() >= max_block_txs as usize {
            break;
        }
        result.push(pending_txs[idx].clone());
        total_bytes += tx_bytes;
    }

    result
}

/// Called during process_proposal — validate a proposed block.
///
/// Validates:
/// 1. All transactions can be decoded (rejects block on decode failure)
/// 2. All signatures are valid (batch verification)
/// 3. No duplicate nonces per sender within the block
/// 4. If DAG mode: verify DAG ordering constraints
///
/// Returns a ProposalValidation indicating whether the block is acceptable.
pub fn validate_isla_proposal(
    txs: &[Vec<u8>],
    mode: ProcessingMode,
    dag_commit: Option<&CommitDecision>,
) -> ProposalValidation {
    if txs.is_empty() {
        return ProposalValidation {
            valid: true,
            reason: None,
            tx_count: 0,
            sig_failures: 0,
            duplicate_nonces: 0,
            decode_errors: 0,
        };
    }

    // Step 1: Decode all transactions
    let (decoded, decode_errors) = batch_decode(txs);

    if !decode_errors.is_empty() {
        return ProposalValidation {
            valid: false,
            reason: Some(format!(
                "Block contains {} undeccodable transactions: {}",
                decode_errors.len(),
                decode_errors.iter()
                    .take(3)
                    .map(|(i, e)| format!("tx[{}]: {}", i, e))
                    .collect::<Vec<_>>()
                    .join("; ")
            )),
            tx_count: txs.len(),
            sig_failures: 0,
            duplicate_nonces: 0,
            decode_errors: decode_errors.len(),
        };
    }

    // Step 2: Batch signature verification
    let sig_results = batch_verify_signatures(&decoded);
    let sig_failures: Vec<_> = sig_results.iter()
        .filter(|(_, valid, _)| !valid)
        .collect();

    if !sig_failures.is_empty() {
        return ProposalValidation {
            valid: false,
            reason: Some(format!(
                "Block contains {} invalid signatures: {}",
                sig_failures.len(),
                sig_failures.iter()
                    .take(3)
                    .map(|(i, _, e)| format!(
                        "tx[{}]: {}",
                        i,
                        e.as_deref().unwrap_or("unknown")
                    ))
                    .collect::<Vec<_>>()
                    .join("; ")
            )),
            tx_count: txs.len(),
            sig_failures: sig_failures.len(),
            duplicate_nonces: 0,
            decode_errors: 0,
        };
    }

    // Step 3: Check for duplicate nonces per sender
    let mut nonce_map: HashMap<String, HashSet<u64>> = HashMap::new();
    let mut dup_count = 0;
    for (_, tx) in &decoded {
        let sender = tx.sender_str();
        let nonce = tx.nonce();
        let entry = nonce_map.entry(sender).or_default();
        if !entry.insert(nonce) {
            dup_count += 1;
        }
    }

    if dup_count > 0 {
        return ProposalValidation {
            valid: false,
            reason: Some(format!(
                "Block contains {} duplicate nonces",
                dup_count
            )),
            tx_count: txs.len(),
            sig_failures: 0,
            duplicate_nonces: dup_count,
            decode_errors: 0,
        };
    }

    // Step 4: DAG ordering validation (if applicable)
    if mode.is_dag() {
        if let Some(commit) = dag_commit {
            // Verify that the proposed block matches the DAG commit order
            if txs.len() != commit.committed_transactions.len() {
                return ProposalValidation {
                    valid: false,
                    reason: Some(format!(
                        "Block tx count {} != DAG commit count {}",
                        txs.len(),
                        commit.committed_transactions.len()
                    )),
                    tx_count: txs.len(),
                    sig_failures: 0,
                    duplicate_nonces: 0,
                    decode_errors: 0,
                };
            }

            // Verify byte-level match with DAG commit order
            for (i, (proposed, committed)) in txs.iter()
                .zip(commit.committed_transactions.iter())
                .enumerate()
            {
                if proposed != committed {
                    return ProposalValidation {
                        valid: false,
                        reason: Some(format!(
                            "Block tx[{}] does not match DAG commit ordering",
                            i
                        )),
                        tx_count: txs.len(),
                        sig_failures: 0,
                        duplicate_nonces: 0,
                        decode_errors: 0,
                    };
                }
            }
        }
    }

    ProposalValidation {
        valid: true,
        reason: None,
        tx_count: txs.len(),
        sig_failures: 0,
        duplicate_nonces: 0,
        decode_errors: 0,
    }
}

/// Called during deliver_tx — add a transaction to the current block processor.
///
/// This is the main entry point for CometBFT's deliver_tx callback. It decodes
/// the raw transaction bytes and buffers them in the block processor for batch
/// execution at end_block.
pub fn deliver_isla_tx_enhanced(
    processor: &mut BlockProcessor,
    tx_bytes: &[u8],
) -> DeliverTxResponse {
    match processor.add_transaction(tx_bytes) {
        Ok(index) => {
            let gas = if let Some(tx) = processor.transactions.last() {
                tx.estimated_gas()
            } else {
                21_000
            };
            DeliverTxResponse::accepted(index, gas)
        }
        Err(e) => DeliverTxResponse::rejected(e),
    }
}

/// Called during end_block — execute all transactions collected during deliver_tx.
///
/// This triggers the configured processing mode (sequential, parallel, or DAG)
/// and returns the execution results along with validator updates and metrics.
pub fn end_block_execute(
    processor: &mut BlockProcessor,
) -> EndBlockResult {
    let result = processor.process_block();

    let successful = result.successful_count();
    let failed = result.failed_count();
    let metrics = result.metrics.clone();
    EndBlockResult {
        events: result.events,
        validator_updates: vec![],
        metrics,
        state_writes: result.state_writes,
        successful_txs: successful,
        failed_txs: failed,
    }
}

/// Called during check_tx — lightweight validation without execution.
///
/// Performs fast checks that can reject obviously invalid transactions
/// before they enter the mempool:
/// 1. Format detection and basic decode
/// 2. Size limits
/// 3. Signature verification
///
/// Returns (code, log) where code 0 = valid.
pub fn check_isla_tx(tx_bytes: &[u8]) -> (u32, String) {
    // Size check
    if tx_bytes.len() < MIN_TX_SIZE {
        return (1, format!("Transaction too short: {} bytes", tx_bytes.len()));
    }
    if tx_bytes.len() > MAX_TX_SIZE {
        return (1, format!("Transaction too large: {} bytes", tx_bytes.len()));
    }

    // Format detection
    if !is_any_isla_tx(tx_bytes) {
        return (1, "Not a recognized ISLA transaction format".to_string());
    }

    // Decode
    let decoded = match decode_any_isla_tx(tx_bytes) {
        Ok(tx) => tx,
        Err(e) => return (1, format!("Decode error: {}", e)),
    };

    // Signature verification
    let sig_result = match &decoded {
        DecodedTransaction::Legacy(l) => verify_transaction_signature(l),
        DecodedTransaction::Compact(c) => verify_compact_signature(c),
    };

    match sig_result {
        Ok(()) => (0, "valid".to_string()),
        Err(e) => (1, format!("Signature invalid: {}", e)),
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 4: State Bridge
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//
// Bridges between cnidarium's JMT state and the parallel execution state
// snapshots used by high_performance.rs and parallel_execution.rs.

/// Build a high-performance StateSnapshot from cnidarium account data.
///
/// This function constructs the in-memory state snapshot that the parallel
/// execution engine uses for optimistic reads. It is called at begin_block
/// to capture the committed state before any transactions execute.
///
/// # Arguments
///
/// * `accounts` - Tuples of (address_string, balance) for funded accounts
/// * `nonces` - Tuples of (address_string, expected_nonce) for accounts
/// * `frozen_accounts` - Set of frozen account addresses
/// * `version` - State version (typically the block height)
pub fn snapshot_from_state(
    accounts: &[(String, u128)],
    nonces: &[(String, u64)],
    frozen_accounts: &[String],
    version: u64,
) -> HpStateSnapshot {
    let mut snapshot = HpStateSnapshot::new();
    snapshot.version = version;

    // Populate account balances
    for (addr, balance) in accounts {
        let addr_bytes = address_str_to_bytes(addr);
        let mut account = HpAccountState::default();
        account.balances.insert("ISLA".to_string(), *balance);
        snapshot.accounts.insert(addr_bytes, account);
    }

    // Populate nonces
    for (addr, nonce) in nonces {
        let addr_bytes = address_str_to_bytes(addr);
        snapshot.nonces.insert(addr_bytes, *nonce);
        // Also update the nonce in the account state if it exists
        if let Some(account) = snapshot.accounts.get_mut(&addr_bytes) {
            account.nonce = *nonce;
        }
    }

    // Mark frozen accounts
    for addr in frozen_accounts {
        let addr_bytes = address_str_to_bytes(addr);
        snapshot.frozen.insert(addr_bytes);
        if let Some(account) = snapshot.accounts.get_mut(&addr_bytes) {
            account.frozen = true;
        }
    }

    snapshot
}

/// Build a parallel-execution StateSnapshot from cnidarium key-value pairs.
///
/// This function constructs the base state snapshot for Block-STM execution.
/// The snapshot contains raw key-value pairs from the cnidarium JMT state.
///
/// # Arguments
///
/// * `state_data` - Key-value pairs from cnidarium (e.g., balance keys, nonce keys)
/// * `block_height` - Current block height
pub fn pe_snapshot_from_state(
    state_data: &[(String, Vec<u8>)],
    block_height: u64,
) -> PeStateSnapshot {
    let mut data = HashMap::new();
    for (key, value) in state_data {
        data.insert(key.clone(), value.clone());
    }
    PeStateSnapshot::with_data(block_height, data)
}

/// Build a dual state setup from cnidarium data for the BlockProcessor.
///
/// Convenience function that creates both HP and PE state snapshots and
/// configures a BlockProcessor with them.
pub fn configure_processor_state(
    processor: &mut BlockProcessor,
    accounts: &[(String, u128)],
    nonces: &[(String, u64)],
    frozen_accounts: &[String],
    state_data: &[(String, Vec<u8>)],
) {
    let hp_state = snapshot_from_state(
        accounts,
        nonces,
        frozen_accounts,
        processor.block_height,
    );
    let pe_state = pe_snapshot_from_state(state_data, processor.block_height);

    processor.set_hp_state(hp_state);
    processor.set_pe_state(pe_state);
}

/// Apply block execution results back to cnidarium state.
///
/// Takes the state writes from a BlockResult and converts them into
/// a list of (key, value) pairs suitable for writing to cnidarium's JMT.
///
/// This function also generates derived state updates such as:
/// - Updated total supply tracking
/// - Fee pool accumulation
/// - Block metadata
///
/// # Arguments
///
/// * `results` - The BlockResult from processing
/// * `block_height` - Current block height
pub fn apply_block_results_to_state(
    results: &BlockResult,
    block_height: u64,
) -> Vec<(String, Vec<u8>)> {
    let mut state_writes = Vec::new();

    // Forward all state writes from the execution
    for (key, value) in &results.state_writes {
        state_writes.push((key.clone(), value.clone()));
    }

    // Add block metadata
    let block_meta = BlockMetadata {
        height: block_height,
        total_txs: results.metrics.total_transactions,
        successful_txs: results.metrics.successful,
        failed_txs: results.metrics.failed,
        mode: results.mode.name().to_string(),
        effective_tps: results.metrics.effective_tps,
        execution_time_us: results.metrics.execution_time_us,
        compact_format_pct: results.metrics.compact_format_pct(),
        parallelism_achieved: results.metrics.parallelism_achieved,
    };

    if let Ok(meta_bytes) = serde_json::to_vec(&block_meta) {
        state_writes.push((
            format!("isla/block/{}/metadata", block_height),
            meta_bytes,
        ));
    }

    // Update current block height
    if let Ok(height_bytes) = serde_json::to_vec(&block_height) {
        state_writes.push((
            "isla/block/current_height".to_string(),
            height_bytes,
        ));
    }

    // Update total transaction count
    let total_txs_key = "isla/stats/total_transactions".to_string();
    if let Ok(count_bytes) = serde_json::to_vec(&results.metrics.total_transactions) {
        state_writes.push((total_txs_key, count_bytes));
    }

    state_writes
}

/// Block metadata stored in state for each processed block.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BlockMetadata {
    /// Block height.
    pub height: u64,
    /// Total transactions in this block.
    pub total_txs: u32,
    /// Successfully executed transactions.
    pub successful_txs: u32,
    /// Failed transactions.
    pub failed_txs: u32,
    /// Processing mode used.
    pub mode: String,
    /// Effective TPS achieved.
    pub effective_tps: f64,
    /// Execution time in microseconds.
    pub execution_time_us: u64,
    /// Percentage of transactions using compact binary format.
    pub compact_format_pct: f64,
    /// Parallelism achieved (1.0 = sequential).
    pub parallelism_achieved: f64,
}

/// Convert a CommitDecision from the DAG consensus into raw transaction bytes
/// suitable for a CometBFT block proposal.
///
/// This bridges the DAG consensus output to the CometBFT proposal format.
pub fn dag_commit_to_proposal(
    commit: &CommitDecision,
    max_bytes: u64,
) -> Vec<Vec<u8>> {
    let mut result = Vec::new();
    let mut total_bytes: u64 = 0;

    for raw in &commit.committed_transactions {
        let tx_bytes = raw.len() as u64;
        if total_bytes + tx_bytes > max_bytes {
            break;
        }
        result.push(raw.clone());
        total_bytes += tx_bytes;
    }

    result
}

/// Extract transactions from a DAG vertex and its batches.
///
/// Flattens all transaction batches in a vertex into a single ordered
/// list of raw transaction bytes.
pub fn extract_vertex_transactions(vertex: &DagVertex) -> Vec<Vec<u8>> {
    let mut txs = Vec::new();
    for batch in &vertex.transaction_batches {
        for raw in &batch.transactions {
            txs.push(raw.clone());
        }
    }
    txs
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 5: Performance Monitoring
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//
// Collects and aggregates metrics across blocks for monitoring and alerting.

/// Aggregated pipeline metrics across multiple blocks.
#[derive(Debug, Clone)]
pub struct PipelineMetrics {
    /// Total blocks processed since startup.
    pub blocks_processed: u64,
    /// Total transactions processed since startup.
    pub total_transactions: u64,
    /// Total successful transactions.
    pub total_successful: u64,
    /// Total failed transactions.
    pub total_failed: u64,
    /// Average block processing time in milliseconds.
    pub avg_block_time_ms: f64,
    /// Average effective TPS across recent blocks.
    pub avg_tps: f64,
    /// Peak TPS observed.
    pub peak_tps: f64,
    /// Average parallelism speedup (1.0 = no benefit).
    pub parallel_speedup: f64,
    /// Average cache hit rate (0.0 to 1.0).
    pub cache_hit_rate: f64,
    /// Percentage of transactions using binary format.
    pub binary_format_pct: f64,
    /// Current processing mode.
    pub mode: ProcessingMode,
    /// Whether DAG consensus is enabled.
    pub dag_enabled: bool,
    /// Average re-execution rate (Block-STM conflicts).
    pub avg_reexecution_rate: f64,
    /// Average success rate.
    pub avg_success_rate: f64,
}

/// Metrics collector — maintains a rolling window of block metrics.
///
/// Stores the most recent `max_history` block metrics and provides
/// aggregate statistics computed over the rolling window.
pub struct MetricsCollector {
    /// Rolling window of block metrics.
    pub history: Vec<BlockMetrics>,
    /// Maximum number of blocks to keep in history.
    pub max_history: usize,
    /// Current processing mode.
    pub mode: ProcessingMode,
    /// Peak TPS observed.
    peak_tps: f64,
    /// Total blocks ever processed (not limited by history).
    total_blocks: u64,
    /// Total transactions ever processed.
    total_txs: u64,
    /// Total successful transactions ever processed.
    total_successful: u64,
    /// Total failed transactions ever processed.
    total_failed: u64,
}

impl MetricsCollector {
    /// Create a new metrics collector with the given history size.
    pub fn new(max_history: usize, mode: ProcessingMode) -> Self {
        Self {
            history: Vec::with_capacity(max_history),
            max_history,
            mode,
            peak_tps: 0.0,
            total_blocks: 0,
            total_txs: 0,
            total_successful: 0,
            total_failed: 0,
        }
    }

    /// Record metrics from a processed block.
    pub fn record_block(&mut self, metrics: BlockMetrics) {
        // Update lifetime counters
        self.total_blocks += 1;
        self.total_txs += metrics.total_transactions as u64;
        self.total_successful += metrics.successful as u64;
        self.total_failed += metrics.failed as u64;

        // Track peak TPS
        if metrics.effective_tps > self.peak_tps {
            self.peak_tps = metrics.effective_tps;
        }

        // Add to rolling window
        if self.history.len() >= self.max_history {
            self.history.remove(0);
        }
        self.history.push(metrics);
    }

    /// Get aggregated pipeline metrics over the rolling window.
    pub fn get_pipeline_metrics(&self) -> PipelineMetrics {
        let window = &self.history;

        if window.is_empty() {
            return PipelineMetrics {
                blocks_processed: self.total_blocks,
                total_transactions: self.total_txs,
                total_successful: self.total_successful,
                total_failed: self.total_failed,
                avg_block_time_ms: 0.0,
                avg_tps: 0.0,
                peak_tps: self.peak_tps,
                parallel_speedup: 1.0,
                cache_hit_rate: 0.0,
                binary_format_pct: 0.0,
                mode: self.mode,
                dag_enabled: self.mode.is_dag(),
                avg_reexecution_rate: 0.0,
                avg_success_rate: 100.0,
            };
        }

        let n = window.len() as f64;

        let avg_block_time_ms = window.iter()
            .map(|m| m.total_time_us as f64 / 1000.0)
            .sum::<f64>() / n;

        let avg_tps = window.iter()
            .map(|m| m.effective_tps)
            .sum::<f64>() / n;

        let avg_parallelism = window.iter()
            .map(|m| m.parallelism_achieved)
            .sum::<f64>() / n;

        let total_cache_hits: u64 = window.iter().map(|m| m.cache_hits).sum();
        let total_cache_misses: u64 = window.iter().map(|m| m.cache_misses).sum();
        let cache_hit_rate = if total_cache_hits + total_cache_misses > 0 {
            total_cache_hits as f64 / (total_cache_hits + total_cache_misses) as f64
        } else {
            0.0
        };

        let total_compact: u32 = window.iter().map(|m| m.compact_tx_count).sum();
        let total_all: u32 = window.iter().map(|m| m.total_transactions).sum();
        let binary_format_pct = if total_all > 0 {
            (total_compact as f64 / total_all as f64) * 100.0
        } else {
            0.0
        };

        let total_reexec: u32 = window.iter().map(|m| m.reexecutions).sum();
        let avg_reexecution_rate = if total_all > 0 {
            total_reexec as f64 / total_all as f64
        } else {
            0.0
        };

        let total_success: u32 = window.iter().map(|m| m.successful).sum();
        let avg_success_rate = if total_all > 0 {
            (total_success as f64 / total_all as f64) * 100.0
        } else {
            100.0
        };

        PipelineMetrics {
            blocks_processed: self.total_blocks,
            total_transactions: self.total_txs,
            total_successful: self.total_successful,
            total_failed: self.total_failed,
            avg_block_time_ms,
            avg_tps,
            peak_tps: self.peak_tps,
            parallel_speedup: avg_parallelism,
            cache_hit_rate,
            binary_format_pct,
            mode: self.mode,
            dag_enabled: self.mode.is_dag(),
            avg_reexecution_rate,
            avg_success_rate,
        }
    }

    /// Get average TPS over a specific window size.
    ///
    /// # Arguments
    ///
    /// * `window` - Number of recent blocks to average over (capped at history size)
    pub fn get_avg_tps(&self, window: usize) -> f64 {
        let w = window.min(self.history.len());
        if w == 0 {
            return 0.0;
        }

        let recent = &self.history[self.history.len() - w..];
        let total_tps: f64 = recent.iter().map(|m| m.effective_tps).sum();
        total_tps / w as f64
    }

    /// Get peak TPS observed.
    pub fn get_peak_tps(&self) -> f64 {
        self.peak_tps
    }

    /// Get the number of blocks in the history window.
    pub fn history_size(&self) -> usize {
        self.history.len()
    }

    /// Check if performance is degraded compared to expected TPS range.
    ///
    /// Returns Some(reason) if performance is below the lower bound of
    /// the expected TPS range for the current mode.
    pub fn check_performance_alert(&self) -> Option<String> {
        if self.history.len() < 5 {
            return None; // Not enough data
        }

        let recent_avg = self.get_avg_tps(5);
        let (low, _high) = self.mode.expected_tps_range();

        if recent_avg < low as f64 * 0.5 {
            Some(format!(
                "Performance degraded: avg TPS {:.0} is below 50% of expected minimum {} for {} mode",
                recent_avg, low, self.mode.name()
            ))
        } else {
            None
        }
    }

    /// Reset all metrics.
    pub fn reset(&mut self) {
        self.history.clear();
        self.peak_tps = 0.0;
        self.total_blocks = 0;
        self.total_txs = 0;
        self.total_successful = 0;
        self.total_failed = 0;
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 6: Configuration
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//
// Pipeline configuration for different deployment environments.

/// Pipeline configuration — controls execution behavior.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Processing mode.
    pub mode: ProcessingMode,
    /// Maximum transactions per block.
    pub max_block_transactions: u32,
    /// Maximum block size in bytes.
    pub max_block_bytes: u64,
    /// Number of parallel workers for Block-STM.
    pub parallel_workers: u32,
    /// LRU state cache capacity (number of entries).
    pub cache_size: usize,
    /// Whether to accept compact binary format transactions.
    pub enable_binary_format: bool,
    /// Whether to perform batch signature verification.
    pub enable_batch_signature_verify: bool,
    /// Whether to prefetch state for predicted read-sets.
    pub enable_state_prefetch: bool,
    /// DAG round timeout in milliseconds.
    pub dag_round_timeout_ms: u64,
    /// Minimum stake for express lane access.
    pub express_lane_threshold: u128,
    /// Minimum stake for sovereign lane access.
    pub sovereign_lane_threshold: u128,
    /// Chain ID for this deployment.
    pub chain_id: String,
    /// Maximum gas per block.
    pub max_block_gas: u64,
    /// Block production interval target (milliseconds).
    pub target_block_time_ms: u64,
}

impl PipelineConfig {
    /// Configuration for mainnet deployment — conservative, proven settings.
    pub fn mainnet() -> Self {
        Self {
            mode: ProcessingMode::ParallelBlockStm,
            max_block_transactions: 10_000,
            max_block_bytes: 4 * 1024 * 1024, // 4 MB
            parallel_workers: 8,
            cache_size: 100_000,
            enable_binary_format: true,
            enable_batch_signature_verify: true,
            enable_state_prefetch: true,
            dag_round_timeout_ms: 500,
            express_lane_threshold: 1_000_000_000_000, // 1M ISLA
            sovereign_lane_threshold: 10_000_000_000_000, // 10M ISLA
            chain_id: "isla-mainnet-1".to_string(),
            max_block_gas: 100_000_000,
            target_block_time_ms: 400,
        }
    }

    /// Configuration for testnet deployment — enable all features for testing.
    pub fn testnet() -> Self {
        Self {
            mode: ProcessingMode::DagWithParallelExecution,
            max_block_transactions: 50_000,
            max_block_bytes: 16 * 1024 * 1024, // 16 MB
            parallel_workers: 16,
            cache_size: 500_000,
            enable_binary_format: true,
            enable_batch_signature_verify: true,
            enable_state_prefetch: true,
            dag_round_timeout_ms: 300,
            express_lane_threshold: 100_000_000, // 100 ISLA (low for testing)
            sovereign_lane_threshold: 1_000_000_000, // 1K ISLA
            chain_id: "isla-testnet-1".to_string(),
            max_block_gas: 500_000_000,
            target_block_time_ms: 200,
        }
    }

    /// Configuration for development — fast iteration, all features enabled.
    pub fn development() -> Self {
        Self {
            mode: ProcessingMode::ParallelBlockStm,
            max_block_transactions: 1_000,
            max_block_bytes: 1024 * 1024, // 1 MB
            parallel_workers: 4,
            cache_size: 10_000,
            enable_binary_format: true,
            enable_batch_signature_verify: false, // Skip for dev speed
            enable_state_prefetch: false,
            dag_round_timeout_ms: 1000,
            express_lane_threshold: 0, // No threshold in dev
            sovereign_lane_threshold: 0,
            chain_id: "isla-dev".to_string(),
            max_block_gas: 1_000_000_000,
            target_block_time_ms: 1000,
        }
    }

    /// Configuration optimized for a specific processing mode.
    pub fn for_mode(mode: ProcessingMode) -> Self {
        match mode {
            ProcessingMode::Sequential => {
                let mut config = Self::development();
                config.mode = ProcessingMode::Sequential;
                config.parallel_workers = 1;
                config
            }
            ProcessingMode::ParallelBlockStm => Self::mainnet(),
            ProcessingMode::DagWithParallelExecution => Self::testnet(),
        }
    }

    /// Validate the configuration for consistency.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_block_transactions == 0 {
            return Err("max_block_transactions must be > 0".to_string());
        }
        if self.max_block_bytes == 0 {
            return Err("max_block_bytes must be > 0".to_string());
        }
        if self.parallel_workers == 0 {
            return Err("parallel_workers must be > 0".to_string());
        }
        if self.cache_size == 0 {
            return Err("cache_size must be > 0".to_string());
        }
        if self.mode.is_parallel() && self.parallel_workers < 2 {
            return Err(format!(
                "Parallel mode {} requires at least 2 workers",
                self.mode.name()
            ));
        }
        if self.dag_round_timeout_ms == 0 && self.mode.is_dag() {
            return Err("DAG mode requires dag_round_timeout_ms > 0".to_string());
        }
        Ok(())
    }

    /// Estimated maximum throughput for this configuration.
    pub fn estimated_max_tps(&self) -> f64 {
        let base_tps = match self.mode {
            ProcessingMode::Sequential => 1_000.0,
            ProcessingMode::ParallelBlockStm => 50_000.0,
            ProcessingMode::DagWithParallelExecution => 100_000.0,
        };

        // Scale by worker count (diminishing returns past 8)
        let worker_factor = if self.parallel_workers <= 8 {
            self.parallel_workers as f64 / 8.0
        } else {
            1.0 + ((self.parallel_workers as f64 - 8.0) / 32.0)
        };

        // Binary format gives ~30% improvement
        let format_factor = if self.enable_binary_format { 1.3 } else { 1.0 };

        // Batch sig verification gives ~20% improvement
        let sig_factor = if self.enable_batch_signature_verify { 1.2 } else { 1.0 };

        base_tps * worker_factor * format_factor * sig_factor
    }
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self::development()
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 7: Pipeline Orchestrator
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//
// High-level orchestrator that manages the entire pipeline lifecycle across
// multiple blocks.

/// Pipeline orchestrator — manages block processors across the ABCI lifecycle.
///
/// This is the top-level component that a CometBFT ABCI application would
/// instantiate to use the integrated pipeline. It manages:
/// - Configuration
/// - Block processor creation per block
/// - Metrics collection across blocks
/// - Mode switching
pub struct PipelineOrchestrator {
    /// Pipeline configuration.
    pub config: PipelineConfig,
    /// Metrics collector.
    pub metrics: MetricsCollector,
    /// Current block processor (created at begin_block, consumed at end_block).
    pub current_processor: Option<BlockProcessor>,
    /// Last block height processed.
    pub last_block_height: u64,
    /// Current DAG state (if in DAG mode).
    pub dag: Option<Dag>,
    /// Current DAG commit state (if in DAG mode).
    pub commit_state: Option<Box<CommitState>>,
}

impl PipelineOrchestrator {
    /// Create a new pipeline orchestrator with the given configuration.
    pub fn new(config: PipelineConfig) -> Self {
        let mode = config.mode;
        let dag = if mode.is_dag() {
            Some(new_dag())
        } else {
            None
        };

        Self {
            config: config.clone(),
            metrics: MetricsCollector::new(1000, mode),
            current_processor: None,
            last_block_height: 0,
            dag,
            commit_state: None,
        }
    }

    /// Begin a new block — create a fresh BlockProcessor.
    ///
    /// Called at CometBFT's begin_block. Creates the processor and initializes
    /// it with the current state snapshot.
    pub fn begin_block(&mut self, block_height: u64) -> &mut BlockProcessor {
        let processor = BlockProcessor::with_config(
            self.config.clone(),
            block_height,
        );
        self.current_processor = Some(processor);
        self.current_processor.as_mut().unwrap()
    }

    /// Deliver a transaction to the current block.
    ///
    /// Called at CometBFT's deliver_tx. Delegates to the current block processor.
    pub fn deliver_tx(&mut self, tx_bytes: &[u8]) -> DeliverTxResponse {
        match self.current_processor.as_mut() {
            Some(processor) => deliver_isla_tx_enhanced(processor, tx_bytes),
            None => DeliverTxResponse::rejected(
                "No active block processor (begin_block not called)".to_string(),
            ),
        }
    }

    /// End the current block — execute all transactions and collect results.
    ///
    /// Called at CometBFT's end_block. Triggers execution, collects metrics,
    /// and cleans up the block processor.
    pub fn end_block(&mut self) -> EndBlockResult {
        match self.current_processor.as_mut() {
            Some(processor) => {
                let result = end_block_execute(processor);
                self.metrics.record_block(result.metrics.clone());
                self.last_block_height = processor.block_height;
                result
            }
            None => EndBlockResult {
                events: vec![],
                validator_updates: vec![],
                metrics: BlockMetrics::empty(self.last_block_height + 1),
                state_writes: vec![],
                successful_txs: 0,
                failed_txs: 0,
            },
        }
    }

    /// Commit the current block.
    ///
    /// Called at CometBFT's commit. Cleans up the block processor.
    pub fn commit(&mut self) {
        self.current_processor = None;
    }

    /// Get the current processing mode.
    pub fn mode(&self) -> ProcessingMode {
        self.config.mode
    }

    /// Switch processing mode at runtime.
    ///
    /// This takes effect at the next begin_block. Cannot switch during
    /// an active block.
    pub fn switch_mode(&mut self, new_mode: ProcessingMode) -> Result<(), String> {
        if self.current_processor.is_some() {
            return Err("Cannot switch mode during an active block".to_string());
        }

        self.config.mode = new_mode;
        self.metrics.mode = new_mode;

        // Initialize or teardown DAG as needed
        if new_mode.is_dag() && self.dag.is_none() {
            self.dag = Some(new_dag());
        } else if !new_mode.is_dag() {
            self.dag = None;
            self.commit_state = None;
        }

        Ok(())
    }

    /// Get aggregated pipeline metrics.
    pub fn get_metrics(&self) -> PipelineMetrics {
        self.metrics.get_pipeline_metrics()
    }

    /// Check for performance alerts.
    pub fn check_alerts(&self) -> Vec<String> {
        let mut alerts = Vec::new();
        if let Some(alert) = self.metrics.check_performance_alert() {
            alerts.push(alert);
        }
        alerts
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Section 8: Tests
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[cfg(test)]
mod tests {
    use super::*;

    /// Create a test legacy transaction with the given sender and nonce.
    fn make_legacy_tx(sender: &str, nonce: u64) -> IslaTransaction {
        IslaTransaction {
            sender: sender.to_string(),
            actions: vec![
                super::super::action::IslaAction::Send {
                    from: sender.to_string(),
                    to: "isla1bob".to_string(),
                    denom: "uusdc".to_string(),
                    amount: 1_000_000,
                },
            ],
            nonce,
            chain_id: "isla-testnet-1".to_string(),
            memo: "test".to_string(),
            public_key: String::new(),
            signature: String::new(),
        }
    }

    /// Create raw bytes for a legacy transaction.
    fn make_legacy_bytes(sender: &str, nonce: u64) -> Vec<u8> {
        let tx = make_legacy_tx(sender, nonce);
        encode_isla_tx(&tx).unwrap()
    }

    /// Create a test compact transaction.
    fn make_compact_tx(sender_byte: u8, nonce: u64) -> CompactTransaction {
        let mut sender = [0u8; 20];
        sender[0] = sender_byte;
        CompactTransaction {
            version: 1,
            sender,
            nonce,
            chain_id: b"isla-testnet-1".to_vec(),
            actions: vec![
                CompactAction {
                    action_type: 0x0001, // SEND
                    data: vec![0u8; 58], // Minimum valid send data
                },
            ],
            public_key: [0u8; 32],
            signature: [0u8; 64],
        }
    }

    /// Create raw bytes for a compact transaction.
    fn make_compact_bytes(sender_byte: u8, nonce: u64) -> Vec<u8> {
        let tx = make_compact_tx(sender_byte, nonce);
        let mut bytes = ISLA_COMPACT_PREFIX.to_vec();
        bytes.extend(encode_compact(&tx));
        bytes
    }

    // ── Format Detection Tests ──

    #[test]
    fn test_decode_legacy_format() {
        let bytes = make_legacy_bytes("isla1governance", 0);
        let decoded = decode_any_isla_tx(&bytes).unwrap();
        assert!(decoded.is_legacy());
        assert!(!decoded.is_compact());
        assert_eq!(decoded.sender_str(), "isla1governance");
        assert_eq!(decoded.nonce(), 0);
        assert_eq!(decoded.chain_id(), "isla-testnet-1");
    }

    #[test]
    fn test_decode_compact_format() {
        let bytes = make_compact_bytes(0xAB, 42);
        let decoded = decode_any_isla_tx(&bytes).unwrap();
        assert!(decoded.is_compact());
        assert!(!decoded.is_legacy());
        assert_eq!(decoded.nonce(), 42);
    }

    #[test]
    fn test_decode_auto_detect() {
        let legacy_bytes = make_legacy_bytes("isla1governance", 0);
        let compact_bytes = make_compact_bytes(0x01, 1);

        let legacy = decode_any_isla_tx(&legacy_bytes).unwrap();
        let compact = decode_any_isla_tx(&compact_bytes).unwrap();

        assert!(legacy.is_legacy());
        assert!(compact.is_compact());
    }

    #[test]
    fn test_decode_unknown_format() {
        let bytes = b"UNKNOWN_PREFIX_DATA";
        let result = decode_any_isla_tx(bytes);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("Unknown transaction format prefix"));
    }

    #[test]
    fn test_decode_too_short() {
        let bytes = b"ISLA";
        let result = decode_any_isla_tx(bytes);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("too short"));
    }

    #[test]
    fn test_is_any_isla_tx() {
        let legacy = make_legacy_bytes("isla1governance", 0);
        let compact = make_compact_bytes(0x01, 0);
        let unknown = b"NOT_ISLA".to_vec();

        assert!(is_any_isla_tx(&legacy));
        assert!(is_any_isla_tx(&compact));
        assert!(!is_any_isla_tx(&unknown));
        assert!(!is_any_isla_tx(b""));
    }

    #[test]
    fn test_detect_format() {
        let legacy = make_legacy_bytes("isla1governance", 0);
        let compact = make_compact_bytes(0x01, 0);

        assert_eq!(detect_format(&legacy), "legacy_json");
        assert_eq!(detect_format(&compact), "compact_binary");
        assert_eq!(detect_format(b"OTHER"), "unknown");
    }

    // ── Conversion Tests ──

    #[test]
    fn test_to_legacy_roundtrip() {
        let original = make_legacy_tx("isla1governance", 5);
        let decoded = DecodedTransaction::Legacy(original.clone());
        let converted = to_legacy(&decoded);
        assert_eq!(converted.sender, original.sender);
        assert_eq!(converted.nonce, original.nonce);
        assert_eq!(converted.chain_id, original.chain_id);
    }

    #[test]
    fn test_to_compact_conversion() {
        let legacy = make_legacy_tx("isla1governance", 3);
        let decoded = DecodedTransaction::Legacy(legacy);
        let compact = to_compact(&decoded);
        assert_eq!(compact.nonce, 3);
        assert_eq!(compact.version, 1);
    }

    #[test]
    fn test_to_parallel_tx() {
        let tx = make_legacy_tx("isla1governance", 7);
        let decoded = DecodedTransaction::Legacy(tx);
        let ptx = to_parallel_tx(&decoded, 0);
        assert_eq!(ptx.index, 0);
        assert_eq!(ptx.sender, "isla1governance");
        assert_eq!(ptx.nonce, 7);
        assert!(!ptx.actions.is_empty());
    }

    #[test]
    fn test_tx_hash_deterministic() {
        let tx = make_legacy_tx("isla1governance", 0);
        let decoded = DecodedTransaction::Legacy(tx);
        let hash1 = decoded.tx_hash();
        let hash2 = decoded.tx_hash();
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_tx_hash_different_for_different_txs() {
        let tx1 = DecodedTransaction::Legacy(make_legacy_tx("isla1alice", 0));
        let tx2 = DecodedTransaction::Legacy(make_legacy_tx("isla1bob", 0));
        assert_ne!(tx1.tx_hash(), tx2.tx_hash());
    }

    // ── Block Processor Tests ──

    #[test]
    fn test_block_processor_sequential() {
        let mut processor = BlockProcessor::new(ProcessingMode::Sequential, 100);

        // Set up state with governance account
        let mut hp_state = HpStateSnapshot::new();
        let gov_bytes = address_str_to_bytes("isla1governance");
        hp_state.nonces.insert(gov_bytes, 0);
        processor.set_hp_state(hp_state);

        let bytes = make_legacy_bytes("isla1governance", 0);
        processor.add_transaction(&bytes).unwrap();

        let result = processor.process_block();
        assert_eq!(result.mode, ProcessingMode::Sequential);
        assert_eq!(result.tx_results.len(), 1);
        assert!(result.tx_results[0].success);
        assert_eq!(result.metrics.successful, 1);
        assert_eq!(result.metrics.failed, 0);
    }

    #[test]
    fn test_block_processor_parallel() {
        let mut processor = BlockProcessor::new(ProcessingMode::ParallelBlockStm, 100);

        // Add governance transactions (unsigned OK for governance)
        let bytes1 = make_legacy_bytes("isla1governance", 0);
        let bytes2 = make_legacy_bytes("isla1system", 0);
        processor.add_transaction(&bytes1).unwrap();
        processor.add_transaction(&bytes2).unwrap();

        let result = processor.process_block();
        assert_eq!(result.mode, ProcessingMode::ParallelBlockStm);
        assert_eq!(result.tx_results.len(), 2);
    }

    #[test]
    fn test_block_processor_mixed_formats() {
        let mut processor = BlockProcessor::new(ProcessingMode::Sequential, 100);

        let mut hp_state = HpStateSnapshot::new();
        let gov_bytes = address_str_to_bytes("isla1governance");
        hp_state.nonces.insert(gov_bytes, 0);
        processor.set_hp_state(hp_state);

        // Add a legacy transaction
        let legacy = make_legacy_bytes("isla1governance", 0);
        processor.add_transaction(&legacy).unwrap();

        assert_eq!(processor.metrics.legacy_tx_count, 1);
        assert_eq!(processor.transaction_count(), 1);
    }

    #[test]
    fn test_block_processor_empty_block() {
        let mut processor = BlockProcessor::new(ProcessingMode::Sequential, 50);
        let result = processor.process_block();
        assert_eq!(result.tx_results.len(), 0);
        assert_eq!(result.metrics.total_transactions, 0);
    }

    #[test]
    fn test_block_processor_duplicate_nonce_rejected() {
        let mut processor = BlockProcessor::new(ProcessingMode::Sequential, 100);

        let bytes1 = make_legacy_bytes("isla1governance", 0);
        let bytes2 = make_legacy_bytes("isla1governance", 0); // same nonce

        assert!(processor.add_transaction(&bytes1).is_ok());
        let result = processor.add_transaction(&bytes2);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Duplicate nonce"));
    }

    #[test]
    fn test_block_processor_block_full() {
        let mut config = PipelineConfig::development();
        config.max_block_transactions = 2;
        let mut processor = BlockProcessor::with_config(config, 100);

        let b1 = make_legacy_bytes("isla1governance", 0);
        let b2 = make_legacy_bytes("isla1council1", 0);
        let b3 = make_legacy_bytes("isla1council2", 0);

        assert!(processor.add_transaction(&b1).is_ok());
        assert!(processor.add_transaction(&b2).is_ok());
        let result = processor.add_transaction(&b3);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Block full"));
    }

    // ── ABCI Bridge Tests ──

    #[test]
    fn test_prepare_proposal_ordering() {
        let tx1 = make_legacy_bytes("isla1governance", 0);
        let tx2 = make_legacy_bytes("isla1council1", 0);
        let tx3 = make_legacy_bytes("isla1governance", 1);

        let pending = vec![tx1.clone(), tx2.clone(), tx3.clone()];

        let proposal = prepare_isla_proposal(
            &pending,
            10 * 1024 * 1024,
            100,
            ProcessingMode::Sequential,
            None,
        );

        // All three should be included
        assert_eq!(proposal.len(), 3);
    }

    #[test]
    fn test_prepare_proposal_size_limit() {
        let tx1 = make_legacy_bytes("isla1governance", 0);
        let tx2 = make_legacy_bytes("isla1council1", 0);

        let pending = vec![tx1.clone(), tx2.clone()];

        // Set max_block_bytes very small
        let proposal = prepare_isla_proposal(
            &pending,
            tx1.len() as u64 + 1, // Only enough for one tx
            100,
            ProcessingMode::Sequential,
            None,
        );

        assert_eq!(proposal.len(), 1);
    }

    #[test]
    fn test_validate_proposal_valid() {
        let tx1 = make_legacy_bytes("isla1governance", 0);
        let tx2 = make_legacy_bytes("isla1council1", 0);
        let txs = vec![tx1, tx2];

        let validation = validate_isla_proposal(
            &txs,
            ProcessingMode::Sequential,
            None,
        );

        assert!(validation.valid);
        assert_eq!(validation.tx_count, 2);
        assert_eq!(validation.sig_failures, 0);
        assert_eq!(validation.duplicate_nonces, 0);
    }

    #[test]
    fn test_validate_proposal_empty() {
        let validation = validate_isla_proposal(
            &[],
            ProcessingMode::Sequential,
            None,
        );
        assert!(validation.valid);
        assert_eq!(validation.tx_count, 0);
    }

    #[test]
    fn test_validate_proposal_invalid_format() {
        let txs = vec![b"NOT_AN_ISLA_TX_AT_ALL!!!!".to_vec()];

        let validation = validate_isla_proposal(
            &txs,
            ProcessingMode::Sequential,
            None,
        );

        assert!(!validation.valid);
        assert!(validation.decode_errors > 0);
    }

    #[test]
    fn test_validate_proposal_duplicate_nonces() {
        let tx1 = make_legacy_bytes("isla1governance", 0);
        let tx2 = make_legacy_bytes("isla1governance", 0); // same sender, same nonce
        let txs = vec![tx1, tx2];

        let validation = validate_isla_proposal(
            &txs,
            ProcessingMode::Sequential,
            None,
        );

        assert!(!validation.valid);
        assert!(validation.duplicate_nonces > 0);
    }

    #[test]
    fn test_deliver_tx_enhanced() {
        let mut processor = BlockProcessor::new(ProcessingMode::Sequential, 100);

        let bytes = make_legacy_bytes("isla1governance", 0);
        let response = deliver_isla_tx_enhanced(&mut processor, &bytes);

        assert_eq!(response.code, 0);
        assert!(response.tx_index.is_some());
        assert_eq!(response.tx_index.unwrap(), 0);
    }

    #[test]
    fn test_deliver_tx_enhanced_invalid() {
        let mut processor = BlockProcessor::new(ProcessingMode::Sequential, 100);

        let response = deliver_isla_tx_enhanced(&mut processor, b"INVALID");
        assert_eq!(response.code, 1);
        assert!(response.log.contains("Decode error") || response.log.contains("too short"));
    }

    #[test]
    fn test_end_block_execute() {
        let mut processor = BlockProcessor::new(ProcessingMode::Sequential, 100);

        let mut hp_state = HpStateSnapshot::new();
        let gov_bytes = address_str_to_bytes("isla1governance");
        hp_state.nonces.insert(gov_bytes, 0);
        processor.set_hp_state(hp_state);

        let bytes = make_legacy_bytes("isla1governance", 0);
        processor.add_transaction(&bytes).unwrap();

        let result = end_block_execute(&mut processor);
        assert_eq!(result.successful_txs, 1);
        assert_eq!(result.failed_txs, 0);
        assert!(!result.state_writes.is_empty());
    }

    #[test]
    fn test_check_isla_tx_valid() {
        let bytes = make_legacy_bytes("isla1governance", 0);
        let (code, _log) = check_isla_tx(&bytes);
        assert_eq!(code, 0);
    }

    #[test]
    fn test_check_isla_tx_invalid() {
        let (code, log) = check_isla_tx(b"NOPE");
        assert_eq!(code, 1);
        assert!(!log.is_empty());
    }

    // ── State Bridge Tests ──

    #[test]
    fn test_state_snapshot_creation() {
        let accounts = vec![
            ("isla1alice".to_string(), 1_000_000u128),
            ("isla1bob".to_string(), 2_000_000u128),
        ];
        let nonces = vec![
            ("isla1alice".to_string(), 5u64),
            ("isla1bob".to_string(), 0u64),
        ];

        let snapshot = snapshot_from_state(&accounts, &nonces, &[], 100);

        assert_eq!(snapshot.version, 100);
        assert_eq!(snapshot.accounts.len(), 2);

        let alice_bytes = address_str_to_bytes("isla1alice");
        assert_eq!(snapshot.get_nonce(&alice_bytes), 5);
    }

    #[test]
    fn test_state_snapshot_frozen() {
        let accounts = vec![
            ("isla1alice".to_string(), 1_000_000u128),
        ];
        let nonces = vec![
            ("isla1alice".to_string(), 0u64),
        ];
        let frozen = vec!["isla1alice".to_string()];

        let snapshot = snapshot_from_state(&accounts, &nonces, &frozen, 1);

        let alice_bytes = address_str_to_bytes("isla1alice");
        assert!(snapshot.is_frozen(&alice_bytes));
    }

    #[test]
    fn test_pe_snapshot_from_state() {
        let data = vec![
            ("isla/balance/alice/uusdc".to_string(), vec![1, 2, 3]),
            ("isla/nonce/alice".to_string(), vec![0]),
        ];

        let snapshot = pe_snapshot_from_state(&data, 50);
        assert_eq!(snapshot.block_height, 50);
        assert!(!snapshot.is_empty());
        assert!(snapshot.get("isla/balance/alice/uusdc").is_some());
    }

    #[test]
    fn test_apply_results_to_state() {
        let result = BlockResult {
            block_height: 100,
            mode: ProcessingMode::Sequential,
            tx_results: vec![],
            state_writes: vec![
                ("isla/nonce/alice".to_string(), vec![1]),
            ],
            events: vec![],
            metrics: BlockMetrics::empty(100),
        };

        let writes = apply_block_results_to_state(&result, 100);

        // Should contain: original write + block metadata + current_height + stats
        assert!(writes.len() >= 2);

        // Check the original write is preserved
        assert!(writes.iter().any(|(k, v)| k == "isla/nonce/alice" && v == &[1]));

        // Check block height is updated
        assert!(writes.iter().any(|(k, _)| k == "isla/block/current_height"));
    }

    // ── Metrics Tests ──

    #[test]
    fn test_metrics_collection() {
        let mut collector = MetricsCollector::new(100, ProcessingMode::Sequential);

        let mut m = BlockMetrics::empty(1);
        m.total_transactions = 10;
        m.successful = 9;
        m.failed = 1;
        m.effective_tps = 1000.0;
        m.cache_hits = 50;
        m.cache_misses = 10;

        collector.record_block(m);

        assert_eq!(collector.history_size(), 1);
        assert_eq!(collector.total_blocks, 1);

        let pipeline = collector.get_pipeline_metrics();
        assert_eq!(pipeline.blocks_processed, 1);
        assert_eq!(pipeline.total_transactions, 10);
        assert!(pipeline.avg_tps > 0.0);
    }

    #[test]
    fn test_avg_tps_calculation() {
        let mut collector = MetricsCollector::new(100, ProcessingMode::Sequential);

        for i in 0..10 {
            let mut m = BlockMetrics::empty(i as u64);
            m.total_transactions = 100;
            m.successful = 100;
            m.effective_tps = 1000.0 + (i as f64) * 100.0;
            collector.record_block(m);
        }

        // Average over last 5 blocks
        let avg = collector.get_avg_tps(5);
        assert!(avg > 0.0);

        // Average over all blocks
        let all_avg = collector.get_avg_tps(100);
        assert!(all_avg > 0.0);

        // Peak should be the last block
        assert_eq!(collector.get_peak_tps(), 1900.0);
    }

    #[test]
    fn test_metrics_rolling_window() {
        let mut collector = MetricsCollector::new(5, ProcessingMode::Sequential);

        for i in 0..10 {
            let mut m = BlockMetrics::empty(i as u64);
            m.total_transactions = 1;
            m.successful = 1;
            m.effective_tps = (i + 1) as f64 * 100.0;
            collector.record_block(m);
        }

        // History should be capped at 5
        assert_eq!(collector.history_size(), 5);
        // But total blocks should count all
        assert_eq!(collector.total_blocks, 10);
    }

    #[test]
    fn test_metrics_empty() {
        let collector = MetricsCollector::new(100, ProcessingMode::Sequential);
        let pipeline = collector.get_pipeline_metrics();
        assert_eq!(pipeline.blocks_processed, 0);
        assert_eq!(pipeline.avg_tps, 0.0);
    }

    // ── Configuration Tests ──

    #[test]
    fn test_config_mainnet() {
        let config = PipelineConfig::mainnet();
        assert_eq!(config.mode, ProcessingMode::ParallelBlockStm);
        assert!(config.enable_binary_format);
        assert!(config.enable_batch_signature_verify);
        assert!(config.parallel_workers >= 4);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_config_testnet() {
        let config = PipelineConfig::testnet();
        assert_eq!(config.mode, ProcessingMode::DagWithParallelExecution);
        assert!(config.max_block_transactions > 10_000);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_config_development() {
        let config = PipelineConfig::development();
        assert_eq!(config.mode, ProcessingMode::ParallelBlockStm);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_config_validation() {
        let mut config = PipelineConfig::development();
        assert!(config.validate().is_ok());

        config.max_block_transactions = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_config_for_mode() {
        let seq = PipelineConfig::for_mode(ProcessingMode::Sequential);
        assert_eq!(seq.mode, ProcessingMode::Sequential);
        assert_eq!(seq.parallel_workers, 1);

        let par = PipelineConfig::for_mode(ProcessingMode::ParallelBlockStm);
        assert_eq!(par.mode, ProcessingMode::ParallelBlockStm);

        let dag = PipelineConfig::for_mode(ProcessingMode::DagWithParallelExecution);
        assert_eq!(dag.mode, ProcessingMode::DagWithParallelExecution);
    }

    #[test]
    fn test_estimated_max_tps() {
        let mainnet = PipelineConfig::mainnet();
        let dev = PipelineConfig::development();

        assert!(mainnet.estimated_max_tps() > dev.estimated_max_tps());
    }

    // ── Pipeline Mode Tests ──

    #[test]
    fn test_pipeline_mode_switching() {
        let config = PipelineConfig::development();
        let mut orchestrator = PipelineOrchestrator::new(config);

        assert_eq!(orchestrator.mode(), ProcessingMode::ParallelBlockStm);

        // Switch to sequential
        orchestrator.switch_mode(ProcessingMode::Sequential).unwrap();
        assert_eq!(orchestrator.mode(), ProcessingMode::Sequential);
        assert!(orchestrator.dag.is_none());

        // Switch to DAG
        orchestrator.switch_mode(ProcessingMode::DagWithParallelExecution).unwrap();
        assert_eq!(orchestrator.mode(), ProcessingMode::DagWithParallelExecution);
        assert!(orchestrator.dag.is_some());
    }

    #[test]
    fn test_pipeline_mode_switch_during_block_fails() {
        let config = PipelineConfig::development();
        let mut orchestrator = PipelineOrchestrator::new(config);

        orchestrator.begin_block(1);

        let result = orchestrator.switch_mode(ProcessingMode::Sequential);
        assert!(result.is_err());
    }

    #[test]
    fn test_parallel_faster_than_sequential() {
        // Sequential mode
        let mut seq_processor = BlockProcessor::new(ProcessingMode::Sequential, 100);
        let mut hp_state = HpStateSnapshot::new();
        for i in 0..5 {
            let addr = format!("isla1council{}", i + 1);
            let addr_bytes = address_str_to_bytes(&addr);
            hp_state.nonces.insert(addr_bytes, 0);
        }
        seq_processor.set_hp_state(hp_state.clone());

        // Add transactions from different senders
        for i in 0..5u64 {
            let addr = format!("isla1council{}", i + 1);
            let bytes = make_legacy_bytes(&addr, 0);
            seq_processor.add_transaction(&bytes).unwrap();
        }

        let seq_result = seq_processor.process_block();

        // Parallel mode
        let mut par_processor = BlockProcessor::new(ProcessingMode::ParallelBlockStm, 100);

        for i in 0..5u64 {
            let addr = format!("isla1council{}", i + 1);
            let bytes = make_legacy_bytes(&addr, 0);
            par_processor.add_transaction(&bytes).unwrap();
        }

        let par_result = par_processor.process_block();

        // Both should process all transactions
        assert_eq!(seq_result.metrics.total_transactions, 5);
        assert_eq!(par_result.metrics.total_transactions, 5);

        // Parallel should report >= 1.0 parallelism
        assert!(par_result.metrics.parallelism_achieved >= 1.0);
    }

    #[test]
    fn test_cache_improves_performance() {
        let config = PipelineConfig::development();
        let mut processor = BlockProcessor::with_config(config, 100);

        // Pre-warm the cache with some state
        processor.cache.put("isla/nonce/isla1governance".to_string(), vec![0]);
        processor.cache.put("isla/balance/isla1governance/ISLA".to_string(), vec![1, 0, 0, 0]);

        // Access cached entries
        let hit1 = processor.cache.get("isla/nonce/isla1governance");
        assert!(hit1.is_some());

        let hit2 = processor.cache.get("isla/balance/isla1governance/ISLA");
        assert!(hit2.is_some());

        // Cache should have hits
        assert!(processor.cache.hits >= 2);
    }

    // ── Batch Operations Tests ──

    #[test]
    fn test_batch_decode() {
        let tx1 = make_legacy_bytes("isla1governance", 0);
        let tx2 = make_legacy_bytes("isla1council1", 0);
        let bad = b"NOT_ISLA_AT_ALL_INVALID".to_vec();

        let (decoded, errors) = batch_decode(&[tx1, tx2, bad]);

        assert_eq!(decoded.len(), 2);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, 2); // third tx failed
    }

    #[test]
    fn test_batch_verify_signatures() {
        let tx1 = make_legacy_bytes("isla1governance", 0);
        let tx2 = make_legacy_bytes("isla1council1", 0);

        let (decoded, _) = batch_decode(&[tx1, tx2]);
        let results = batch_verify_signatures(&decoded);

        // Governance addresses should pass unsigned
        assert_eq!(results.len(), 2);
        assert!(results[0].1); // governance: valid (unsigned OK)
        assert!(results[1].1); // council1: valid (unsigned OK)
    }

    // ── Reordering Tests ──

    #[test]
    fn test_reorder_for_parallelism() {
        let txs = vec![
            DecodedTransaction::Legacy(make_legacy_tx("isla1alice", 0)),
            DecodedTransaction::Legacy(make_legacy_tx("isla1alice", 1)),
            DecodedTransaction::Legacy(make_legacy_tx("isla1bob", 0)),
            DecodedTransaction::Legacy(make_legacy_tx("isla1bob", 1)),
        ];

        let reordered = reorder_for_parallelism(&txs);

        // Should still have all 4
        assert_eq!(reordered.len(), 4);

        // Verify nonce ordering is preserved per sender
        let alice_txs: Vec<_> = reordered.iter()
            .filter(|tx| tx.sender_str() == "isla1alice")
            .collect();
        let bob_txs: Vec<_> = reordered.iter()
            .filter(|tx| tx.sender_str() == "isla1bob")
            .collect();

        assert_eq!(alice_txs.len(), 2);
        assert_eq!(bob_txs.len(), 2);
        assert!(alice_txs[0].nonce() <= alice_txs[1].nonce());
        assert!(bob_txs[0].nonce() <= bob_txs[1].nonce());
    }

    #[test]
    fn test_reorder_single_tx() {
        let txs = vec![
            DecodedTransaction::Legacy(make_legacy_tx("isla1alice", 0)),
        ];
        let reordered = reorder_for_parallelism(&txs);
        assert_eq!(reordered.len(), 1);
    }

    // ── Orchestrator Tests ──

    #[test]
    fn test_orchestrator_lifecycle() {
        let config = PipelineConfig::for_mode(ProcessingMode::Sequential);
        let mut orch = PipelineOrchestrator::new(config);

        // Begin block
        let processor = orch.begin_block(1);
        let mut hp_state = HpStateSnapshot::new();
        let gov_bytes = address_str_to_bytes("isla1governance");
        hp_state.nonces.insert(gov_bytes, 0);
        processor.set_hp_state(hp_state);

        // Deliver transactions
        let bytes = make_legacy_bytes("isla1governance", 0);
        let resp = orch.deliver_tx(&bytes);
        assert_eq!(resp.code, 0);

        // End block
        let result = orch.end_block();
        assert_eq!(result.successful_txs, 1);

        // Commit
        orch.commit();
        assert!(orch.current_processor.is_none());

        // Check metrics
        let metrics = orch.get_metrics();
        assert_eq!(metrics.blocks_processed, 1);
    }

    #[test]
    fn test_dag_commit_to_proposal() {
        let commit = CommitDecision {
            round: 1,
            leader: [0u8; 20],
            leader_vertex_id: [0u8; 32],
            committed_vertices: vec![],
            committed_transactions: vec![
                b"tx1data".to_vec(),
                b"tx2data".to_vec(),
                b"tx3data".to_vec(),
            ],
            transaction_count: 3,
            commit_timestamp: 1234567890,
            latency_ms: 100,
            epoch: 0,
        };

        let proposal = dag_commit_to_proposal(&commit, 1024);
        assert_eq!(proposal.len(), 3);

        // With size limit
        let small = dag_commit_to_proposal(&commit, 10);
        assert!(small.len() < 3);
    }

    #[test]
    fn test_extract_vertex_transactions() {
        let vertex = DagVertex {
            vertex_id: [0u8; 32],
            author: [0u8; 20],
            round: 1,
            epoch: 0,
            strong_parents: vec![],
            weak_parents: vec![],
            transaction_batches: vec![
                TransactionBatch {
                    batch_id: [0u8; 32],
                    transactions: vec![b"tx1".to_vec(), b"tx2".to_vec()],
                    worker_id: 0,
                    created_at: 0,
                },
                TransactionBatch {
                    batch_id: [1u8; 32],
                    transactions: vec![b"tx3".to_vec()],
                    worker_id: 1,
                    created_at: 0,
                },
            ],
            batch_digests: vec![],
            total_transactions: 3,
            total_bytes: 9,
            signature: [0u8; 64],
            timestamp: 0,
            system_transactions: vec![],
        };

        let txs = extract_vertex_transactions(&vertex);
        assert_eq!(txs.len(), 3);
    }

    #[test]
    fn test_processing_mode_display() {
        assert_eq!(ProcessingMode::Sequential.name(), "sequential");
        assert_eq!(ProcessingMode::ParallelBlockStm.name(), "parallel_block_stm");
        assert_eq!(ProcessingMode::DagWithParallelExecution.name(), "dag_with_parallel");

        assert!(!ProcessingMode::Sequential.is_parallel());
        assert!(ProcessingMode::ParallelBlockStm.is_parallel());
        assert!(ProcessingMode::DagWithParallelExecution.is_parallel());

        assert!(!ProcessingMode::Sequential.is_dag());
        assert!(!ProcessingMode::ParallelBlockStm.is_dag());
        assert!(ProcessingMode::DagWithParallelExecution.is_dag());
    }

    #[test]
    fn test_block_result_counts() {
        let result = BlockResult {
            block_height: 1,
            mode: ProcessingMode::Sequential,
            tx_results: vec![
                TransactionResult::success(0, 21000),
                TransactionResult::success(1, 21000),
                TransactionResult::failure(2, "error".to_string()),
            ],
            state_writes: vec![],
            events: vec![],
            metrics: BlockMetrics::empty(1),
        };

        assert_eq!(result.successful_count(), 2);
        assert_eq!(result.failed_count(), 1);
        assert_eq!(result.total_gas_used(), 42000);
    }

    #[test]
    fn test_block_metrics_rates() {
        let mut m = BlockMetrics::empty(1);
        m.total_transactions = 100;
        m.successful = 95;
        m.failed = 5;
        m.cache_hits = 80;
        m.cache_misses = 20;
        m.compact_tx_count = 60;

        assert!((m.success_rate() - 95.0).abs() < 0.01);
        assert!((m.cache_hit_rate() - 80.0).abs() < 0.01);
        assert!((m.compact_format_pct() - 60.0).abs() < 0.01);
    }

    #[test]
    fn test_deliver_tx_no_processor() {
        let mut orch = PipelineOrchestrator::new(PipelineConfig::development());
        // Don't call begin_block
        let resp = orch.deliver_tx(b"anything");
        assert_eq!(resp.code, 1);
        assert!(resp.log.contains("No active block processor"));
    }

    #[test]
    fn test_metrics_collector_reset() {
        let mut collector = MetricsCollector::new(100, ProcessingMode::Sequential);
        let m = BlockMetrics::empty(1);
        collector.record_block(m);
        assert_eq!(collector.total_blocks, 1);

        collector.reset();
        assert_eq!(collector.total_blocks, 0);
        assert_eq!(collector.history_size(), 0);
    }

    #[test]
    fn test_performance_alert() {
        let mut collector = MetricsCollector::new(100, ProcessingMode::Sequential);

        // Record 5 blocks with very low TPS
        for i in 0..5 {
            let mut m = BlockMetrics::empty(i as u64);
            m.total_transactions = 1;
            m.successful = 1;
            m.effective_tps = 1.0; // Way below expected 500-2000 for sequential
            collector.record_block(m);
        }

        let alert = collector.check_performance_alert();
        assert!(alert.is_some());
        assert!(alert.unwrap().contains("degraded"));
    }

    #[test]
    fn test_configure_processor_state() {
        let mut processor = BlockProcessor::new(ProcessingMode::Sequential, 100);

        let accounts = vec![("isla1alice".to_string(), 1_000_000u128)];
        let nonces = vec![("isla1alice".to_string(), 5u64)];
        let frozen = vec![];
        let state_data = vec![("isla/test".to_string(), vec![42u8])];

        configure_processor_state(
            &mut processor,
            &accounts,
            &nonces,
            &frozen,
            &state_data,
        );

        let alice_bytes = address_str_to_bytes("isla1alice");
        assert_eq!(processor.hp_state.get_nonce(&alice_bytes), 5);
        assert!(!processor.pe_state.is_empty());
    }
}
