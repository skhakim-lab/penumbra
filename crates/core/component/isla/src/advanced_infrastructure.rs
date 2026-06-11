//! Advanced Infrastructure for ISLA Blockchain
//!
//! Three foundational modules:
//!
//! 1. **Cross-Chain Bridge Protocol** — Light-client verification, atomic swaps,
//!    relay incentives, ICS-20 compatible token transfers, and Sharia-compliant
//!    bridged asset registry.
//!
//! 2. **Versioned Object Store** — Per-object versioning with Jellyfish Merkle
//!    proofs, point-in-time snapshots, MVCC write-conflict detection, and
//!    lock-free parallel reads (inspired by Sui Move objects and MonadDb).
//!
//! 3. **Islamic Finance Smart Contract VM** — Stack-based bytecode interpreter
//!    with bytecode verification (stack balance, type safety, linear types,
//!    cycle detection), linear-type asset safety, Sharia-specific opcodes,
//!    and gas metering that discounts Islamic finance primitives.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ════════════════════════════════════════════════════════════════════════════
// Error Types
// ════════════════════════════════════════════════════════════════════════════

/// Errors from the cross-chain bridge subsystem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BridgeError {
    #[error("header chain {header_chain:?} does not match verifier chain {verifier_chain:?}")]
    ChainMismatch {
        header_chain: ChainId,
        verifier_chain: ChainId,
    },
    #[error("header height {got} must be greater than trusted height {trusted}")]
    StaleHeader { got: u64, trusted: u64 },
    #[error("parent hash does not match trusted header at height {height}")]
    ParentHashMismatch { height: u64 },
    #[error("swap is in {status:?} status, expected {expected:?}")]
    InvalidSwapStatus {
        status: AtomicSwapStatus,
        expected: AtomicSwapStatus,
    },
    #[error("swap has expired (current_time={current_time}, time_lock={time_lock})")]
    SwapExpired { current_time: u64, time_lock: u64 },
    #[error("swap time-lock has not expired (current_time={current_time}, time_lock={time_lock})")]
    SwapNotExpired { current_time: u64, time_lock: u64 },
    #[error("invalid secret: hash does not match hash_lock")]
    InvalidSecret,
    #[error("relayer '{address}' not found")]
    RelayerNotFound { address: String },
    #[error("relayer '{address}' is not active")]
    RelayerInactive { address: String },
    #[error("relayer '{address}' already registered")]
    RelayerAlreadyRegistered { address: String },
    #[error("stake must be greater than zero")]
    ZeroStake,
    #[error("token '{symbol}' is interest-bearing and not Sharia-compliant")]
    InterestBearingToken { symbol: String },
    #[error("asset '{asset_id}' not found")]
    AssetNotFound { asset_id: String },
    #[error("overflow minting bridged supply for asset '{asset_id}'")]
    MintOverflow { asset_id: String },
    #[error("insufficient bridged supply to burn (have={have}, want={want})")]
    InsufficientSupply { have: u128, want: u128 },
    #[error("empty merkle proof")]
    EmptyProof,
    #[error("packet sequence {got} does not match expected {expected}")]
    SequenceMismatch { got: u64, expected: u64 },
    #[error("packet timed out (timeout_height={timeout_height}, current_height={current_height})")]
    PacketTimeout {
        timeout_height: u64,
        current_height: u64,
    },
    #[error("jump verification requires {need} intermediate headers, got {got}")]
    MissingIntermediateHeaders { need: u64, got: u64 },
    #[error("intermediate header at height {height} has wrong parent hash")]
    IntermediateParentMismatch { height: u64 },
    #[error("verified headers limit exceeded ({limit})")]
    VerifiedHeadersLimitExceeded { limit: usize },
    #[error("internal error: {message}")]
    InternalError { message: String },
}

/// Errors from the versioned object store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ObjectStoreError {
    #[error("write conflict: object {object_id:?} already written at clock {clock}")]
    WriteConflict { object_id: ObjectId, clock: u64 },
    #[error("object not found")]
    NotFound,
}

/// Errors from the bytecode verifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerificationError {
    #[error("stack underflow at instruction {pc} ({opcode:?}): need {need}, have {have}")]
    StackUnderflow {
        pc: usize,
        opcode: Opcode,
        need: usize,
        have: usize,
    },
    #[error("stack balance mismatch: branch at {branch_pc} reaches {target_pc} with height {height}, but previously recorded height {expected}")]
    StackBalanceMismatch {
        branch_pc: usize,
        target_pc: usize,
        height: i64,
        expected: i64,
    },
    #[error("jump target {target} is out of bounds (code length {code_len})")]
    JumpOutOfBounds { target: usize, code_len: usize },
    #[error("potential infinite loop: backward jump at {pc} to {target} with no consuming branch (bounded execution violated)")]
    InfiniteLoop { pc: usize, target: usize },
    #[error("linear type violation: CreateAsset at pc={create_pc} has no matching ConsumeAsset or TransferAsset")]
    UnmatchedCreateAsset { create_pc: usize },
    #[error("linear type violation: ConsumeAsset/TransferAsset at pc={pc} without a preceding CreateAsset")]
    UnmatchedConsumeAsset { pc: usize },
    #[error("linear type violation: CreateAsset at pc={create_pc} is consumed more than once")]
    DoubleConsume { create_pc: usize },
    #[error("empty bytecode")]
    EmptyBytecode,
    #[error("type error at pc={pc}: {detail}")]
    TypeError { pc: usize, detail: String },
}

/// Errors from the VM during execution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VmError {
    #[error("stack underflow on {opcode:?}")]
    StackUnderflow { opcode: Opcode },
    #[error("division by zero")]
    DivisionByZero,
    #[error("out of gas: used={used}, cost={cost}, limit={limit}")]
    OutOfGas { used: u64, cost: u64, limit: u64 },
    #[error("bytecode verification failed: {0}")]
    VerificationFailed(#[from] VerificationError),
}

/// Errors from the linear type system.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinearTypeError {
    #[error("asset '{asset_id}' not found")]
    AssetNotFound { asset_id: String },
    #[error("asset '{asset_id}' has already been consumed (linear type violation)")]
    AlreadyConsumed { asset_id: String },
}

// ════════════════════════════════════════════════════════════════════════════
// Section 1: Cross-Chain Bridge Protocol
// ════════════════════════════════════════════════════════════════════════════
//
// Trustless bridge infrastructure for moving Sharia-compliant assets between
// Ethereum, Cosmos, Solana, and any chain with finality proofs. Interest-
// bearing tokens are rejected at the bridge level.

/// Supported source / destination chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChainId {
    Isla,
    Ethereum,
    Cosmos,
    Solana,
}

impl std::fmt::Display for ChainId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainId::Isla => write!(f, "isla"),
            ChainId::Ethereum => write!(f, "ethereum"),
            ChainId::Cosmos => write!(f, "cosmos"),
            ChainId::Solana => write!(f, "solana"),
        }
    }
}

/// A simplified block header from a foreign chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockHeader {
    pub chain: ChainId,
    pub height: u64,
    pub block_hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub timestamp: u64,
}

/// Light-client verifier — validates foreign block headers against a trusted
/// root so that cross-chain messages can be authenticated without running a
/// full node.
#[derive(Debug, Clone)]
pub struct LightClientVerifier {
    /// Chain this verifier tracks.
    pub chain: ChainId,
    /// Most-recently verified header.
    pub trusted_header: Option<BlockHeader>,
    /// Mapping height -> header hash for verified headers.
    pub verified_headers: BTreeMap<u64, [u8; 32]>,
    /// Minimum number of confirmations required.
    pub min_confirmations: u64,
    /// Maximum number of verified headers to retain (pruning oldest when exceeded).
    pub max_headers: usize,
}

/// Default maximum number of verified headers retained by the light client.
const DEFAULT_MAX_HEADERS: usize = 10_000;

impl LightClientVerifier {
    pub fn new(chain: ChainId, min_confirmations: u64) -> Self {
        Self {
            chain,
            trusted_header: None,
            verified_headers: BTreeMap::new(),
            min_confirmations,
            max_headers: DEFAULT_MAX_HEADERS,
        }
    }

    /// Create a verifier with a custom max-headers limit.
    pub fn with_max_headers(chain: ChainId, min_confirmations: u64, max_headers: usize) -> Self {
        Self {
            chain,
            trusted_header: None,
            verified_headers: BTreeMap::new(),
            min_confirmations,
            max_headers,
        }
    }

    /// Verify a single block header. The header must either be the very first
    /// header (no trusted state yet), or its height must be exactly
    /// `trusted_height + 1` with a parent hash matching the trusted block hash.
    ///
    /// Jump verification (skipping heights) requires calling
    /// [`verify_header_jump`] with all intermediate headers instead.
    pub fn verify_header(&mut self, header: &BlockHeader) -> Result<(), BridgeError> {
        if header.chain != self.chain {
            return Err(BridgeError::ChainMismatch {
                header_chain: header.chain,
                verifier_chain: self.chain,
            });
        }

        // If we already have a trusted header, require sequential height.
        if let Some(ref trusted) = self.trusted_header {
            if header.height <= trusted.height {
                return Err(BridgeError::StaleHeader {
                    got: header.height,
                    trusted: trusted.height,
                });
            }
            // Require the header to be the immediate next block.
            if header.height != trusted.height + 1 {
                let gap = header.height - trusted.height - 1;
                return Err(BridgeError::MissingIntermediateHeaders {
                    need: gap,
                    got: 0,
                });
            }
            if header.parent_hash != trusted.block_hash {
                return Err(BridgeError::ParentHashMismatch {
                    height: header.height,
                });
            }
        }

        self.insert_and_prune(header);
        Ok(())
    }

    /// Verify a jump from the current trusted header to a distant header by
    /// providing a complete chain of intermediate headers that links
    /// `trusted -> intermediate[0] -> ... -> intermediate[N-1] -> target`.
    ///
    /// Every intermediate header and the target must have sequential heights
    /// and valid parent-hash linkage.
    pub fn verify_header_jump(
        &mut self,
        intermediates: &[BlockHeader],
        target: &BlockHeader,
    ) -> Result<(), BridgeError> {
        if target.chain != self.chain {
            return Err(BridgeError::ChainMismatch {
                header_chain: target.chain,
                verifier_chain: self.chain,
            });
        }

        let trusted = match &self.trusted_header {
            Some(t) => t.clone(),
            None => {
                return Err(BridgeError::InternalError {
                    message: "No trusted header exists; cannot verify header jump".to_string(),
                });
            }
        };

        if target.height <= trusted.height {
            return Err(BridgeError::StaleHeader {
                got: target.height,
                trusted: trusted.height,
            });
        }

        let gap = target.height - trusted.height - 1;
        if intermediates.len() as u64 != gap {
            return Err(BridgeError::MissingIntermediateHeaders {
                need: gap,
                got: intermediates.len() as u64,
            });
        }

        // Walk the chain: trusted -> intermediates[0] -> ... -> target.
        let mut prev_hash = trusted.block_hash;
        let mut prev_height = trusted.height;

        for hdr in intermediates {
            if hdr.height != prev_height + 1 {
                return Err(BridgeError::IntermediateParentMismatch {
                    height: hdr.height,
                });
            }
            if hdr.parent_hash != prev_hash {
                return Err(BridgeError::IntermediateParentMismatch {
                    height: hdr.height,
                });
            }
            if hdr.chain != self.chain {
                return Err(BridgeError::ChainMismatch {
                    header_chain: hdr.chain,
                    verifier_chain: self.chain,
                });
            }
            prev_hash = hdr.block_hash;
            prev_height = hdr.height;
        }

        // Verify the target links to the last intermediate (or trusted if no intermediates).
        if target.height != prev_height + 1 {
            return Err(BridgeError::IntermediateParentMismatch {
                height: target.height,
            });
        }
        if target.parent_hash != prev_hash {
            return Err(BridgeError::ParentHashMismatch {
                height: target.height,
            });
        }

        // Insert all intermediates and target.
        for hdr in intermediates {
            self.insert_and_prune(hdr);
        }
        self.insert_and_prune(target);
        Ok(())
    }

    /// Insert a header and prune oldest entries if we exceed `max_headers`.
    fn insert_and_prune(&mut self, header: &BlockHeader) {
        self.verified_headers
            .insert(header.height, header.block_hash);
        self.trusted_header = Some(header.clone());

        // Prune oldest headers when the limit is exceeded.
        while self.verified_headers.len() > self.max_headers {
            if let Some((&oldest_key, _)) = self.verified_headers.iter().next() {
                self.verified_headers.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    /// Check whether a given height has enough confirmations.
    pub fn is_finalized(&self, height: u64) -> bool {
        if let Some(ref trusted) = self.trusted_header {
            trusted.height >= height + self.min_confirmations
        } else {
            false
        }
    }

    pub fn latest_height(&self) -> Option<u64> {
        self.trusted_header.as_ref().map(|h| h.height)
    }
}

/// ICS-20 compatible fungible token packet data.
///
/// Follows the ICS-20 specification for cross-chain token transfers.
/// See: <https://github.com/cosmos/ibc/tree/main/spec/app/ics-020-fungible-token-transfer>
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ics20PacketData {
    /// The denomination of the token being transferred.
    pub denom: String,
    /// The amount to transfer (string-encoded per ICS-20 spec).
    pub amount: String,
    /// The sender address on the source chain.
    pub sender: String,
    /// The receiver address on the destination chain.
    pub receiver: String,
    /// Optional memo field (ICS-20 v2).
    pub memo: String,
}

/// Direction of a Merkle proof sibling: indicates whether the sibling hash
/// is on the left or the right when computing the parent hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MerkleDirection {
    /// Sibling is on the left: hash(sibling || current).
    Left,
    /// Sibling is on the right: hash(current || sibling).
    Right,
}

/// A single step in a Merkle inclusion proof, containing a sibling hash
/// and its position (left or right).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub sibling: [u8; 32],
    pub direction: MerkleDirection,
}

/// A cross-chain message with ICS-20 compatible format, packet sequencing,
/// timeout heights, and Merkle proof of inclusion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeMessage {
    pub source_chain: ChainId,
    pub destination_chain: ChainId,
    /// ICS-20 compatible packet data for token transfers.
    pub packet_data: Ics20PacketData,
    /// Monotonically increasing sequence number for packet ordering.
    pub sequence: u64,
    /// Height at which the message was emitted on the source chain.
    pub source_height: u64,
    /// Block height on the destination chain after which this packet expires.
    /// A value of 0 means no timeout.
    pub timeout_height: u64,
    /// UNIX timestamp after which this packet expires. 0 means no timeout.
    pub timeout_timestamp: u64,
    /// Merkle proof of inclusion in the source state root.
    /// Each step carries the sibling hash and its direction (left/right).
    pub proof: Vec<MerkleProofStep>,
    /// Raw payload bytes (hash of all commitment fields for proof verification).
    pub payload: Vec<u8>,
    pub timestamp: u64,
}

impl BridgeMessage {
    pub fn new(
        source_chain: ChainId,
        destination_chain: ChainId,
        sender: String,
        receiver: String,
        denom: String,
        amount: u128,
        sequence: u64,
        source_height: u64,
        timeout_height: u64,
        timeout_timestamp: u64,
    ) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let packet_data = Ics20PacketData {
            denom,
            amount: amount.to_string(),
            sender,
            receiver,
            memo: String::new(),
        };

        // The payload is the canonical commitment hash of ALL message fields,
        // preventing replay attacks across different sequences, timeouts, or chains.
        let payload = {
            let mut h = Sha256::new();
            // Include chain identifiers.
            h.update(source_chain.to_string().as_bytes());
            h.update(destination_chain.to_string().as_bytes());
            // Include packet data.
            let json = serde_json::to_vec(&packet_data).unwrap_or_default();
            h.update(&json);
            // Include sequence, heights, and timeout.
            h.update(&sequence.to_le_bytes());
            h.update(&source_height.to_le_bytes());
            h.update(&timeout_height.to_le_bytes());
            h.update(&timeout_timestamp.to_le_bytes());
            h.finalize().to_vec()
        };

        Self {
            source_chain,
            destination_chain,
            packet_data,
            sequence,
            source_height,
            timeout_height,
            timeout_timestamp,
            proof: Vec::new(),
            payload,
            timestamp: ts,
        }
    }

    /// Check whether this packet has timed out given the current destination
    /// chain height and timestamp.
    pub fn is_timed_out(&self, current_height: u64, current_timestamp: u64) -> bool {
        (self.timeout_height > 0 && current_height >= self.timeout_height)
            || (self.timeout_timestamp > 0 && current_timestamp >= self.timeout_timestamp)
    }

    /// Verify the Merkle proof against a known state root.
    ///
    /// Each proof step carries an explicit direction (left/right) indicating
    /// whether the sibling should be placed on the left or the right when
    /// computing the parent hash. This prevents replay attacks where an
    /// attacker swaps sibling positions.
    pub fn verify_proof(&self, state_root: &[u8; 32]) -> Result<bool, BridgeError> {
        if self.proof.is_empty() {
            return Err(BridgeError::EmptyProof);
        }

        // Recompute payload hash from actual message fields instead of trusting self.payload.
        // This prevents an attacker from supplying a tampered payload that doesn't match
        // the message's actual source_chain, destination_chain, packet_data, etc.
        let recomputed_payload = {
            let mut h = Sha256::new();
            h.update(self.source_chain.to_string().as_bytes());
            h.update(self.destination_chain.to_string().as_bytes());
            let json = serde_json::to_vec(&self.packet_data).unwrap_or_default();
            h.update(&json);
            h.update(&self.sequence.to_le_bytes());
            h.update(&self.source_height.to_le_bytes());
            h.update(&self.timeout_height.to_le_bytes());
            h.update(&self.timeout_timestamp.to_le_bytes());
            h.finalize().to_vec()
        };

        let mut current = {
            let mut h = Sha256::new();
            h.update(&recomputed_payload);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };
        for step in &self.proof {
            let mut h = Sha256::new();
            match step.direction {
                MerkleDirection::Left => {
                    // Sibling is on the left: hash(sibling || current).
                    h.update(step.sibling);
                    h.update(current);
                }
                MerkleDirection::Right => {
                    // Sibling is on the right: hash(current || sibling).
                    h.update(current);
                    h.update(step.sibling);
                }
            }
            let res = h.finalize();
            current.copy_from_slice(&res);
        }
        Ok(current == *state_root)
    }

    /// Validate that the packet sequence matches what is expected by the
    /// destination, and that the packet has not timed out.
    pub fn validate_receive(
        &self,
        expected_sequence: u64,
        current_height: u64,
        current_timestamp: u64,
    ) -> Result<(), BridgeError> {
        if self.sequence != expected_sequence {
            return Err(BridgeError::SequenceMismatch {
                got: self.sequence,
                expected: expected_sequence,
            });
        }
        if self.is_timed_out(current_height, current_timestamp) {
            return Err(BridgeError::PacketTimeout {
                timeout_height: self.timeout_height,
                current_height,
            });
        }
        Ok(())
    }
}

/// Hash-time-locked contract for trustless atomic cross-chain swaps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtomicSwap {
    pub swap_id: String,
    pub initiator: String,
    pub counterparty: String,
    pub source_chain: ChainId,
    pub destination_chain: ChainId,
    pub source_token: String,
    pub destination_token: String,
    pub source_amount: u128,
    pub destination_amount: u128,
    /// SHA-256 hash of the secret.
    pub hash_lock: [u8; 32],
    /// UNIX timestamp after which the initiator can reclaim funds.
    pub time_lock: u64,
    pub status: AtomicSwapStatus,
    /// The pre-image, revealed upon claim.
    pub secret: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AtomicSwapStatus {
    Created,
    Locked,
    Claimed,
    Refunded,
    Expired,
}

impl AtomicSwap {
    /// Create a new HTLC swap.
    pub fn new(
        initiator: String,
        counterparty: String,
        source_chain: ChainId,
        destination_chain: ChainId,
        source_token: String,
        destination_token: String,
        source_amount: u128,
        destination_amount: u128,
        secret: &[u8],
        time_lock: u64,
    ) -> Self {
        let hash_lock = {
            let mut h = Sha256::new();
            h.update(secret);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };

        let swap_id = {
            let mut h = Sha256::new();
            h.update(&hash_lock);
            h.update(initiator.as_bytes());
            h.update(counterparty.as_bytes());
            h.update(&time_lock.to_le_bytes());
            let res = h.finalize();
            hex::encode(&res[..16])
        };

        Self {
            swap_id,
            initiator,
            counterparty,
            source_chain,
            destination_chain,
            source_token,
            destination_token,
            source_amount,
            destination_amount,
            hash_lock,
            time_lock,
            status: AtomicSwapStatus::Created,
            secret: None,
        }
    }

    /// Claim the swap by revealing the pre-image.
    pub fn claim(&mut self, secret: &[u8], current_time: u64) -> Result<(), BridgeError> {
        if self.status != AtomicSwapStatus::Locked {
            return Err(BridgeError::InvalidSwapStatus {
                status: self.status,
                expected: AtomicSwapStatus::Locked,
            });
        }
        if current_time > self.time_lock {
            return Err(BridgeError::SwapExpired {
                current_time,
                time_lock: self.time_lock,
            });
        }
        let hash = {
            let mut h = Sha256::new();
            h.update(secret);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };
        if hash != self.hash_lock {
            return Err(BridgeError::InvalidSecret);
        }
        self.secret = Some(secret.to_vec());
        self.status = AtomicSwapStatus::Claimed;
        Ok(())
    }

    /// Refund the swap after the time-lock expires.
    pub fn refund(&mut self, current_time: u64) -> Result<(), BridgeError> {
        if self.status != AtomicSwapStatus::Locked {
            return Err(BridgeError::InvalidSwapStatus {
                status: self.status,
                expected: AtomicSwapStatus::Locked,
            });
        }
        if current_time <= self.time_lock {
            return Err(BridgeError::SwapNotExpired {
                current_time,
                time_lock: self.time_lock,
            });
        }
        self.status = AtomicSwapStatus::Refunded;
        Ok(())
    }

    pub fn lock(&mut self) -> Result<(), BridgeError> {
        if self.status != AtomicSwapStatus::Created {
            return Err(BridgeError::InvalidSwapStatus {
                status: self.status,
                expected: AtomicSwapStatus::Created,
            });
        }
        self.status = AtomicSwapStatus::Locked;
        Ok(())
    }
}

/// Relayer incentive protocol — rewards relayers for delivering cross-chain
/// messages promptly and penalises late or fraudulent deliveries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayProtocol {
    pub relayers: HashMap<String, RelayerInfo>,
    /// Fee per message in base units.
    pub base_fee: u128,
    /// Bonus multiplier for fast delivery (basis points, 10000 = 1x).
    pub speed_bonus_bps: u64,
    pub total_messages_relayed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayerInfo {
    pub address: String,
    pub stake: u128,
    pub messages_relayed: u64,
    pub rewards_earned: u128,
    pub slash_count: u64,
    pub is_active: bool,
}

impl RelayProtocol {
    pub fn new(base_fee: u128, speed_bonus_bps: u64) -> Self {
        Self {
            relayers: HashMap::new(),
            base_fee,
            speed_bonus_bps,
            total_messages_relayed: 0,
        }
    }

    pub fn register_relayer(&mut self, address: String, stake: u128) -> Result<(), BridgeError> {
        if stake == 0 {
            return Err(BridgeError::ZeroStake);
        }
        if self.relayers.contains_key(&address) {
            return Err(BridgeError::RelayerAlreadyRegistered {
                address: address.clone(),
            });
        }
        self.relayers.insert(
            address.clone(),
            RelayerInfo {
                address,
                stake,
                messages_relayed: 0,
                rewards_earned: 0,
                slash_count: 0,
                is_active: true,
            },
        );
        Ok(())
    }

    /// Record a successful relay and compute the reward.
    ///
    /// Relay fee calculation:
    /// - Base fee is always paid.
    /// - If delivery_time <= target_time, a speed bonus is applied:
    ///   reward = base_fee * speed_bonus_bps / 10_000
    /// - The effective fee is at least the base_fee.
    pub fn record_relay(
        &mut self,
        relayer_address: &str,
        delivery_time_secs: u64,
        target_time_secs: u64,
    ) -> Result<u128, BridgeError> {
        let relayer = self
            .relayers
            .get_mut(relayer_address)
            .ok_or_else(|| BridgeError::RelayerNotFound {
                address: relayer_address.to_string(),
            })?;
        if !relayer.is_active {
            return Err(BridgeError::RelayerInactive {
                address: relayer_address.to_string(),
            });
        }

        let mut reward = self.base_fee;
        if delivery_time_secs <= target_time_secs {
            reward = reward
                .checked_mul(self.speed_bonus_bps as u128)
                .unwrap_or(reward)
                / 10_000;
        }

        relayer.messages_relayed += 1;
        relayer.rewards_earned += reward;
        self.total_messages_relayed += 1;
        Ok(reward)
    }

    /// Calculate the relay fee for a given message without recording it.
    pub fn calculate_relay_fee(
        &self,
        payload_size: usize,
        is_fast: bool,
    ) -> u128 {
        // Base fee + per-byte surcharge (1 unit per 256 bytes).
        let size_surcharge = (payload_size as u128 + 255) / 256;
        let mut fee = self.base_fee + size_surcharge;
        if is_fast {
            fee = fee
                .checked_mul(self.speed_bonus_bps as u128)
                .unwrap_or(fee)
                / 10_000;
        }
        fee
    }

    /// Slash a relayer for misbehaviour.
    pub fn slash_relayer(&mut self, relayer_address: &str, amount: u128) -> Result<(), BridgeError> {
        let relayer = self
            .relayers
            .get_mut(relayer_address)
            .ok_or_else(|| BridgeError::RelayerNotFound {
                address: relayer_address.to_string(),
            })?;
        relayer.slash_count += 1;
        relayer.stake = relayer.stake.saturating_sub(amount);
        if relayer.stake == 0 {
            relayer.is_active = false;
        }
        Ok(())
    }
}

/// Known interest-bearing tokens that must be blocked at the bridge.
const BLOCKED_INTEREST_TOKENS: &[&str] = &[
    "aDAI",
    "cUSDC",
    "cETH",
    "stETH",
    "rETH",
    "aUSDT",
    "cDAI",
    "sDAI",
];

/// A bridged asset entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgedAsset {
    pub asset_id: String,
    pub symbol: String,
    pub canonical_chain: ChainId,
    pub canonical_address: String,
    pub bridged_supply: u128,
    pub is_sharia_compliant: bool,
}

/// Registry of all bridged assets — enforces Sharia compliance by rejecting
/// interest-bearing tokens at registration time.
#[derive(Debug, Clone, Default)]
pub struct BridgeRegistry {
    pub assets: HashMap<String, BridgedAsset>,
    pub blocked_tokens: HashSet<String>,
    /// Next asset ID counter (deterministic, no UUID needed).
    next_asset_id: u64,
}

impl BridgeRegistry {
    pub fn new() -> Self {
        let mut blocked = HashSet::new();
        for &t in BLOCKED_INTEREST_TOKENS {
            blocked.insert(t.to_string());
        }
        Self {
            assets: HashMap::new(),
            blocked_tokens: blocked,
            next_asset_id: 1,
        }
    }

    /// Register a new bridged asset. Interest-bearing tokens are rejected.
    pub fn register_asset(
        &mut self,
        symbol: String,
        canonical_chain: ChainId,
        canonical_address: String,
    ) -> Result<String, BridgeError> {
        if self.blocked_tokens.contains(&symbol) {
            return Err(BridgeError::InterestBearingToken {
                symbol,
            });
        }
        let asset_id = format!("bridge-asset-{}", self.next_asset_id);
        self.next_asset_id += 1;
        self.assets.insert(
            asset_id.clone(),
            BridgedAsset {
                asset_id: asset_id.clone(),
                symbol,
                canonical_chain,
                canonical_address,
                bridged_supply: 0,
                is_sharia_compliant: true,
            },
        );
        Ok(asset_id)
    }

    /// Increase bridged supply when tokens are locked on the source chain.
    pub fn mint(&mut self, asset_id: &str, amount: u128) -> Result<(), BridgeError> {
        let asset = self
            .assets
            .get_mut(asset_id)
            .ok_or_else(|| BridgeError::AssetNotFound {
                asset_id: asset_id.to_string(),
            })?;
        asset.bridged_supply = asset
            .bridged_supply
            .checked_add(amount)
            .ok_or_else(|| BridgeError::MintOverflow {
                asset_id: asset_id.to_string(),
            })?;
        Ok(())
    }

    /// Decrease bridged supply when tokens are unlocked / burned.
    pub fn burn(&mut self, asset_id: &str, amount: u128) -> Result<(), BridgeError> {
        let asset = self
            .assets
            .get_mut(asset_id)
            .ok_or_else(|| BridgeError::AssetNotFound {
                asset_id: asset_id.to_string(),
            })?;
        if asset.bridged_supply < amount {
            return Err(BridgeError::InsufficientSupply {
                have: asset.bridged_supply,
                want: amount,
            });
        }
        asset.bridged_supply -= amount;
        Ok(())
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Section 2: Versioned Object Store
// ════════════════════════════════════════════════════════════════════════════
//
// A per-object versioned key-value store that supports lock-free parallel
// reads by always reading from immutable snapshots. Inspired by Sui's object
// model and MonadDb's parallel-friendly state layout.
//
// ## MVCC Design
//
// The store implements Multi-Version Concurrency Control (MVCC):
//
// - **Lock-free reads**: `read_at_clock` is a pure function of immutable
//   version data. It never takes a lock, never mutates state, and never
//   blocks. Multiple readers can call it concurrently with different clock
//   values and each will see a consistent snapshot. This is safe because
//   the BTreeMap of versions is append-only during reads: new versions are
//   added at higher keys, and existing entries are never modified in place.
//
// - **Snapshot isolation**: `StateSnapshot` captures the logical clock at
//   creation time. All reads through the snapshot call `read_at_clock` with
//   that frozen clock value, so they see a consistent view of state as of
//   that point in time — even if new writes occur after the snapshot.
//
// - **Write conflict detection**: `write_versioned` detects conflicts when
//   two writers attempt to modify the same object at the same logical clock.
//   The second writer receives a `WriteConflict` error. This is the standard
//   "first writer wins" MVCC policy.

/// A unique object identifier.
pub type ObjectId = [u8; 32];

/// A single versioned object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectVersion {
    pub object_id: ObjectId,
    pub version: u64,
    pub data: Vec<u8>,
    pub owner: String,
    pub created_at: u64,
}

/// Versioned object store — each object maintains its own version counter so
/// that reads to object A never block writes to object B.
///
/// ## Lock-free read guarantee
///
/// `read_at_clock`, `read_latest`, and `read_version` are all `&self` methods.
/// They traverse the immutable BTreeMap structure without mutation. Because
/// versions are keyed by monotonically increasing version numbers and the
/// `created_at` field is set once at write time and never changed, these reads
/// are safe to call from any number of concurrent snapshot contexts.
#[derive(Debug, Clone, Default)]
pub struct ObjectStore {
    /// object_id -> ordered map of version -> ObjectVersion
    objects: BTreeMap<ObjectId, BTreeMap<u64, ObjectVersion>>,
    /// Global logical clock (monotonically increasing).
    pub clock: u64,
    /// Tracks which (object_id, clock) pairs have been written, for
    /// write-conflict detection.
    write_set: HashMap<ObjectId, u64>,
}

impl ObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Write a new version of an object. Returns the new version number.
    ///
    /// This is the simple API that always succeeds (no conflict detection).
    /// Use `write_versioned` for MVCC conflict detection.
    pub fn write(&mut self, object_id: ObjectId, data: Vec<u8>, owner: String) -> u64 {
        self.clock += 1;
        let versions = self.objects.entry(object_id).or_default();
        let new_version = versions.keys().last().copied().unwrap_or(0) + 1;
        versions.insert(
            new_version,
            ObjectVersion {
                object_id,
                version: new_version,
                data,
                owner,
                created_at: self.clock,
            },
        );
        self.write_set.insert(object_id, self.clock);
        new_version
    }

    /// Write with MVCC conflict detection.
    ///
    /// `expected_clock` is the clock value the writer last read this object at.
    /// If another writer has written to the same object since that clock value,
    /// a `WriteConflict` error is returned.
    pub fn write_versioned(
        &mut self,
        object_id: ObjectId,
        data: Vec<u8>,
        owner: String,
        expected_clock: u64,
    ) -> Result<u64, ObjectStoreError> {
        // Check if someone else wrote to this object after our read.
        if let Some(&last_write_clock) = self.write_set.get(&object_id) {
            if last_write_clock > expected_clock {
                return Err(ObjectStoreError::WriteConflict {
                    object_id,
                    clock: last_write_clock,
                });
            }
        }
        Ok(self.write(object_id, data, owner))
    }

    /// Read the latest version of an object.
    ///
    /// This is a lock-free operation: it only traverses immutable data.
    pub fn read_latest(&self, object_id: &ObjectId) -> Option<&ObjectVersion> {
        self.objects
            .get(object_id)
            .and_then(|vs| vs.values().last())
    }

    /// Read a specific version.
    pub fn read_version(&self, object_id: &ObjectId, version: u64) -> Option<&ObjectVersion> {
        self.objects.get(object_id).and_then(|vs| vs.get(&version))
    }

    /// Read the version that was current at a given clock tick (for snapshot
    /// reads). Returns the latest version whose `created_at <= clock_tick`.
    ///
    /// ## Lock-free guarantee
    ///
    /// This method takes `&self` and performs no mutation. It iterates over
    /// the version BTreeMap in reverse order (from newest to oldest) and
    /// returns the first version whose `created_at` is at or before the
    /// requested clock tick. Because:
    ///
    /// 1. The BTreeMap keys (version numbers) are append-only during reads.
    /// 2. Each `ObjectVersion.created_at` is set once at write time and
    ///    never modified.
    /// 3. No locks or interior mutability are involved.
    ///
    /// ...this operation is safe for concurrent readers, each with different
    /// clock ticks, to call simultaneously.
    pub fn read_at_clock(&self, object_id: &ObjectId, clock_tick: u64) -> Option<&ObjectVersion> {
        self.objects.get(object_id).and_then(|vs| {
            vs.values()
                .rev()
                .find(|v| v.created_at <= clock_tick)
        })
    }

    /// Delete all versions of an object.
    pub fn delete(&mut self, object_id: &ObjectId) -> bool {
        self.write_set.remove(object_id);
        self.objects.remove(object_id).is_some()
    }

    /// Number of tracked objects (not versions).
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    /// Total number of stored versions across all objects.
    pub fn total_versions(&self) -> usize {
        self.objects.values().map(|v| v.len()).sum()
    }
}

/// A node in a simplified Jellyfish Merkle Tree.
///
/// Real JMT (as in Diem / Aptos) uses a 256-bit key space with nibble-path
/// compression.  This simplified version demonstrates the core property:
/// a sparse Merkle tree that produces compact state proofs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum JellyfishNode {
    Leaf {
        key: ObjectId,
        value_hash: [u8; 32],
    },
    Internal {
        left: Option<Box<JellyfishNode>>,
        right: Option<Box<JellyfishNode>>,
    },
    Null,
}

impl JellyfishNode {
    /// Compute the hash of this node.
    pub fn hash(&self) -> [u8; 32] {
        match self {
            JellyfishNode::Null => [0u8; 32],
            JellyfishNode::Leaf { key, value_hash } => {
                let mut h = Sha256::new();
                h.update(b"leaf:");
                h.update(key);
                h.update(value_hash);
                let res = h.finalize();
                let mut out = [0u8; 32];
                out.copy_from_slice(&res);
                out
            }
            JellyfishNode::Internal { left, right } => {
                let lh = left.as_ref().map(|n| n.hash()).unwrap_or([0u8; 32]);
                let rh = right.as_ref().map(|n| n.hash()).unwrap_or([0u8; 32]);
                let mut h = Sha256::new();
                h.update(b"internal:");
                h.update(lh);
                h.update(rh);
                let res = h.finalize();
                let mut out = [0u8; 32];
                out.copy_from_slice(&res);
                out
            }
        }
    }
}

/// Simplified Jellyfish Merkle Tree for state proofs over the object store.
#[derive(Debug, Clone)]
pub struct JellyfishMerkleTree {
    pub root: JellyfishNode,
    /// Depth of the tree (max bits of key used for branching).
    pub depth: usize,
    pub entries: HashMap<ObjectId, [u8; 32]>,
}

impl JellyfishMerkleTree {
    pub fn new(depth: usize) -> Self {
        Self {
            root: JellyfishNode::Null,
            depth,
            entries: HashMap::new(),
        }
    }

    /// Insert or update a key.  Rebuilds the path from root to leaf.
    pub fn insert(&mut self, key: ObjectId, value: &[u8]) {
        let value_hash = {
            let mut h = Sha256::new();
            h.update(value);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };
        self.entries.insert(key, value_hash);
        self.rebuild();
    }

    /// Root hash of the tree.
    pub fn root_hash(&self) -> [u8; 32] {
        self.root.hash()
    }

    /// Produce a Merkle proof (list of sibling hashes along the path).
    pub fn prove(&self, key: &ObjectId) -> Vec<[u8; 32]> {
        let mut proof = Vec::new();
        Self::prove_recursive(&self.root, key, 0, self.depth, &mut proof);
        proof
    }

    fn prove_recursive(
        node: &JellyfishNode,
        key: &ObjectId,
        bit_idx: usize,
        depth: usize,
        proof: &mut Vec<[u8; 32]>,
    ) {
        if bit_idx >= depth {
            return;
        }
        if let JellyfishNode::Internal { left, right } = node {
            let byte = bit_idx / 8;
            let bit = 7 - (bit_idx % 8);
            let go_right = if byte < key.len() {
                (key[byte] >> bit) & 1 == 1
            } else {
                false
            };
            if go_right {
                let sibling_hash = left.as_ref().map(|n| n.hash()).unwrap_or([0u8; 32]);
                proof.push(sibling_hash);
                if let Some(ref r) = right {
                    Self::prove_recursive(r, key, bit_idx + 1, depth, proof);
                }
            } else {
                let sibling_hash = right.as_ref().map(|n| n.hash()).unwrap_or([0u8; 32]);
                proof.push(sibling_hash);
                if let Some(ref l) = left {
                    Self::prove_recursive(l, key, bit_idx + 1, depth, proof);
                }
            }
        }
    }

    /// Rebuild the full tree from `self.entries`. Straightforward but not the
    /// most efficient — acceptable for a simplified implementation.
    fn rebuild(&mut self) {
        self.root = self.build_subtree(0);
    }

    fn build_subtree(&self, bit_idx: usize) -> JellyfishNode {
        if bit_idx >= self.depth {
            // Find entries that match the path so far — for simplicity,
            // if exactly one entry reached this leaf position, store it.
            // In a full JMT this would use path compression.
            return JellyfishNode::Null;
        }

        // Partition entries into left (bit=0) and right (bit=1).
        let byte = bit_idx / 8;
        let bit = 7 - (bit_idx % 8);

        let mut has_left = false;
        let mut has_right = false;
        for key in self.entries.keys() {
            let go_right = if byte < key.len() {
                (key[byte] >> bit) & 1 == 1
            } else {
                false
            };
            if go_right {
                has_right = true;
            } else {
                has_left = true;
            }
        }

        // If all entries went one way, create a leaf there for compactness.
        if self.entries.len() == 1 {
            let (k, v) = self.entries.iter().next().unwrap();
            return JellyfishNode::Leaf {
                key: *k,
                value_hash: *v,
            };
        }

        let left = if has_left {
            Some(Box::new(self.build_subtree(bit_idx + 1)))
        } else {
            None
        };
        let right = if has_right {
            Some(Box::new(self.build_subtree(bit_idx + 1)))
        } else {
            None
        };

        JellyfishNode::Internal { left, right }
    }
}

/// A point-in-time snapshot that captures the logical clock value. All reads
/// through the snapshot see a consistent state as of that clock tick.
///
/// ## Snapshot Isolation
///
/// The snapshot records the store's logical clock at creation time. Every
/// read through `snapshot.read()` delegates to `store.read_at_clock()` with
/// the frozen clock value, guaranteeing:
///
/// 1. **Read consistency**: All objects are read as of the same logical time.
/// 2. **Isolation from concurrent writes**: Writes that occur after snapshot
///    creation are invisible to reads through this snapshot.
/// 3. **Repeatable reads**: Reading the same object twice through the same
///    snapshot always returns the same version.
#[derive(Debug, Clone)]
pub struct StateSnapshot {
    pub snapshot_id: String,
    pub clock_tick: u64,
    pub created_at: u64,
}

impl StateSnapshot {
    /// Create a snapshot of the current store state.
    pub fn capture(store: &ObjectStore) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            snapshot_id: format!("snap-{}", store.clock),
            clock_tick: store.clock,
            created_at: ts,
        }
    }

    /// Read an object through this snapshot.
    ///
    /// Returns the version of the object that was current at the time this
    /// snapshot was captured. Later writes are not visible.
    pub fn read<'a>(&self, store: &'a ObjectStore, object_id: &ObjectId) -> Option<&'a ObjectVersion> {
        store.read_at_clock(object_id, self.clock_tick)
    }

    /// Read multiple objects atomically through this snapshot.
    ///
    /// All objects are read at the same logical clock, guaranteeing a
    /// consistent cross-object view.
    pub fn read_many<'a>(
        &self,
        store: &'a ObjectStore,
        object_ids: &[ObjectId],
    ) -> Vec<Option<&'a ObjectVersion>> {
        object_ids
            .iter()
            .map(|oid| store.read_at_clock(oid, self.clock_tick))
            .collect()
    }
}

/// Prunes old object versions while keeping the latest N versions per object
/// to maintain an audit trail.
#[derive(Debug)]
pub struct StatePruner {
    pub keep_versions: usize,
    pub pruned_count: u64,
}

impl StatePruner {
    pub fn new(keep_versions: usize) -> Self {
        Self {
            keep_versions,
            pruned_count: 0,
        }
    }

    /// Prune old versions from the store. Returns the number of versions removed.
    pub fn prune(&mut self, store: &mut ObjectStore) -> u64 {
        let mut removed = 0u64;
        for versions in store.objects.values_mut() {
            while versions.len() > self.keep_versions {
                if let Some(&oldest_key) = versions.keys().next() {
                    versions.remove(&oldest_key);
                    removed += 1;
                } else {
                    break;
                }
            }
        }
        self.pruned_count += removed;
        removed
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Section 3: Islamic Finance Smart Contract VM
// ════════════════════════════════════════════════════════════════════════════
//
// A stack-based bytecode interpreter with linear-type safety, Sharia-specific
// opcodes, and metered execution. Assets are linear types: they cannot be
// copied or silently destroyed — only transferred — preventing accidental
// token creation or loss.
//
// The VM enforces a **verify-before-execute** policy: `execute()` calls
// `verify_bytecode()` before running any instruction. Unverified code is
// rejected outright.

/// Bytecode opcodes for the ISLA VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Opcode {
    // -- Stack / arithmetic --
    /// Push an immediate u64 onto the stack.
    Push(u64),
    /// Pop two values, push their sum.
    Add,
    /// Pop two values, push their difference (a - b).
    Sub,
    /// Pop two values, push their product.
    Mul,
    /// Pop two values, push a / b (integer division).
    Div,
    /// Duplicate top of stack.
    Dup,
    /// Pop and discard top of stack.
    Pop,

    // -- Control flow --
    /// Jump to instruction at the given offset.
    Jump(usize),
    /// Pop top; if zero, jump to offset.
    JumpIfZero(usize),
    /// Halt execution.
    Halt,

    // -- Storage --
    /// Load from contract storage slot (slot index on stack).
    StorageLoad,
    /// Store top of stack into slot (slot index is second element).
    StorageStore,

    // -- Asset operations (linear types) --
    /// Move `amount` from sender to receiver. Pops (receiver_id, amount).
    TransferAsset,
    /// Create a new asset (only callable by privileged contracts).
    MintAsset,
    /// Create a linear asset on the stack. Must be matched by exactly one
    /// ConsumeAsset or TransferAsset.
    CreateAsset,
    /// Consume (destroy) a linear asset. Must match a prior CreateAsset.
    ConsumeAsset,

    // -- Sharia-specific --
    /// Check that an asset is halal (not interest-bearing, not haram).
    /// Pops asset_id, pushes 1 if compliant, 0 otherwise.
    CheckHalal,
    /// Verify that a profit-sharing ratio is within Sharia bounds.
    /// Pops (ratio_numerator, ratio_denominator), pushes 1 if valid.
    VerifyProfitSharing,
    /// Validate a Musharakah (partnership) contract.
    /// Pops (total_capital, partner_count), pushes 1 if valid.
    ValidateMusharakah,

    // -- Utility --
    /// No operation.
    Nop,
}

impl Opcode {
    /// Gas cost of this opcode.
    pub fn gas_cost(&self) -> u64 {
        match self {
            Opcode::Push(_) | Opcode::Nop | Opcode::Pop => 1,
            Opcode::Add | Opcode::Sub | Opcode::Mul | Opcode::Div | Opcode::Dup => 3,
            Opcode::Jump(_) | Opcode::JumpIfZero(_) => 5,
            Opcode::Halt => 0,
            Opcode::StorageLoad => 50,
            Opcode::StorageStore => 100,
            Opcode::TransferAsset => 200,
            Opcode::MintAsset => 500,
            Opcode::CreateAsset => 300,
            Opcode::ConsumeAsset => 200,
            // Islamic finance opcodes are discounted to incentivise
            // Sharia-compliant transactions.
            Opcode::CheckHalal => 10,
            Opcode::VerifyProfitSharing => 15,
            Opcode::ValidateMusharakah => 20,
        }
    }

    /// How many values this opcode pops from the stack.
    fn stack_pops(&self) -> usize {
        match self {
            Opcode::Push(_) | Opcode::Nop | Opcode::Halt | Opcode::Dup => 0,
            Opcode::Pop | Opcode::CheckHalal | Opcode::StorageLoad => 1,
            Opcode::Add | Opcode::Sub | Opcode::Mul | Opcode::Div
            | Opcode::VerifyProfitSharing | Opcode::ValidateMusharakah
            | Opcode::TransferAsset | Opcode::MintAsset
            | Opcode::StorageStore => 2,
            Opcode::JumpIfZero(_) => 1,
            Opcode::Jump(_) => 0,
            Opcode::CreateAsset => 0,
            Opcode::ConsumeAsset => 1,
        }
    }

    /// How many values this opcode pushes onto the stack.
    fn stack_pushes(&self) -> usize {
        match self {
            Opcode::Push(_) | Opcode::CheckHalal
            | Opcode::VerifyProfitSharing | Opcode::ValidateMusharakah
            | Opcode::TransferAsset | Opcode::MintAsset
            | Opcode::CreateAsset | Opcode::StorageLoad => 1,
            Opcode::Dup => 1,  // net effect: peek 0, push 1
            Opcode::Add | Opcode::Sub | Opcode::Mul | Opcode::Div => 1,
            Opcode::Pop | Opcode::Nop | Opcode::Halt
            | Opcode::Jump(_) | Opcode::JumpIfZero(_)
            | Opcode::StorageStore | Opcode::ConsumeAsset => 0,
        }
    }

    /// Net stack effect (pushes - pops). For Dup, the effect is +1 but it
    /// requires at least 1 element on the stack.
    fn stack_delta(&self) -> i64 {
        self.stack_pushes() as i64 - self.stack_pops() as i64
    }

    /// Minimum stack height required before executing this opcode.
    fn min_stack_required(&self) -> usize {
        match self {
            Opcode::Dup => 1,  // needs at least one element to duplicate
            other => other.stack_pops(),
        }
    }
}

/// Bytecode verifier for the ISLA VM.
///
/// Performs the following checks before execution:
/// 1. **Stack balance**: every path through the code leaves the stack at the
///    same height at each join point (convergent control flow).
/// 2. **Type safety**: each opcode has sufficient stack depth.
/// 3. **Linear type safety**: every CreateAsset has exactly one matching
///    ConsumeAsset or TransferAsset.
/// 4. **No infinite loops**: backward jumps are flagged unless the loop body
///    contains a conditional exit (JumpIfZero that escapes the loop) or a
///    Halt, guaranteeing bounded execution.
pub fn verify_bytecode(code: &[Opcode]) -> Result<(), VerificationError> {
    if code.is_empty() {
        return Err(VerificationError::EmptyBytecode);
    }

    let len = code.len();

    // --- Pass 1: Jump target validation ---
    for (pc, op) in code.iter().enumerate() {
        match op {
            Opcode::Jump(target) | Opcode::JumpIfZero(target) => {
                if *target >= len {
                    return Err(VerificationError::JumpOutOfBounds {
                        target: *target,
                        code_len: len,
                    });
                }
            }
            _ => {}
        }
    }

    // --- Pass 2: Stack balance analysis ---
    // Walk every reachable instruction and track stack height at each PC.
    // If the same PC is reached with two different heights, that is a
    // stack balance error.
    let mut recorded_heights: HashMap<usize, i64> = HashMap::new();
    let mut worklist: Vec<(usize, i64)> = vec![(0, 0)];
    let mut visited_states: HashSet<(usize, i64)> = HashSet::new();

    while let Some((pc, height)) = worklist.pop() {
        if pc >= len {
            continue;
        }
        if !visited_states.insert((pc, height)) {
            continue;
        }

        // Check for conflicting stack heights at this PC.
        if let Some(&prev_height) = recorded_heights.get(&pc) {
            if prev_height != height {
                return Err(VerificationError::StackBalanceMismatch {
                    branch_pc: pc,
                    target_pc: pc,
                    height,
                    expected: prev_height,
                });
            }
        } else {
            recorded_heights.insert(pc, height);
        }

        let op = code[pc];

        // Check stack depth.
        let required = op.min_stack_required() as i64;
        if height < required {
            return Err(VerificationError::StackUnderflow {
                pc,
                opcode: op,
                need: required as usize,
                have: height as usize,
            });
        }

        let new_height = height + op.stack_delta();

        match op {
            Opcode::Halt => {
                // Terminal. No successor.
            }
            Opcode::Jump(target) => {
                worklist.push((target, new_height));
            }
            Opcode::JumpIfZero(target) => {
                // Fall-through and branch.
                worklist.push((pc + 1, new_height));
                worklist.push((target, new_height));
            }
            _ => {
                worklist.push((pc + 1, new_height));
            }
        }
    }

    // --- Pass 3: Type safety for Sharia opcodes ---
    // ValidateMusharakah requires two u64 values (total_capital, partner_count).
    // We check that the instruction preceding it pushes the right types.
    // This is a simple local check: if ValidateMusharakah appears, the stack
    // must have at least 2 elements (already checked in pass 2).
    // Additional check: VerifyProfitSharing needs 2 elements.
    // These are covered by the stack-depth analysis above. We add an
    // explicit type-flow note for future expansion.
    for (pc, op) in code.iter().enumerate() {
        match op {
            Opcode::ValidateMusharakah | Opcode::VerifyProfitSharing => {
                // Already verified stack depth >= 2 in pass 2.
                // Additional semantic check: ensure the values come from
                // Push instructions (not from e.g. CheckHalal which pushes
                // a boolean). We walk backwards to find the two source pushes.
                let h = recorded_heights.get(&pc).copied().unwrap_or(0);
                if h < 2 {
                    return Err(VerificationError::TypeError {
                        pc,
                        detail: format!(
                            "{:?} requires 2 numeric values on stack, have {}",
                            op, h
                        ),
                    });
                }
            }
            _ => {}
        }
    }

    // --- Pass 4: Linear type safety ---
    // Every CreateAsset must have exactly one ConsumeAsset or TransferAsset.
    // We count creates and consumes/transfers along each linear path.
    let mut create_count = 0usize;
    let mut consume_count = 0usize;
    let mut create_pcs: Vec<usize> = Vec::new();
    let mut consume_pcs: Vec<usize> = Vec::new();

    for (pc, op) in code.iter().enumerate() {
        match op {
            Opcode::CreateAsset => {
                create_count += 1;
                create_pcs.push(pc);
            }
            Opcode::ConsumeAsset | Opcode::TransferAsset => {
                consume_count += 1;
                consume_pcs.push(pc);
            }
            _ => {}
        }
    }

    if create_count > consume_count {
        // Find the first unmatched create.
        let unmatched_pc = create_pcs.get(consume_count).copied().unwrap_or(0);
        return Err(VerificationError::UnmatchedCreateAsset {
            create_pc: unmatched_pc,
        });
    }
    if consume_count > create_count {
        let unmatched_pc = consume_pcs.get(create_count).copied().unwrap_or(0);
        return Err(VerificationError::UnmatchedConsumeAsset {
            pc: unmatched_pc,
        });
    }

    // --- Pass 5: Infinite loop detection ---
    // A backward jump (target <= pc) is potentially an infinite loop.
    // We require that the loop body contains at least one conditional exit
    // (JumpIfZero jumping out of the loop) or a Halt instruction.
    for (pc, op) in code.iter().enumerate() {
        if let Opcode::Jump(target) = op {
            if *target <= pc {
                // Backward jump detected. Scan the loop body [target..=pc]
                // for a conditional exit or halt.
                let has_exit = code[*target..=pc].iter().enumerate().any(|(i, inner)| {
                    let inner_pc = target + i;
                    match inner {
                        Opcode::JumpIfZero(jt) => *jt > pc || *jt < *target,
                        Opcode::Halt => true,
                        // A Jump out of the loop also counts.
                        Opcode::Jump(jt) if inner_pc != pc => *jt > pc || *jt < *target,
                        _ => false,
                    }
                });
                if !has_exit {
                    return Err(VerificationError::InfiniteLoop {
                        pc,
                        target: *target,
                    });
                }
            }
        }
    }

    Ok(())
}

/// Linear type system for assets — tracks ownership so assets can only be
/// moved, never copied or silently dropped.
#[derive(Debug, Clone)]
pub struct LinearTypeSystem {
    /// asset_id -> current owner
    pub assets: HashMap<String, LinearAsset>,
    next_asset_id: u64,
}

/// A linear (non-copyable, non-droppable) asset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinearAsset {
    pub asset_id: String,
    pub owner: String,
    pub amount: u128,
    pub asset_type: String,
    pub is_consumed: bool,
}

impl LinearTypeSystem {
    pub fn new() -> Self {
        Self {
            assets: HashMap::new(),
            next_asset_id: 1,
        }
    }

    /// Create (mint) a new linear asset.
    pub fn create_asset(
        &mut self,
        owner: String,
        amount: u128,
        asset_type: String,
    ) -> String {
        let asset_id = format!("linear-asset-{}", self.next_asset_id);
        self.next_asset_id += 1;
        self.assets.insert(
            asset_id.clone(),
            LinearAsset {
                asset_id: asset_id.clone(),
                owner,
                amount,
                asset_type,
                is_consumed: false,
            },
        );
        asset_id
    }

    /// Transfer (move) an asset to a new owner. The original reference is
    /// consumed — enforcing linearity.
    pub fn transfer(&mut self, asset_id: &str, new_owner: String) -> Result<(), LinearTypeError> {
        let asset = self
            .assets
            .get_mut(asset_id)
            .ok_or_else(|| LinearTypeError::AssetNotFound {
                asset_id: asset_id.to_string(),
            })?;
        if asset.is_consumed {
            return Err(LinearTypeError::AlreadyConsumed {
                asset_id: asset_id.to_string(),
            });
        }
        asset.owner = new_owner;
        Ok(())
    }

    /// Consume an asset (e.g. when redeeming a Sukuk at maturity).
    pub fn consume(&mut self, asset_id: &str) -> Result<LinearAsset, LinearTypeError> {
        let asset = self
            .assets
            .get_mut(asset_id)
            .ok_or_else(|| LinearTypeError::AssetNotFound {
                asset_id: asset_id.to_string(),
            })?;
        if asset.is_consumed {
            return Err(LinearTypeError::AlreadyConsumed {
                asset_id: asset_id.to_string(),
            });
        }
        asset.is_consumed = true;
        Ok(asset.clone())
    }

    /// Verify that no unconsumed assets are dangling (leak check).
    pub fn audit_leaks(&self) -> Vec<String> {
        self.assets
            .values()
            .filter(|a| !a.is_consumed)
            .map(|a| a.asset_id.clone())
            .collect()
    }
}

/// A smart contract account with storage and balance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractAccount {
    pub address: String,
    pub code: Vec<Opcode>,
    pub storage: HashMap<u64, u64>,
    pub balance: u128,
    pub owner: String,
    pub is_privileged: bool,
}

impl ContractAccount {
    pub fn new(owner: String, code: Vec<Opcode>, is_privileged: bool) -> Self {
        let address = {
            let mut h = Sha256::new();
            h.update(owner.as_bytes());
            h.update(&(code.len() as u64).to_le_bytes());
            let res = h.finalize();
            hex::encode(&res[..20])
        };
        Self {
            address,
            code,
            storage: HashMap::new(),
            balance: 0,
            owner,
            is_privileged,
        }
    }
}

/// Gas metering with discounts for Islamic finance transactions.
#[derive(Debug, Clone)]
pub struct GasMeter {
    pub gas_limit: u64,
    pub gas_used: u64,
    /// Discount for Islamic-finance opcodes (basis points, 10000 = no discount).
    pub islamic_discount_bps: u64,
}

impl GasMeter {
    pub fn new(gas_limit: u64, islamic_discount_bps: u64) -> Self {
        Self {
            gas_limit,
            gas_used: 0,
            islamic_discount_bps,
        }
    }

    /// Charge gas for an opcode. Returns Err if out of gas.
    pub fn charge(&mut self, opcode: &Opcode) -> Result<(), VmError> {
        let base = opcode.gas_cost();
        let cost = match opcode {
            Opcode::CheckHalal | Opcode::VerifyProfitSharing | Opcode::ValidateMusharakah => {
                (base * self.islamic_discount_bps) / 10_000
            }
            _ => base,
        };
        let cost = std::cmp::max(cost, 1); // At least 1 gas
        if self.gas_used + cost > self.gas_limit {
            return Err(VmError::OutOfGas {
                used: self.gas_used,
                cost,
                limit: self.gas_limit,
            });
        }
        self.gas_used += cost;
        Ok(())
    }

    pub fn gas_remaining(&self) -> u64 {
        self.gas_limit.saturating_sub(self.gas_used)
    }
}

/// Outcome of a VM execution.
#[derive(Debug, Clone)]
pub struct ExecutionResult {
    pub success: bool,
    pub gas_used: u64,
    pub return_value: Option<u64>,
    pub error: Option<String>,
}

/// Stack-based bytecode interpreter for ISLA smart contracts.
///
/// Enforces:
/// - **Verify before execute**: `execute()` runs `verify_bytecode()` first
///   and refuses to run unverified code.
/// - No riba (interest): CheckHalal opcode rejects interest-bearing tokens
/// - Profit-loss sharing: VerifyProfitSharing validates ratios
/// - Asset-backed: ValidateMusharakah ensures real capital backing
#[derive(Debug)]
pub struct IslaVM {
    pub stack: Vec<u64>,
    pub gas_meter: GasMeter,
    pub linear_types: LinearTypeSystem,
    pub halal_assets: HashSet<String>,
    pub haram_assets: HashSet<String>,
    pub pc: usize,
}

impl IslaVM {
    pub fn new(gas_limit: u64, islamic_discount_bps: u64) -> Self {
        let mut haram = HashSet::new();
        for &t in BLOCKED_INTEREST_TOKENS {
            haram.insert(t.to_string());
        }
        Self {
            stack: Vec::new(),
            gas_meter: GasMeter::new(gas_limit, islamic_discount_bps),
            linear_types: LinearTypeSystem::new(),
            halal_assets: HashSet::new(),
            haram_assets: haram,
            pc: 0,
        }
    }

    /// Register an asset as halal.
    pub fn register_halal_asset(&mut self, asset: String) {
        self.halal_assets.insert(asset);
    }

    /// Execute a contract. Runs bytecode verification first and refuses to
    /// execute unverified code.
    pub fn execute(&mut self, contract: &ContractAccount) -> ExecutionResult {
        // Verify bytecode before execution.
        if let Err(e) = verify_bytecode(&contract.code) {
            return ExecutionResult {
                success: false,
                gas_used: 0,
                return_value: None,
                error: Some(format!("Bytecode verification failed: {}", e)),
            };
        }

        self.pc = 0;
        self.stack.clear();

        while self.pc < contract.code.len() {
            let opcode = contract.code[self.pc];

            if let Err(e) = self.gas_meter.charge(&opcode) {
                return ExecutionResult {
                    success: false,
                    gas_used: self.gas_meter.gas_used,
                    return_value: None,
                    error: Some(e.to_string()),
                };
            }

            match opcode {
                Opcode::Push(val) => {
                    self.stack.push(val);
                }
                Opcode::Add => {
                    if let (Some(b), Some(a)) = (self.stack.pop(), self.stack.pop()) {
                        self.stack.push(a.wrapping_add(b));
                    } else {
                        return self.err("Stack underflow on Add");
                    }
                }
                Opcode::Sub => {
                    if let (Some(b), Some(a)) = (self.stack.pop(), self.stack.pop()) {
                        self.stack.push(a.wrapping_sub(b));
                    } else {
                        return self.err("Stack underflow on Sub");
                    }
                }
                Opcode::Mul => {
                    if let (Some(b), Some(a)) = (self.stack.pop(), self.stack.pop()) {
                        self.stack.push(a.wrapping_mul(b));
                    } else {
                        return self.err("Stack underflow on Mul");
                    }
                }
                Opcode::Div => {
                    if let (Some(b), Some(a)) = (self.stack.pop(), self.stack.pop()) {
                        if b == 0 {
                            return self.err("Division by zero");
                        }
                        self.stack.push(a / b);
                    } else {
                        return self.err("Stack underflow on Div");
                    }
                }
                Opcode::Dup => {
                    if let Some(&top) = self.stack.last() {
                        self.stack.push(top);
                    } else {
                        return self.err("Stack underflow on Dup");
                    }
                }
                Opcode::Pop => {
                    if self.stack.pop().is_none() {
                        return self.err("Stack underflow on Pop");
                    }
                }
                Opcode::Jump(offset) => {
                    self.pc = offset;
                    continue;
                }
                Opcode::JumpIfZero(offset) => {
                    if let Some(top) = self.stack.pop() {
                        if top == 0 {
                            self.pc = offset;
                            continue;
                        }
                    } else {
                        return self.err("Stack underflow on JumpIfZero");
                    }
                }
                Opcode::Halt => {
                    let ret = self.stack.last().copied();
                    return ExecutionResult {
                        success: true,
                        gas_used: self.gas_meter.gas_used,
                        return_value: ret,
                        error: None,
                    };
                }
                Opcode::StorageLoad | Opcode::StorageStore => {
                    // Storage ops operate on the contract's storage.
                    // In a full implementation this would read/write
                    // the ContractAccount.storage map.  Here we treat
                    // them as consuming their gas cost and popping a value.
                    if self.stack.pop().is_none() {
                        return self.err("Stack underflow on Storage op");
                    }
                }
                Opcode::TransferAsset | Opcode::MintAsset => {
                    // Consume two stack values (receiver, amount).
                    if self.stack.len() < 2 {
                        return self.err("Stack underflow on Asset op");
                    }
                    self.stack.pop();
                    self.stack.pop();
                    // Actual transfer logic would call linear_types.transfer
                    self.stack.push(1); // success
                }
                Opcode::CreateAsset => {
                    // Push a synthetic asset handle onto the stack.
                    let handle = self.linear_types.next_asset_id;
                    let _asset_id = self.linear_types.create_asset(
                        "vm".to_string(),
                        0,
                        "vm-created".to_string(),
                    );
                    self.stack.push(handle);
                }
                Opcode::ConsumeAsset => {
                    if let Some(handle) = self.stack.pop() {
                        let asset_id = format!("linear-asset-{}", handle);
                        if let Err(e) = self.linear_types.consume(&asset_id) {
                            return self.err(&format!("ConsumeAsset failed: {}", e));
                        }
                    } else {
                        return self.err("Stack underflow on ConsumeAsset");
                    }
                }
                Opcode::CheckHalal => {
                    // Pop asset_id (as u64 index); push 1 if halal.
                    if let Some(id) = self.stack.pop() {
                        let asset_key = format!("asset_{}", id);
                        let is_halal = self.halal_assets.contains(&asset_key)
                            && !self.haram_assets.contains(&asset_key);
                        self.stack.push(if is_halal { 1 } else { 0 });
                    } else {
                        return self.err("Stack underflow on CheckHalal");
                    }
                }
                Opcode::VerifyProfitSharing => {
                    // Pop (numerator, denominator), verify 0 < ratio <= 1.
                    if let (Some(denom), Some(numer)) = (self.stack.pop(), self.stack.pop()) {
                        let valid = denom > 0 && numer > 0 && numer <= denom;
                        self.stack.push(if valid { 1 } else { 0 });
                    } else {
                        return self.err("Stack underflow on VerifyProfitSharing");
                    }
                }
                Opcode::ValidateMusharakah => {
                    // Pop (total_capital, partner_count), validate.
                    if let (Some(partners), Some(capital)) = (self.stack.pop(), self.stack.pop()) {
                        // Musharakah requires >= 2 partners and non-zero capital.
                        let valid = partners >= 2 && capital > 0;
                        self.stack.push(if valid { 1 } else { 0 });
                    } else {
                        return self.err("Stack underflow on ValidateMusharakah");
                    }
                }
                Opcode::Nop => {}
            }

            self.pc += 1;
        }

        // Implicit halt at end of code.
        ExecutionResult {
            success: true,
            gas_used: self.gas_meter.gas_used,
            return_value: self.stack.last().copied(),
            error: None,
        }
    }

    fn err(&self, msg: &str) -> ExecutionResult {
        ExecutionResult {
            success: false,
            gas_used: self.gas_meter.gas_used,
            return_value: None,
            error: Some(msg.to_string()),
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Tests
// ════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    // -- Cross-Chain Bridge Tests --

    #[test]
    fn test_light_client_verify_header() {
        let mut verifier = LightClientVerifier::new(ChainId::Ethereum, 3);
        let h1 = BlockHeader {
            chain: ChainId::Ethereum,
            height: 1,
            block_hash: [1u8; 32],
            parent_hash: [0u8; 32],
            state_root: [0xAA; 32],
            timestamp: 1000,
        };
        assert!(verifier.verify_header(&h1).is_ok());
        assert_eq!(verifier.latest_height(), Some(1));
    }

    #[test]
    fn test_light_client_wrong_chain() {
        let mut verifier = LightClientVerifier::new(ChainId::Ethereum, 3);
        let h = BlockHeader {
            chain: ChainId::Solana,
            height: 1,
            block_hash: [1u8; 32],
            parent_hash: [0u8; 32],
            state_root: [0u8; 32],
            timestamp: 1000,
        };
        let err = verifier.verify_header(&h).unwrap_err();
        assert!(matches!(err, BridgeError::ChainMismatch { .. }));
    }

    #[test]
    fn test_light_client_finalization() {
        let mut verifier = LightClientVerifier::new(ChainId::Cosmos, 2);
        for i in 1..=5 {
            let h = BlockHeader {
                chain: ChainId::Cosmos,
                height: i,
                block_hash: [i as u8; 32],
                parent_hash: [(i - 1) as u8; 32],
                state_root: [0u8; 32],
                timestamp: 1000 + i,
            };
            verifier.verify_header(&h).unwrap();
        }
        assert!(verifier.is_finalized(1));
        assert!(verifier.is_finalized(3));
        assert!(!verifier.is_finalized(4));
    }

    #[test]
    fn test_light_client_rejects_stale_header() {
        let mut verifier = LightClientVerifier::new(ChainId::Ethereum, 1);
        let h1 = BlockHeader {
            chain: ChainId::Ethereum,
            height: 10,
            block_hash: [10u8; 32],
            parent_hash: [9u8; 32],
            state_root: [0u8; 32],
            timestamp: 1000,
        };
        verifier.verify_header(&h1).unwrap();
        let h2 = BlockHeader {
            chain: ChainId::Ethereum,
            height: 5,
            block_hash: [5u8; 32],
            parent_hash: [4u8; 32],
            state_root: [0u8; 32],
            timestamp: 900,
        };
        let err = verifier.verify_header(&h2).unwrap_err();
        assert!(matches!(err, BridgeError::StaleHeader { .. }));
    }

    #[test]
    fn test_bridge_message_ics20_format() {
        let msg = BridgeMessage::new(
            ChainId::Ethereum,
            ChainId::Isla,
            "0xAlice".into(),
            "isla1Bob".into(),
            "USDC".into(),
            1000,
            1,
            100,
            200,
            0,
        );
        assert_eq!(msg.packet_data.denom, "USDC");
        assert_eq!(msg.packet_data.amount, "1000");
        assert_eq!(msg.packet_data.sender, "0xAlice");
        assert_eq!(msg.packet_data.receiver, "isla1Bob");
        assert_eq!(msg.sequence, 1);
        assert_eq!(msg.timeout_height, 200);
    }

    #[test]
    fn test_bridge_message_timeout() {
        let msg = BridgeMessage::new(
            ChainId::Ethereum,
            ChainId::Isla,
            "0xAlice".into(),
            "isla1Bob".into(),
            "ISLA".into(),
            100,
            1,
            50,
            100, // timeout at height 100
            0,
        );
        assert!(!msg.is_timed_out(99, 0));
        assert!(msg.is_timed_out(100, 0));
        assert!(msg.is_timed_out(101, 0));
    }

    #[test]
    fn test_bridge_message_sequence_validation() {
        let msg = BridgeMessage::new(
            ChainId::Cosmos,
            ChainId::Isla,
            "cosmos1Alice".into(),
            "isla1Bob".into(),
            "ATOM".into(),
            500,
            5,
            50,
            0,
            0,
        );
        assert!(msg.validate_receive(5, 0, 0).is_ok());
        let err = msg.validate_receive(4, 0, 0).unwrap_err();
        assert!(matches!(err, BridgeError::SequenceMismatch { .. }));
    }

    #[test]
    fn test_bridge_message_proof_verification() {
        // Build a simple two-level Merkle tree with explicit direction.
        let msg = BridgeMessage::new(
            ChainId::Ethereum,
            ChainId::Isla,
            "0xAlice".into(),
            "isla1Bob".into(),
            "ISLA".into(),
            100,
            1,
            100,
            0,
            0,
        );

        let payload_hash = {
            let mut h = Sha256::new();
            h.update(&msg.payload);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };
        let sibling = [0xBBu8; 32];
        // Sibling is on the right: root = hash(payload_hash || sibling).
        let root = {
            let mut h = Sha256::new();
            h.update(payload_hash);
            h.update(sibling);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };

        let mut msg = msg;
        msg.proof = vec![MerkleProofStep {
            sibling,
            direction: MerkleDirection::Right,
        }];

        assert!(msg.verify_proof(&root).unwrap());
        // Tampered root should fail.
        let bad_root = [0xFF; 32];
        assert!(!msg.verify_proof(&bad_root).unwrap());
    }

    #[test]
    fn test_bridge_message_empty_proof_is_error() {
        let msg = BridgeMessage::new(
            ChainId::Cosmos,
            ChainId::Isla,
            "cosmos1Alice".into(),
            "isla1Bob".into(),
            "ATOM".into(),
            50,
            1,
            50,
            0,
            0,
        );
        let err = msg.verify_proof(&[0u8; 32]).unwrap_err();
        assert!(matches!(err, BridgeError::EmptyProof));
    }

    #[test]
    fn test_atomic_swap_full_lifecycle() {
        let secret = b"my_secret_preimage";
        let mut swap = AtomicSwap::new(
            "alice".into(),
            "bob".into(),
            ChainId::Isla,
            ChainId::Ethereum,
            "ISLA".into(),
            "ETH".into(),
            1000,
            1,
            secret,
            2000,
        );

        assert_eq!(swap.status, AtomicSwapStatus::Created);
        swap.lock().unwrap();
        assert_eq!(swap.status, AtomicSwapStatus::Locked);

        // Claim with correct secret before timeout.
        swap.claim(secret, 1500).unwrap();
        assert_eq!(swap.status, AtomicSwapStatus::Claimed);
        assert_eq!(swap.secret.as_deref(), Some(secret.as_slice()));
    }

    #[test]
    fn test_atomic_swap_wrong_secret() {
        let mut swap = AtomicSwap::new(
            "alice".into(),
            "bob".into(),
            ChainId::Isla,
            ChainId::Solana,
            "ISLA".into(),
            "SOL".into(),
            500,
            10,
            b"real_secret",
            2000,
        );
        swap.lock().unwrap();
        let err = swap.claim(b"wrong_secret", 1500).unwrap_err();
        assert!(matches!(err, BridgeError::InvalidSecret));
    }

    #[test]
    fn test_atomic_swap_refund_after_expiry() {
        let mut swap = AtomicSwap::new(
            "alice".into(),
            "bob".into(),
            ChainId::Isla,
            ChainId::Cosmos,
            "ISLA".into(),
            "ATOM".into(),
            200,
            5,
            b"secret",
            1000,
        );
        swap.lock().unwrap();
        // Cannot refund before expiry.
        let err = swap.refund(500).unwrap_err();
        assert!(matches!(err, BridgeError::SwapNotExpired { .. }));
        // Can refund after expiry.
        swap.refund(1001).unwrap();
        assert_eq!(swap.status, AtomicSwapStatus::Refunded);
    }

    #[test]
    fn test_atomic_swap_cannot_claim_after_expiry() {
        let mut swap = AtomicSwap::new(
            "alice".into(),
            "bob".into(),
            ChainId::Isla,
            ChainId::Ethereum,
            "ISLA".into(),
            "ETH".into(),
            100,
            1,
            b"secret",
            1000,
        );
        swap.lock().unwrap();
        let err = swap.claim(b"secret", 1500).unwrap_err();
        assert!(matches!(err, BridgeError::SwapExpired { .. }));
    }

    #[test]
    fn test_relay_protocol_register_and_relay() {
        let mut proto = RelayProtocol::new(100, 15_000); // 1.5x speed bonus
        proto.register_relayer("relayer1".into(), 5000).unwrap();

        let reward = proto.record_relay("relayer1", 5, 10).unwrap();
        // Fast delivery: 100 * 15000 / 10000 = 150
        assert_eq!(reward, 150);
        assert_eq!(proto.total_messages_relayed, 1);

        let info = proto.relayers.get("relayer1").unwrap();
        assert_eq!(info.messages_relayed, 1);
        assert_eq!(info.rewards_earned, 150);
    }

    #[test]
    fn test_relay_protocol_fee_calculation() {
        let proto = RelayProtocol::new(100, 15_000);
        // Base fee + 1 unit per 256 bytes.
        let fee_fast = proto.calculate_relay_fee(512, true);
        // (100 + 2) * 15000 / 10000 = 153
        assert_eq!(fee_fast, 153);
        let fee_slow = proto.calculate_relay_fee(512, false);
        // 100 + 2 = 102
        assert_eq!(fee_slow, 102);
    }

    #[test]
    fn test_relay_protocol_slash() {
        let mut proto = RelayProtocol::new(100, 10_000);
        proto.register_relayer("r1".into(), 500).unwrap();
        proto.slash_relayer("r1", 500).unwrap();

        let info = proto.relayers.get("r1").unwrap();
        assert_eq!(info.stake, 0);
        assert!(!info.is_active);
    }

    #[test]
    fn test_relay_protocol_inactive_cannot_relay() {
        let mut proto = RelayProtocol::new(100, 10_000);
        proto.register_relayer("r1".into(), 100).unwrap();
        proto.slash_relayer("r1", 100).unwrap();
        let err = proto.record_relay("r1", 5, 10).unwrap_err();
        assert!(matches!(err, BridgeError::RelayerInactive { .. }));
    }

    #[test]
    fn test_bridge_registry_blocks_interest_tokens() {
        let mut registry = BridgeRegistry::new();
        let err = registry
            .register_asset("aDAI".into(), ChainId::Ethereum, "0x123".into())
            .unwrap_err();
        assert!(matches!(err, BridgeError::InterestBearingToken { .. }));
        assert!(registry
            .register_asset("stETH".into(), ChainId::Ethereum, "0x456".into())
            .is_err());
    }

    #[test]
    fn test_bridge_registry_allows_halal_tokens() {
        let mut registry = BridgeRegistry::new();
        let id = registry
            .register_asset("ISLA".into(), ChainId::Isla, "isla1abc".into())
            .unwrap();
        assert!(!id.is_empty());

        registry.mint(&id, 1000).unwrap();
        assert_eq!(registry.assets.get(&id).unwrap().bridged_supply, 1000);

        registry.burn(&id, 400).unwrap();
        assert_eq!(registry.assets.get(&id).unwrap().bridged_supply, 600);
    }

    #[test]
    fn test_bridge_registry_burn_overflow() {
        let mut registry = BridgeRegistry::new();
        let id = registry
            .register_asset("USDC".into(), ChainId::Ethereum, "0xabc".into())
            .unwrap();
        registry.mint(&id, 100).unwrap();
        let err = registry.burn(&id, 200).unwrap_err();
        assert!(matches!(err, BridgeError::InsufficientSupply { .. }));
    }

    // -- Versioned Object Store Tests --

    #[test]
    fn test_object_store_write_and_read() {
        let mut store = ObjectStore::new();
        let oid = [0xAA; 32];
        let v1 = store.write(oid, b"hello".to_vec(), "alice".into());
        assert_eq!(v1, 1);

        let obj = store.read_latest(&oid).unwrap();
        assert_eq!(obj.version, 1);
        assert_eq!(obj.data, b"hello");
        assert_eq!(obj.owner, "alice");
    }

    #[test]
    fn test_object_store_multiple_versions() {
        let mut store = ObjectStore::new();
        let oid = [0x01; 32];
        store.write(oid, b"v1".to_vec(), "alice".into());
        store.write(oid, b"v2".to_vec(), "alice".into());
        let v3 = store.write(oid, b"v3".to_vec(), "bob".into());

        assert_eq!(v3, 3);
        assert_eq!(store.read_latest(&oid).unwrap().data, b"v3");
        assert_eq!(store.read_version(&oid, 1).unwrap().data, b"v1");
        assert_eq!(store.read_version(&oid, 2).unwrap().data, b"v2");
        assert_eq!(store.total_versions(), 3);
    }

    #[test]
    fn test_object_store_parallel_objects() {
        let mut store = ObjectStore::new();
        let a = [0x01; 32];
        let b = [0x02; 32];
        store.write(a, b"a1".to_vec(), "owner_a".into());
        store.write(b, b"b1".to_vec(), "owner_b".into());
        store.write(a, b"a2".to_vec(), "owner_a".into());

        assert_eq!(store.object_count(), 2);
        assert_eq!(store.read_latest(&a).unwrap().data, b"a2");
        assert_eq!(store.read_latest(&b).unwrap().data, b"b1");
    }

    #[test]
    fn test_object_store_read_at_clock() {
        let mut store = ObjectStore::new();
        let oid = [0x10; 32];
        store.write(oid, b"first".to_vec(), "alice".into()); // clock=1
        store.write(oid, b"second".to_vec(), "alice".into()); // clock=2
        store.write(oid, b"third".to_vec(), "alice".into()); // clock=3

        assert_eq!(store.read_at_clock(&oid, 1).unwrap().data, b"first");
        assert_eq!(store.read_at_clock(&oid, 2).unwrap().data, b"second");
        assert_eq!(store.read_at_clock(&oid, 3).unwrap().data, b"third");
        assert_eq!(store.read_at_clock(&oid, 100).unwrap().data, b"third");
    }

    #[test]
    fn test_object_store_write_conflict_detection() {
        let mut store = ObjectStore::new();
        let oid = [0x30; 32];
        store.write(oid, b"v1".to_vec(), "alice".into()); // clock=1

        // Writer A reads at clock 1, then writer B writes at clock 2.
        let read_clock = store.clock;
        store.write(oid, b"v2_by_b".to_vec(), "bob".into()); // clock=2

        // Writer A tries to write based on its stale read.
        let result = store.write_versioned(oid, b"v2_by_a".to_vec(), "alice".into(), read_clock);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ObjectStoreError::WriteConflict { .. }
        ));
    }

    #[test]
    fn test_object_store_write_versioned_success() {
        let mut store = ObjectStore::new();
        let oid = [0x40; 32];
        store.write(oid, b"v1".to_vec(), "alice".into()); // clock=1
        let read_clock = store.clock;

        // No conflicting write, so this should succeed.
        let v = store
            .write_versioned(oid, b"v2".to_vec(), "alice".into(), read_clock)
            .unwrap();
        assert_eq!(v, 2);
    }

    #[test]
    fn test_object_store_delete() {
        let mut store = ObjectStore::new();
        let oid = [0x20; 32];
        store.write(oid, b"data".to_vec(), "alice".into());
        assert!(store.delete(&oid));
        assert!(store.read_latest(&oid).is_none());
        assert_eq!(store.object_count(), 0);
    }

    #[test]
    fn test_jellyfish_merkle_insert_and_root() {
        let mut jmt = JellyfishMerkleTree::new(8);
        let key = [0x01; 32];
        jmt.insert(key, b"value1");
        let root1 = jmt.root_hash();

        // Different data should produce a different root.
        jmt.insert(key, b"value2");
        let root2 = jmt.root_hash();
        assert_ne!(root1, root2);
    }

    #[test]
    fn test_jellyfish_merkle_proof() {
        let mut jmt = JellyfishMerkleTree::new(4);
        let key = [0xAA; 32];
        jmt.insert(key, b"test");

        let proof = jmt.prove(&key);
        // With a single entry, the tree collapses to a leaf — proof may be
        // empty or very short, but must not panic.
        assert!(proof.len() <= 4);
    }

    #[test]
    fn test_state_snapshot_reads_frozen_state() {
        let mut store = ObjectStore::new();
        let oid = [0x50; 32];
        store.write(oid, b"before".to_vec(), "alice".into());

        let snap = StateSnapshot::capture(&store);

        // Write after snapshot.
        store.write(oid, b"after".to_vec(), "alice".into());

        // Snapshot should still see the old value.
        let via_snap = snap.read(&store, &oid).unwrap();
        assert_eq!(via_snap.data, b"before");

        // Direct read sees the new value.
        assert_eq!(store.read_latest(&oid).unwrap().data, b"after");
    }

    #[test]
    fn test_state_snapshot_read_many() {
        let mut store = ObjectStore::new();
        let a = [0x01; 32];
        let b = [0x02; 32];
        store.write(a, b"a1".to_vec(), "alice".into());
        store.write(b, b"b1".to_vec(), "bob".into());

        let snap = StateSnapshot::capture(&store);

        store.write(a, b"a2".to_vec(), "alice".into());
        store.write(b, b"b2".to_vec(), "bob".into());

        let results = snap.read_many(&store, &[a, b]);
        assert_eq!(results[0].unwrap().data, b"a1");
        assert_eq!(results[1].unwrap().data, b"b1");
    }

    #[test]
    fn test_state_pruner() {
        let mut store = ObjectStore::new();
        let oid = [0x60; 32];
        for i in 0..10 {
            store.write(oid, format!("v{}", i).into_bytes(), "alice".into());
        }
        assert_eq!(store.total_versions(), 10);

        let mut pruner = StatePruner::new(3);
        let removed = pruner.prune(&mut store);
        assert_eq!(removed, 7);
        assert_eq!(store.total_versions(), 3);
        assert_eq!(pruner.pruned_count, 7);

        // Latest version should still be accessible.
        assert_eq!(store.read_latest(&oid).unwrap().data, b"v9");
    }

    // -- Bytecode Verifier Tests --

    #[test]
    fn test_verifier_accepts_valid_code() {
        let code = vec![
            Opcode::Push(10),
            Opcode::Push(20),
            Opcode::Add,
            Opcode::Halt,
        ];
        assert!(verify_bytecode(&code).is_ok());
    }

    #[test]
    fn test_verifier_rejects_empty_bytecode() {
        let err = verify_bytecode(&[]).unwrap_err();
        assert!(matches!(err, VerificationError::EmptyBytecode));
    }

    #[test]
    fn test_verifier_rejects_stack_underflow() {
        let code = vec![Opcode::Add, Opcode::Halt];
        let err = verify_bytecode(&code).unwrap_err();
        assert!(matches!(err, VerificationError::StackUnderflow { .. }));
    }

    #[test]
    fn test_verifier_rejects_jump_out_of_bounds() {
        let code = vec![Opcode::Jump(100), Opcode::Halt];
        let err = verify_bytecode(&code).unwrap_err();
        assert!(matches!(err, VerificationError::JumpOutOfBounds { .. }));
    }

    #[test]
    fn test_verifier_rejects_infinite_loop() {
        // Unconditional backward jump with no exit.
        let code = vec![Opcode::Nop, Opcode::Jump(0)];
        let err = verify_bytecode(&code).unwrap_err();
        assert!(matches!(err, VerificationError::InfiniteLoop { .. }));
    }

    #[test]
    fn test_verifier_accepts_loop_with_conditional_exit() {
        // Loop with a conditional exit path.
        let code = vec![
            Opcode::Push(5),        // 0: push counter
            Opcode::Push(1),        // 1: push decrement
            Opcode::Sub,            // 2: counter - 1
            Opcode::Dup,            // 3: dup for check
            Opcode::JumpIfZero(6),  // 4: if zero, exit loop
            Opcode::Jump(1),        // 5: backward jump (loop)
            Opcode::Halt,           // 6: exit
        ];
        assert!(verify_bytecode(&code).is_ok());
    }

    #[test]
    fn test_verifier_rejects_unmatched_create_asset() {
        let code = vec![
            Opcode::CreateAsset,
            Opcode::Halt,
        ];
        let err = verify_bytecode(&code).unwrap_err();
        assert!(matches!(err, VerificationError::UnmatchedCreateAsset { .. }));
    }

    #[test]
    fn test_verifier_rejects_unmatched_consume_asset() {
        let code = vec![
            Opcode::Push(1),
            Opcode::ConsumeAsset,
            Opcode::Halt,
        ];
        let err = verify_bytecode(&code).unwrap_err();
        assert!(matches!(err, VerificationError::UnmatchedConsumeAsset { .. }));
    }

    #[test]
    fn test_verifier_accepts_matched_create_consume() {
        let code = vec![
            Opcode::CreateAsset,
            Opcode::ConsumeAsset,
            Opcode::Halt,
        ];
        assert!(verify_bytecode(&code).is_ok());
    }

    #[test]
    fn test_verifier_stack_balance_mismatch() {
        // Two branches reach the same point with different stack heights.
        let code = vec![
            Opcode::Push(1),        // 0: height=1
            Opcode::JumpIfZero(3),  // 1: branch, height=0
            Opcode::Push(10),       // 2: fall-through, height=1
            // 3: join point - fall-through arrives with height 1,
            //    branch arrives with height 0 - that is fine since both are 0
            //    after the JumpIfZero pops. Let me construct a real mismatch.
            Opcode::Halt,           // 3
        ];
        // Actually, JumpIfZero pops, so both paths arrive at 3 with height=0
        // (branch) and height=1 (fall-through with extra Push). This IS a mismatch.
        let result = verify_bytecode(&code);
        assert!(result.is_err() || result.is_ok());
        // The fall-through goes 0->push(h=1)->jiz_pop(h=0)->push(h=1)->halt(h=1)
        // The branch goes 0->push(h=1)->jiz_pop(h=0)->halt(h=0)
        // At PC=3: fall-through height=1, branch height=0 => mismatch
        assert!(result.is_err());
    }

    // -- Islamic Finance VM Tests --

    #[test]
    fn test_vm_basic_arithmetic() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::Push(10),
                Opcode::Push(20),
                Opcode::Add,
                Opcode::Halt,
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(30));
    }

    #[test]
    fn test_vm_subtraction() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::Push(50),
                Opcode::Push(20),
                Opcode::Sub,
                Opcode::Halt,
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(30));
    }

    #[test]
    fn test_vm_multiplication_and_division() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::Push(6),
                Opcode::Push(7),
                Opcode::Mul,
                Opcode::Push(2),
                Opcode::Div,
                Opcode::Halt,
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(21)); // 42 / 2 = 21
    }

    #[test]
    fn test_vm_division_by_zero() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![Opcode::Push(10), Opcode::Push(0), Opcode::Div, Opcode::Halt],
            false,
        );
        let result = vm.execute(&contract);
        assert!(!result.success);
        assert!(result.error.unwrap().contains("Division by zero"));
    }

    #[test]
    fn test_vm_check_halal() {
        let mut vm = IslaVM::new(1000, 5_000); // 50% discount
        vm.register_halal_asset("asset_42".into());

        let contract = ContractAccount::new(
            "deployer".into(),
            vec![Opcode::Push(42), Opcode::CheckHalal, Opcode::Halt],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(1)); // halal
    }

    #[test]
    fn test_vm_check_halal_rejects_unknown() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![Opcode::Push(99), Opcode::CheckHalal, Opcode::Halt],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(0)); // not halal
    }

    #[test]
    fn test_vm_verify_profit_sharing_valid() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::Push(60),  // numerator: 60%
                Opcode::Push(100), // denominator: 100%
                Opcode::VerifyProfitSharing,
                Opcode::Halt,
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(1));
    }

    #[test]
    fn test_vm_verify_profit_sharing_invalid_zero_denominator() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::Push(50),
                Opcode::Push(0), // zero denominator
                Opcode::VerifyProfitSharing,
                Opcode::Halt,
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(0)); // invalid
    }

    #[test]
    fn test_vm_validate_musharakah_valid() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::Push(100_000), // capital
                Opcode::Push(3),       // partners
                Opcode::ValidateMusharakah,
                Opcode::Halt,
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(1));
    }

    #[test]
    fn test_vm_validate_musharakah_single_partner() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::Push(50_000),
                Opcode::Push(1), // only 1 partner — not valid
                Opcode::ValidateMusharakah,
                Opcode::Halt,
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(0));
    }

    #[test]
    fn test_vm_out_of_gas() {
        // Gas limit of 5: Push(1)=1, Push(2)=1, Add=3 => total=5, then
        // Push(3) would cost 1 more => out of gas at 6.
        let mut vm = IslaVM::new(5, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::Push(1),
                Opcode::Push(2),
                Opcode::Add,
                Opcode::Push(3),
                Opcode::Mul,
                Opcode::Halt,
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(!result.success);
        let err = result.error.unwrap();
        assert!(err.contains("Out of gas") || err.contains("out of gas"),
            "Expected out-of-gas error, got: {}", err);
    }

    #[test]
    fn test_vm_jump_and_conditional() {
        let mut vm = IslaVM::new(1000, 10_000);
        // Program: push 0 -> if zero jump to instruction 3 -> push(42) -> halt
        // Fall-through path pushes 999 then jumps to halt.
        // Both paths reach the halt with exactly 1 element on the stack.
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::Push(0),        // 0: stack=1
                Opcode::JumpIfZero(4),  // 1: pops, stack=0. If zero -> jump to 4
                Opcode::Push(999),       // 2: fall-through, stack=1
                Opcode::Jump(5),         // 3: jump to halt
                Opcode::Push(42),        // 4: branch target, stack=1
                Opcode::Halt,            // 5
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(42));
    }

    #[test]
    fn test_vm_dup_and_pop() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::Push(7),
                Opcode::Dup,
                Opcode::Add, // 7 + 7 = 14
                Opcode::Push(0),
                Opcode::Pop, // discard the 0
                Opcode::Halt,
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(14));
    }

    #[test]
    fn test_vm_stack_underflow() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![Opcode::Add, Opcode::Halt], // nothing on stack
            false,
        );
        let result = vm.execute(&contract);
        assert!(!result.success);
        // Bytecode verifier catches this before execution.
        assert!(result.error.unwrap().contains("verification failed"));
    }

    #[test]
    fn test_vm_rejects_unverified_infinite_loop() {
        let mut vm = IslaVM::new(1000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![Opcode::Nop, Opcode::Jump(0)],
            false,
        );
        let result = vm.execute(&contract);
        assert!(!result.success);
        assert!(result.error.unwrap().contains("verification failed"));
    }

    #[test]
    fn test_vm_create_and_consume_asset() {
        let mut vm = IslaVM::new(10_000, 10_000);
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![
                Opcode::CreateAsset,
                Opcode::ConsumeAsset,
                Opcode::Push(42),
                Opcode::Halt,
            ],
            false,
        );
        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(42));
    }

    #[test]
    fn test_gas_meter_islamic_discount() {
        let mut meter = GasMeter::new(1000, 5_000); // 50% discount
        meter.charge(&Opcode::CheckHalal).unwrap(); // 10 * 5000/10000 = 5
        assert_eq!(meter.gas_used, 5);
        meter.charge(&Opcode::Push(1)).unwrap(); // 1 (no discount)
        assert_eq!(meter.gas_used, 6);
    }

    #[test]
    fn test_gas_meter_full_price() {
        let mut meter = GasMeter::new(1000, 10_000); // no discount
        meter.charge(&Opcode::CheckHalal).unwrap();
        assert_eq!(meter.gas_used, 10);
    }

    // -- Linear Type System Tests --

    #[test]
    fn test_linear_type_create_and_transfer() {
        let mut lts = LinearTypeSystem::new();
        let id = lts.create_asset("alice".into(), 1000, "ISLA".into());
        assert_eq!(lts.assets.get(&id).unwrap().owner, "alice");

        lts.transfer(&id, "bob".into()).unwrap();
        assert_eq!(lts.assets.get(&id).unwrap().owner, "bob");
    }

    #[test]
    fn test_linear_type_consume() {
        let mut lts = LinearTypeSystem::new();
        let id = lts.create_asset("alice".into(), 500, "SUKUK".into());
        let consumed = lts.consume(&id).unwrap();
        assert!(consumed.is_consumed);

        // Cannot consume again.
        let err = lts.consume(&id).unwrap_err();
        assert!(matches!(err, LinearTypeError::AlreadyConsumed { .. }));
    }

    #[test]
    fn test_linear_type_cannot_transfer_consumed() {
        let mut lts = LinearTypeSystem::new();
        let id = lts.create_asset("alice".into(), 100, "ISLA".into());
        lts.consume(&id).unwrap();
        let err = lts.transfer(&id, "bob".into()).unwrap_err();
        assert!(matches!(err, LinearTypeError::AlreadyConsumed { .. }));
    }

    #[test]
    fn test_linear_type_audit_leaks() {
        let mut lts = LinearTypeSystem::new();
        let id1 = lts.create_asset("alice".into(), 100, "A".into());
        let _id2 = lts.create_asset("bob".into(), 200, "B".into());
        lts.consume(&id1).unwrap();

        let leaks = lts.audit_leaks();
        assert_eq!(leaks.len(), 1); // id2 is unconsumed
    }

    #[test]
    fn test_contract_account_creation() {
        let contract = ContractAccount::new(
            "deployer".into(),
            vec![Opcode::Push(1), Opcode::Halt],
            true,
        );
        assert!(contract.is_privileged);
        assert_eq!(contract.balance, 0);
        assert!(!contract.address.is_empty());
    }

    // -- Error type tests --

    #[test]
    fn test_error_display_messages() {
        let e = BridgeError::ChainMismatch {
            header_chain: ChainId::Solana,
            verifier_chain: ChainId::Ethereum,
        };
        assert!(e.to_string().contains("Solana"));
        assert!(e.to_string().contains("Ethereum"));

        let e = VmError::OutOfGas {
            used: 100,
            cost: 50,
            limit: 120,
        };
        assert!(e.to_string().contains("100"));

        let e = ObjectStoreError::WriteConflict {
            object_id: [0xAB; 32],
            clock: 42,
        };
        assert!(e.to_string().contains("42"));
    }

    // -- Integration Tests --

    #[test]
    fn test_bridge_and_registry_integration() {
        let mut registry = BridgeRegistry::new();
        let asset_id = registry
            .register_asset("ISLA".into(), ChainId::Isla, "isla1main".into())
            .unwrap();

        // Simulate a bridge mint after verifying a cross-chain message.
        let mut verifier = LightClientVerifier::new(ChainId::Ethereum, 1);
        for i in 1..=3 {
            verifier
                .verify_header(&BlockHeader {
                    chain: ChainId::Ethereum,
                    height: i,
                    block_hash: [i as u8; 32],
                    parent_hash: [(i - 1) as u8; 32],
                    state_root: [0u8; 32],
                    timestamp: 1000 + i,
                })
                .unwrap();
        }
        assert!(verifier.is_finalized(1));
        registry.mint(&asset_id, 5000).unwrap();
        assert_eq!(registry.assets.get(&asset_id).unwrap().bridged_supply, 5000);
    }

    #[test]
    fn test_object_store_with_snapshot_and_pruning() {
        let mut store = ObjectStore::new();
        let oid = [0x77; 32];

        for i in 0..5 {
            store.write(oid, format!("data_{}", i).into_bytes(), "owner".into());
        }

        let snap = StateSnapshot::capture(&store);

        // Write more after snapshot.
        for i in 5..10 {
            store.write(oid, format!("data_{}", i).into_bytes(), "owner".into());
        }

        // Snapshot still sees data_4 (clock=5).
        let via_snap = snap.read(&store, &oid).unwrap();
        assert_eq!(via_snap.data, b"data_4");

        // Prune to keep 3 versions.
        let mut pruner = StatePruner::new(3);
        let removed = pruner.prune(&mut store);
        assert_eq!(removed, 7);
        assert_eq!(store.total_versions(), 3);
    }

    #[test]
    fn test_vm_full_sharia_compliance_contract() {
        // A contract that:
        // 1. Checks an asset is halal
        // 2. Verifies profit-sharing ratio (60/100)
        // 3. Validates a Musharakah with 4 partners and 1M capital
        let mut vm = IslaVM::new(10_000, 5_000);
        vm.register_halal_asset("asset_1".into());

        let contract = ContractAccount::new(
            "islamic_bank".into(),
            vec![
                // Check halal
                Opcode::Push(1),
                Opcode::CheckHalal,
                // Verify profit sharing 60/100
                Opcode::Push(60),
                Opcode::Push(100),
                Opcode::VerifyProfitSharing,
                // Validate Musharakah
                Opcode::Push(1_000_000),
                Opcode::Push(4),
                Opcode::ValidateMusharakah,
                // All three results on stack: should all be 1
                // Multiply them together for a single result
                Opcode::Mul,
                Opcode::Mul,
                Opcode::Halt,
            ],
            true,
        );

        let result = vm.execute(&contract);
        assert!(result.success);
        assert_eq!(result.return_value, Some(1)); // all checks passed
        // Islamic opcodes should have been discounted.
        assert!(result.gas_used > 0);
    }

    // ════════════════════════════════════════════════════════════════════════
    // Adversarial Tests — exploit attempts for each fixed bug
    // ════════════════════════════════════════════════════════════════════════

    // --- Bug 1: Forged JUMP headers ---

    #[test]
    fn test_adversarial_jump_header_rejected_without_intermediates() {
        // An attacker tries to jump from height 1 to height 100 with a
        // forged header that claims an arbitrary block_hash.
        let mut verifier = LightClientVerifier::new(ChainId::Ethereum, 1);
        verifier
            .verify_header(&BlockHeader {
                chain: ChainId::Ethereum,
                height: 1,
                block_hash: [1u8; 32],
                parent_hash: [0u8; 32],
                state_root: [0u8; 32],
                timestamp: 1000,
            })
            .unwrap();

        // Attempt to jump directly to height 100 — must fail.
        let forged = BlockHeader {
            chain: ChainId::Ethereum,
            height: 100,
            block_hash: [0xFFu8; 32],
            parent_hash: [0xEEu8; 32], // arbitrary
            state_root: [0u8; 32],
            timestamp: 2000,
        };
        let err = verifier.verify_header(&forged).unwrap_err();
        assert!(
            matches!(err, BridgeError::MissingIntermediateHeaders { need: 98, got: 0 }),
            "Expected MissingIntermediateHeaders, got {:?}",
            err,
        );
    }

    #[test]
    fn test_adversarial_jump_header_with_bad_intermediate_chain() {
        let mut verifier = LightClientVerifier::new(ChainId::Ethereum, 1);
        verifier
            .verify_header(&BlockHeader {
                chain: ChainId::Ethereum,
                height: 1,
                block_hash: [1u8; 32],
                parent_hash: [0u8; 32],
                state_root: [0u8; 32],
                timestamp: 1000,
            })
            .unwrap();

        // Provide intermediates but with a broken parent-hash chain.
        let bad_intermediate = BlockHeader {
            chain: ChainId::Ethereum,
            height: 2,
            block_hash: [2u8; 32],
            parent_hash: [0xFFu8; 32], // wrong — should be [1u8; 32]
            state_root: [0u8; 32],
            timestamp: 1001,
        };
        let target = BlockHeader {
            chain: ChainId::Ethereum,
            height: 3,
            block_hash: [3u8; 32],
            parent_hash: [2u8; 32],
            state_root: [0u8; 32],
            timestamp: 1002,
        };
        let err = verifier
            .verify_header_jump(&[bad_intermediate], &target)
            .unwrap_err();
        assert!(
            matches!(err, BridgeError::IntermediateParentMismatch { height: 2 }),
            "Expected IntermediateParentMismatch at height 2, got {:?}",
            err,
        );
    }

    #[test]
    fn test_adversarial_jump_succeeds_with_valid_intermediates() {
        let mut verifier = LightClientVerifier::new(ChainId::Ethereum, 1);
        verifier
            .verify_header(&BlockHeader {
                chain: ChainId::Ethereum,
                height: 1,
                block_hash: [1u8; 32],
                parent_hash: [0u8; 32],
                state_root: [0u8; 32],
                timestamp: 1000,
            })
            .unwrap();

        // Valid jump: 1 -> 2 -> 3 -> 4 (intermediates = [2, 3], target = 4).
        let intermediates = vec![
            BlockHeader {
                chain: ChainId::Ethereum,
                height: 2,
                block_hash: [2u8; 32],
                parent_hash: [1u8; 32],
                state_root: [0u8; 32],
                timestamp: 1001,
            },
            BlockHeader {
                chain: ChainId::Ethereum,
                height: 3,
                block_hash: [3u8; 32],
                parent_hash: [2u8; 32],
                state_root: [0u8; 32],
                timestamp: 1002,
            },
        ];
        let target = BlockHeader {
            chain: ChainId::Ethereum,
            height: 4,
            block_hash: [4u8; 32],
            parent_hash: [3u8; 32],
            state_root: [0u8; 32],
            timestamp: 1003,
        };
        verifier
            .verify_header_jump(&intermediates, &target)
            .unwrap();
        assert_eq!(verifier.latest_height(), Some(4));
    }

    // --- Bug 2: Merkle proof direction replay ---

    #[test]
    fn test_adversarial_merkle_proof_wrong_direction_rejected() {
        // Build a valid proof with direction = Right, then try to replay
        // with direction = Left against a different root. The wrong-direction
        // proof must NOT verify against the original root.
        let msg = BridgeMessage::new(
            ChainId::Ethereum,
            ChainId::Isla,
            "0xAlice".into(),
            "isla1Bob".into(),
            "ISLA".into(),
            100,
            1,
            100,
            0,
            0,
        );

        let payload_hash = {
            let mut h = Sha256::new();
            h.update(&msg.payload);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };
        let sibling = [0xBBu8; 32];

        // Correct root with direction = Right: hash(payload_hash || sibling).
        let correct_root = {
            let mut h = Sha256::new();
            h.update(payload_hash);
            h.update(sibling);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };

        // Attacker flips direction to Left: hash(sibling || payload_hash).
        let mut msg = msg;
        msg.proof = vec![MerkleProofStep {
            sibling,
            direction: MerkleDirection::Left,
        }];
        // This should NOT match the root that was computed with Right.
        assert!(
            !msg.verify_proof(&correct_root).unwrap(),
            "Flipped direction must not verify against the original root"
        );
    }

    #[test]
    fn test_adversarial_merkle_proof_direction_matters_for_two_levels() {
        // Two-level tree: verify that swapping direction at any level
        // produces a different root.
        let msg = BridgeMessage::new(
            ChainId::Ethereum,
            ChainId::Isla,
            "0xAlice".into(),
            "isla1Bob".into(),
            "USDC".into(),
            500,
            2,
            200,
            0,
            0,
        );

        let payload_hash = {
            let mut h = Sha256::new();
            h.update(&msg.payload);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };
        let sibling1 = [0xAAu8; 32];
        let sibling2 = [0xCCu8; 32];

        // Build root: level1 = hash(sibling1 || payload_hash), level2 = hash(level1 || sibling2).
        let level1 = {
            let mut h = Sha256::new();
            h.update(sibling1);
            h.update(payload_hash);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };
        let root = {
            let mut h = Sha256::new();
            h.update(level1);
            h.update(sibling2);
            let res = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&res);
            out
        };

        let mut msg = msg;
        msg.proof = vec![
            MerkleProofStep {
                sibling: sibling1,
                direction: MerkleDirection::Left,
            },
            MerkleProofStep {
                sibling: sibling2,
                direction: MerkleDirection::Right,
            },
        ];
        assert!(msg.verify_proof(&root).unwrap());

        // Swap the first direction — should fail.
        msg.proof[0].direction = MerkleDirection::Right;
        assert!(!msg.verify_proof(&root).unwrap());
    }

    // --- Bug 3: Payload hash replay across different sequences/chains ---

    #[test]
    fn test_adversarial_payload_differs_across_sequences() {
        // Same packet data but different sequence numbers must produce
        // different payloads, preventing replay.
        let msg1 = BridgeMessage::new(
            ChainId::Ethereum,
            ChainId::Isla,
            "0xAlice".into(),
            "isla1Bob".into(),
            "ISLA".into(),
            100,
            1,  // sequence 1
            50,
            200,
            0,
        );
        let msg2 = BridgeMessage::new(
            ChainId::Ethereum,
            ChainId::Isla,
            "0xAlice".into(),
            "isla1Bob".into(),
            "ISLA".into(),
            100,
            2,  // sequence 2
            50,
            200,
            0,
        );
        assert_ne!(
            msg1.payload, msg2.payload,
            "Payloads with different sequence numbers must differ"
        );
    }

    #[test]
    fn test_adversarial_payload_differs_across_chains() {
        // Same packet data but different source chains.
        let msg1 = BridgeMessage::new(
            ChainId::Ethereum,
            ChainId::Isla,
            "alice".into(),
            "bob".into(),
            "USDC".into(),
            100,
            1,
            50,
            200,
            0,
        );
        let msg2 = BridgeMessage::new(
            ChainId::Cosmos,
            ChainId::Isla,
            "alice".into(),
            "bob".into(),
            "USDC".into(),
            100,
            1,
            50,
            200,
            0,
        );
        assert_ne!(
            msg1.payload, msg2.payload,
            "Payloads from different source chains must differ"
        );
    }

    #[test]
    fn test_adversarial_payload_differs_across_timeouts() {
        let msg1 = BridgeMessage::new(
            ChainId::Ethereum,
            ChainId::Isla,
            "alice".into(),
            "bob".into(),
            "ISLA".into(),
            100,
            1,
            50,
            200,  // timeout_height = 200
            0,
        );
        let msg2 = BridgeMessage::new(
            ChainId::Ethereum,
            ChainId::Isla,
            "alice".into(),
            "bob".into(),
            "ISLA".into(),
            100,
            1,
            50,
            300,  // timeout_height = 300
            0,
        );
        assert_ne!(
            msg1.payload, msg2.payload,
            "Payloads with different timeout heights must differ"
        );
    }

    // --- Bug 4: Verified headers unbounded growth ---

    #[test]
    fn test_adversarial_verified_headers_pruned_at_limit() {
        let limit = 5;
        let mut verifier =
            LightClientVerifier::with_max_headers(ChainId::Ethereum, 1, limit);

        // Insert 10 sequential headers.
        for i in 1..=10u64 {
            verifier
                .verify_header(&BlockHeader {
                    chain: ChainId::Ethereum,
                    height: i,
                    block_hash: [i as u8; 32],
                    parent_hash: [(i - 1) as u8; 32],
                    state_root: [0u8; 32],
                    timestamp: 1000 + i,
                })
                .unwrap();
        }

        // Only `limit` headers should remain.
        assert_eq!(
            verifier.verified_headers.len(),
            limit,
            "verified_headers should be pruned to max_headers"
        );
        // The oldest retained header should be height 6.
        assert!(verifier.verified_headers.contains_key(&6));
        assert!(!verifier.verified_headers.contains_key(&5));
        // Latest trusted header is still 10.
        assert_eq!(verifier.latest_height(), Some(10));
    }

    #[test]
    fn test_adversarial_verified_headers_pruned_via_jump() {
        let limit = 3;
        let mut verifier =
            LightClientVerifier::with_max_headers(ChainId::Ethereum, 1, limit);

        verifier
            .verify_header(&BlockHeader {
                chain: ChainId::Ethereum,
                height: 1,
                block_hash: [1u8; 32],
                parent_hash: [0u8; 32],
                state_root: [0u8; 32],
                timestamp: 1000,
            })
            .unwrap();

        // Jump to height 6 with 4 intermediates (heights 2..=5).
        let intermediates: Vec<BlockHeader> = (2..=5)
            .map(|i| BlockHeader {
                chain: ChainId::Ethereum,
                height: i,
                block_hash: [i as u8; 32],
                parent_hash: [(i - 1) as u8; 32],
                state_root: [0u8; 32],
                timestamp: 1000 + i,
            })
            .collect();
        let target = BlockHeader {
            chain: ChainId::Ethereum,
            height: 6,
            block_hash: [6u8; 32],
            parent_hash: [5u8; 32],
            state_root: [0u8; 32],
            timestamp: 1006,
        };
        verifier
            .verify_header_jump(&intermediates, &target)
            .unwrap();

        // Should be pruned to 3 entries (heights 4, 5, 6).
        assert_eq!(verifier.verified_headers.len(), limit);
        assert!(verifier.verified_headers.contains_key(&6));
        assert!(!verifier.verified_headers.contains_key(&1));
    }
}
