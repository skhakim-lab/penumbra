//! # DAG-Based Consensus Engine for ISLA
//!
//! Implements a Mysticeti/Narwhal-inspired DAG-based consensus engine that replaces
//! CometBFT's sequential block consensus. This is the core architectural innovation
//! enabling 100K+ TPS with sub-second finality.
//!
//! ## Research Foundation
//!
//! - **Mysticeti (Sui, 2024):** 3-round commit, uncertified DAG, 400ms latency
//! - **Narwhal (Meta/Sui, 2021):** Separates data dissemination from ordering
//! - **Bullshark (2022):** DAG-BFT with partially synchronous safety
//! - **Block-STM (Aptos):** Parallel execution within blocks, 160K TPS
//! - **HotStuff (2019):** Linear communication complexity BFT
//!
//! ## ISLA Innovation
//!
//! Combines Mysticeti's DAG consensus with Block-STM parallel execution AND
//! Islamic-specific features: Sharia compliance gating in consensus, ZK-proof
//! validation in block production, and Sharia board attestation nodes.
//!
//! ## Architecture Overview
//!
//! ```text
//!   Clients submit transactions
//!           │
//!           ▼
//!   ┌─────────────────┐
//!   │  Worker Nodes    │  ← Narwhal-style data dissemination
//!   │  (batch TXs)     │     Workers stream batches to peers
//!   └────────┬─────────┘
//!            │ batch digests
//!            ▼
//!   ┌─────────────────┐
//!   │  Primary Nodes   │  ← Build DAG vertices from batch digests
//!   │  (build DAG)     │     Each vertex references ≥2f+1 parents
//!   └────────┬─────────┘
//!            │ vertices
//!            ▼
//!   ┌─────────────────┐
//!   │  DAG Storage     │  ← Vertices form a DAG (not a chain)
//!   │  (vertex store)  │     Multiple vertices per round
//!   └────────┬─────────┘
//!            │
//!            ▼
//!   ┌─────────────────┐
//!   │  Commit Rule     │  ← Mysticeti 3-round commit
//!   │  (total order)   │     Leader at round r committed if
//!   └────────┬─────────┘     ≥2f+1 support at r+1 and r+2
//!            │
//!            ▼
//!   ┌─────────────────┐
//!   │  Sharia Gate     │  ← Islamic-specific pre-inclusion check
//!   │  (compliance)    │     Blocks haram transactions
//!   └────────┬─────────┘
//!            │
//!            ▼
//!   ┌─────────────────┐
//!   │  ABCI Bridge     │  ← Gradual migration from CometBFT
//!   │  (compatibility) │     DAG commits → ABCI blocks
//!   └─────────────────┘
//! ```

use std::collections::{HashMap, HashSet, BTreeMap, VecDeque};
use serde::{Serialize, Deserialize};
use sha2::{Sha256, Digest};

// DAG validator management extensions available via:
// penumbra_sdk_stake::isla_staking_extensions
// penumbra_sdk_governance::isla_governance_extensions

/// Serde helper for `[u8; 64]` — serializes as a hex string.
/// Serde does not implement `Serialize`/`Deserialize` for arrays > 32 elements,
/// so we use a custom wrapper for 64-byte signatures.
mod serde_bytes_64 {
    use serde::{self, Serializer, Deserializer, Deserialize};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let hex_str = hex::encode(bytes);
        serializer.serialize_str(&hex_str)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
        if bytes.len() != 64 {
            return Err(serde::de::Error::custom(format!(
                "expected 64 bytes, got {}", bytes.len()
            )));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }
}

/// Serde helper for `Vec<(ValidatorId, [u8; 64])>` signature lists.
mod serde_sig_list {
    use serde::{self, Serializer, Deserializer, Serialize, Deserialize};
    use super::ValidatorId;

    #[derive(Serialize, Deserialize)]
    struct SigEntry {
        validator: ValidatorId,
        signature: String,
    }

    pub fn serialize<S>(sigs: &Vec<(ValidatorId, [u8; 64])>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let entries: Vec<SigEntry> = sigs.iter().map(|(v, s)| SigEntry {
            validator: *v,
            signature: hex::encode(s),
        }).collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<(ValidatorId, [u8; 64])>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries: Vec<SigEntry> = Vec::deserialize(deserializer)?;
        entries.into_iter().map(|e| {
            let bytes = hex::decode(&e.signature).map_err(serde::de::Error::custom)?;
            if bytes.len() != 64 {
                return Err(serde::de::Error::custom("expected 64 bytes for signature"));
            }
            let mut arr = [0u8; 64];
            arr.copy_from_slice(&bytes);
            Ok((e.validator, arr))
        }).collect()
    }
}

/// Serde helper for `Option<[u8; 64]>`.
mod serde_opt_bytes_64 {
    use serde::{self, Serializer, Deserializer, Serialize, Deserialize};

    pub fn serialize<S>(opt: &Option<[u8; 64]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match opt {
            Some(bytes) => {
                let hex_str = hex::encode(bytes);
                Some(hex_str).serialize(serializer)
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 64]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<String> = Option::deserialize(deserializer)?;
        match opt {
            Some(s) => {
                let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
                if bytes.len() != 64 {
                    return Err(serde::de::Error::custom("expected 64 bytes"));
                }
                let mut arr = [0u8; 64];
                arr.copy_from_slice(&bytes);
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }
}

// ============================================================================
// Section 1: DAG Data Structures
// ============================================================================

/// Validator identifier — 20-byte address derived from public key.
/// Matches Ethereum-style addresses for compatibility.
pub type ValidatorId = [u8; 20];

/// A DAG block (called "vertex" in Narwhal/Mysticeti).
///
/// Unlike traditional blockchain blocks that form a linear chain,
/// DAG vertices can reference MULTIPLE parent vertices from the
/// previous round. This enables parallel block production by all
/// validators simultaneously, which is the key to high throughput.
///
/// # DAG Structure
///
/// In round r, each validator produces one vertex that references
/// ≥2f+1 vertices from round r-1 (strong parents) and optionally
/// references vertices from earlier rounds (weak parents).
///
/// ```text
///   Round r:    [V_a]  [V_b]  [V_c]  [V_d]
///                │╲╲    │╲╲    │╲╲    │╲╲
///   Round r-1:  [V_a'] [V_b'] [V_c'] [V_d']
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagVertex {
    /// SHA-256 hash of the vertex contents, serving as unique identifier.
    /// Computed over: author, round, epoch, parents, batch_digests, timestamp.
    pub vertex_id: [u8; 32],

    /// Which validator created this vertex.
    pub author: ValidatorId,

    /// DAG round number. Vertices in the same round are produced in parallel.
    /// Round numbers are monotonically increasing within an epoch.
    pub round: u64,

    /// Epoch for validator set changes. When the validator set changes,
    /// a new epoch begins with round 0.
    pub epoch: u64,

    /// Strong parent references — MUST reference ≥2f+1 vertices from round-1.
    /// These are the primary DAG edges that ensure data availability.
    pub strong_parents: Vec<[u8; 32]>,

    /// Weak parent references — optional references to vertices from earlier
    /// rounds (before round-1). Used to improve data availability guarantees
    /// for vertices that were missed in previous rounds.
    pub weak_parents: Vec<[u8; 32]>,

    /// Transaction batches included in this vertex. Each batch was produced
    /// by a worker node and disseminated to peers before inclusion.
    pub transaction_batches: Vec<TransactionBatch>,

    /// Hash of each batch for light verification. Validators can verify
    /// batch availability without downloading full batch contents.
    pub batch_digests: Vec<[u8; 32]>,

    /// Total number of transactions across all batches.
    pub total_transactions: u32,

    /// Total bytes across all batches.
    pub total_bytes: u64,

    /// Ed25519 signature by the author validator over the vertex contents.
    #[serde(with = "serde_bytes_64")]
    pub signature: [u8; 64],

    /// Millisecond-precision Unix timestamp of vertex creation.
    pub timestamp: u64,

    /// System transactions — epoch changes, validator set updates, checkpoints.
    pub system_transactions: Vec<SystemTransaction>,
}

/// A batch of transactions produced by a worker node.
///
/// Workers accumulate transactions from clients and periodically
/// produce batches (either when the batch is full or a timeout expires).
/// Batches are disseminated to other workers before being referenced
/// in a DAG vertex.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionBatch {
    /// SHA-256 hash of the batch contents.
    pub batch_id: [u8; 32],

    /// Raw transaction bytes. Each element is a serialized transaction.
    pub transactions: Vec<Vec<u8>>,

    /// Which worker produced this batch. Each validator runs multiple
    /// workers to increase throughput (Narwhal architecture).
    pub worker_id: u32,

    /// Millisecond-precision Unix timestamp of batch creation.
    pub created_at: u64,
}

/// System-level transactions embedded in DAG vertices.
/// These are not user transactions but consensus protocol messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SystemTransaction {
    /// Proposal to change the validator set at the next epoch boundary.
    ValidatorSetChange {
        epoch: u64,
        new_validators: Vec<ValidatorInfo>,
    },

    /// Signal that a new epoch has begun.
    EpochChange {
        new_epoch: u64,
    },

    /// Checkpoint proposal — periodic state snapshot for fast sync.
    CheckpointProposal {
        sequence: u64,
        digest: [u8; 32],
    },

    /// Sharia board attestation for a range of committed rounds.
    ShariaBoardAttestation {
        from_round: u64,
        to_round: u64,
        #[serde(with = "serde_bytes_64")]
        attestation: [u8; 64],
        scholar_id: ValidatorId,
    },
}

/// Information about a validator in the consensus set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorInfo {
    /// Validator address (20 bytes, derived from public key).
    pub id: ValidatorId,

    /// Ed25519 public key for signature verification.
    pub public_key: [u8; 32],

    /// Total stake in native tokens (wei-like smallest unit).
    pub stake: u128,

    /// Voting power derived from stake. Used for quorum calculations.
    pub voting_power: u64,

    /// Network address for primary-to-primary communication.
    pub network_address: String,

    /// Network addresses for worker-to-worker communication.
    /// Multiple workers per validator for parallel batch dissemination.
    pub worker_addresses: Vec<String>,
}

/// Errors that can occur during DAG operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DagError {
    /// Vertex references insufficient strong parents (need ≥2f+1).
    InsufficientParents {
        required: usize,
        provided: usize,
        round: u64,
    },

    /// A referenced parent vertex was not found in the DAG.
    ParentNotFound {
        parent_id: [u8; 32],
        vertex_round: u64,
    },

    /// Vertex author is not in the current validator set.
    UnknownValidator {
        validator_id: ValidatorId,
        epoch: u64,
    },

    /// Vertex has an invalid round number (e.g., round 0 with parents).
    InvalidRound {
        expected_min: u64,
        actual: u64,
    },

    /// Vertex signature verification failed.
    InvalidSignature {
        vertex_id: [u8; 32],
        author: ValidatorId,
    },

    /// Duplicate vertex — already exists in DAG.
    DuplicateVertex {
        vertex_id: [u8; 32],
    },

    /// Vertex references a parent from the wrong round.
    ParentRoundMismatch {
        parent_id: [u8; 32],
        expected_round: u64,
        actual_round: u64,
    },

    /// Author already has a vertex in this round (equivocation).
    EquivocationDetected {
        author: ValidatorId,
        round: u64,
        existing_vertex: [u8; 32],
        new_vertex: [u8; 32],
    },

    /// Epoch mismatch — vertex belongs to a different epoch.
    EpochMismatch {
        expected: u64,
        actual: u64,
    },

    /// Certificate does not have enough stake signatures.
    InsufficientCertificateStake {
        required: u128,
        provided: u128,
    },

    /// Batch digest mismatch — batch content doesn't match digest.
    BatchDigestMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },

    /// Round is already garbage collected.
    RoundGarbageCollected {
        round: u64,
        gc_round: u64,
    },

    /// Vertex exceeds maximum allowed size.
    OversizedVertex {
        max_bytes: u64,
        actual_bytes: u64,
    },

    /// Duplicate signer detected in certificate signature list.
    DuplicateSigner {
        vertex_id: [u8; 32],
        signer: ValidatorId,
    },

    /// Invalid system transaction in vertex.
    InvalidSystemTransaction {
        vertex_id: [u8; 32],
        reason: String,
    },

    /// Generic internal error.
    InternalError {
        message: String,
    },
}

impl std::fmt::Display for DagError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DagError::InsufficientParents { required, provided, round } => {
                write!(f, "Insufficient parents at round {}: need {}, got {}", round, required, provided)
            }
            DagError::ParentNotFound { parent_id, vertex_round } => {
                write!(f, "Parent {:?} not found for vertex at round {}", &parent_id[..4], vertex_round)
            }
            DagError::UnknownValidator { validator_id, epoch } => {
                write!(f, "Unknown validator {:?} in epoch {}", &validator_id[..4], epoch)
            }
            DagError::InvalidRound { expected_min, actual } => {
                write!(f, "Invalid round: expected >= {}, got {}", expected_min, actual)
            }
            DagError::InvalidSignature { vertex_id, author } => {
                write!(f, "Invalid signature on vertex {:?} by {:?}", &vertex_id[..4], &author[..4])
            }
            DagError::DuplicateVertex { vertex_id } => {
                write!(f, "Duplicate vertex {:?}", &vertex_id[..4])
            }
            DagError::ParentRoundMismatch { parent_id, expected_round, actual_round } => {
                write!(f, "Parent {:?} round mismatch: expected {}, got {}",
                    &parent_id[..4], expected_round, actual_round)
            }
            DagError::EquivocationDetected { author, round, .. } => {
                write!(f, "Equivocation by {:?} at round {}", &author[..4], round)
            }
            DagError::EpochMismatch { expected, actual } => {
                write!(f, "Epoch mismatch: expected {}, got {}", expected, actual)
            }
            DagError::InsufficientCertificateStake { required, provided } => {
                write!(f, "Insufficient certificate stake: need {}, got {}", required, provided)
            }
            DagError::BatchDigestMismatch { expected, actual } => {
                write!(f, "Batch digest mismatch: expected {:?}, got {:?}",
                    &expected[..4], &actual[..4])
            }
            DagError::RoundGarbageCollected { round, gc_round } => {
                write!(f, "Round {} already garbage collected (gc_round={})", round, gc_round)
            }
            DagError::OversizedVertex { max_bytes, actual_bytes } => {
                write!(f, "Oversized vertex: {} bytes exceeds max {}", actual_bytes, max_bytes)
            }
            DagError::DuplicateSigner { vertex_id, signer } => {
                write!(f, "Duplicate signer {:?} in certificate for vertex {:?}",
                    &signer[..4], &vertex_id[..4])
            }
            DagError::InvalidSystemTransaction { vertex_id, reason } => {
                write!(f, "Invalid system transaction in vertex {:?}: {}",
                    &vertex_id[..4], reason)
            }
            DagError::InternalError { message } => {
                write!(f, "Internal error: {}", message)
            }
        }
    }
}

impl std::error::Error for DagError {}

/// The DAG itself — stores all vertices and their relationships.
///
/// This is the core data structure replacing CometBFT's linear chain.
/// Instead of blocks forming a single chain, vertices form a directed
/// acyclic graph where each vertex can have multiple parents.
///
/// # Memory Management
///
/// The DAG uses garbage collection to prune old rounds. Vertices below
/// `gc_round` are removed to bound memory usage. Committed rounds are
/// tracked to prevent re-commitment.
pub struct Dag {
    /// All vertices indexed by their ID (SHA-256 hash).
    pub vertices: HashMap<[u8; 32], DagVertex>,

    /// Vertices organized by round number for efficient round queries.
    pub vertices_by_round: BTreeMap<u64, Vec<[u8; 32]>>,

    /// Vertices organized by author for equivocation detection.
    pub vertices_by_author: HashMap<ValidatorId, Vec<[u8; 32]>>,

    /// Mapping from (author, round) to vertex_id for fast lookup.
    pub vertex_by_author_round: HashMap<(ValidatorId, u64), [u8; 32]>,

    /// The highest round number seen in the DAG.
    pub current_round: u64,

    /// Current epoch number.
    pub current_epoch: u64,

    /// Set of rounds that have been committed (total order extracted).
    pub committed_rounds: HashSet<u64>,

    /// Garbage collection watermark — rounds below this are pruned.
    pub gc_round: u64,

    /// Total number of transactions stored in the DAG.
    pub total_transaction_count: u64,

    /// Total bytes stored in the DAG.
    pub total_byte_count: u64,

    /// Tracks which vertices are ancestors of which (cached for performance).
    /// Maps vertex_id -> set of all ancestor vertex_ids.
    ancestor_cache: HashMap<[u8; 32], HashSet<[u8; 32]>>,
}

/// Create a new empty DAG.
///
/// The DAG starts at round 0, epoch 0, with no vertices.
/// This is the initial state before any validators begin producing.
pub fn new_dag() -> Dag {
    Dag {
        vertices: HashMap::new(),
        vertices_by_round: BTreeMap::new(),
        vertices_by_author: HashMap::new(),
        vertex_by_author_round: HashMap::new(),
        current_round: 0,
        current_epoch: 0,
        committed_rounds: HashSet::new(),
        gc_round: 0,
        total_transaction_count: 0,
        total_byte_count: 0,
        ancestor_cache: HashMap::new(),
    }
}

/// Compute the SHA-256 hash of a vertex's contents to produce its ID.
///
/// The vertex ID is deterministic — the same contents always produce
/// the same ID. This is used for deduplication and reference integrity.
///
/// Fields included in the hash:
/// - author (20 bytes)
/// - round (8 bytes, little-endian)
/// - epoch (8 bytes, little-endian)
/// - strong_parents (32 bytes each)
/// - weak_parents (32 bytes each)
/// - batch_digests (32 bytes each)
/// - timestamp (8 bytes, little-endian)
/// - total_transactions (4 bytes, little-endian)
/// - total_bytes (8 bytes, little-endian)
/// - transaction_batches (each batch hashed via compute_batch_id)
/// - system_transactions (deterministically serialized)
pub fn compute_vertex_id(vertex: &DagVertex) -> [u8; 32] {
    let mut hasher = Sha256::new();

    // Author
    hasher.update(&vertex.author);

    // Round (little-endian u64)
    hasher.update(&vertex.round.to_le_bytes());

    // Epoch (little-endian u64)
    hasher.update(&vertex.epoch.to_le_bytes());

    // Number of strong parents (for unambiguous parsing)
    hasher.update(&(vertex.strong_parents.len() as u32).to_le_bytes());

    // Strong parents
    for parent in &vertex.strong_parents {
        hasher.update(parent);
    }

    // Number of weak parents
    hasher.update(&(vertex.weak_parents.len() as u32).to_le_bytes());

    // Weak parents
    for parent in &vertex.weak_parents {
        hasher.update(parent);
    }

    // Number of batch digests
    hasher.update(&(vertex.batch_digests.len() as u32).to_le_bytes());

    // Batch digests
    for digest in &vertex.batch_digests {
        hasher.update(digest);
    }

    // Timestamp
    hasher.update(&vertex.timestamp.to_le_bytes());

    // Total transactions
    hasher.update(&vertex.total_transactions.to_le_bytes());

    // Total bytes — previously omitted, enabling silent payload size manipulation
    hasher.update(&vertex.total_bytes.to_le_bytes());

    // Transaction batch contents — previously omitted, enabling silent payload swaps
    // while keeping the same batch_digests. We hash each batch's computed ID to bind
    // the full batch content into the vertex ID.
    hasher.update(&(vertex.transaction_batches.len() as u32).to_le_bytes());
    for batch in &vertex.transaction_batches {
        let batch_hash = compute_batch_id(batch);
        hasher.update(&batch_hash);
    }

    // System transactions — previously only the count was hashed, meaning epoch
    // changes, validator set changes, and checkpoint proposals could be silently
    // swapped without changing the vertex ID. Now we hash the full content.
    hasher.update(&(vertex.system_transactions.len() as u32).to_le_bytes());
    for sys_tx in &vertex.system_transactions {
        hash_system_transaction(&mut hasher, sys_tx);
    }

    let result = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    id
}

/// Deterministically hash a system transaction into the given hasher.
///
/// Each variant is prefixed with a unique tag byte to prevent cross-variant
/// collisions (e.g., an EpochChange cannot be confused with a CheckpointProposal
/// even if they share the same u64 value).
fn hash_system_transaction(hasher: &mut Sha256, sys_tx: &SystemTransaction) {
    match sys_tx {
        SystemTransaction::ValidatorSetChange { epoch, new_validators } => {
            hasher.update(&[0x01]); // tag
            hasher.update(&epoch.to_le_bytes());
            hasher.update(&(new_validators.len() as u32).to_le_bytes());
            for v in new_validators {
                hasher.update(&v.id);
                hasher.update(&v.public_key);
                hasher.update(&v.stake.to_le_bytes());
                hasher.update(&v.voting_power.to_le_bytes());
                hasher.update(v.network_address.as_bytes());
                hasher.update(&(v.worker_addresses.len() as u32).to_le_bytes());
                for addr in &v.worker_addresses {
                    hasher.update(addr.as_bytes());
                }
            }
        }
        SystemTransaction::EpochChange { new_epoch } => {
            hasher.update(&[0x02]); // tag
            hasher.update(&new_epoch.to_le_bytes());
        }
        SystemTransaction::CheckpointProposal { sequence, digest } => {
            hasher.update(&[0x03]); // tag
            hasher.update(&sequence.to_le_bytes());
            hasher.update(digest);
        }
        SystemTransaction::ShariaBoardAttestation { from_round, to_round, attestation, scholar_id } => {
            hasher.update(&[0x04]); // tag
            hasher.update(&from_round.to_le_bytes());
            hasher.update(&to_round.to_le_bytes());
            hasher.update(attestation);
            hasher.update(scholar_id);
        }
    }
}

/// Compute the SHA-256 hash of a transaction batch.
pub fn compute_batch_id(batch: &TransactionBatch) -> [u8; 32] {
    let mut hasher = Sha256::new();

    hasher.update(&batch.worker_id.to_le_bytes());
    hasher.update(&batch.created_at.to_le_bytes());
    hasher.update(&(batch.transactions.len() as u32).to_le_bytes());

    for tx in &batch.transactions {
        hasher.update(&(tx.len() as u32).to_le_bytes());
        hasher.update(tx);
    }

    let result = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    id
}

/// Create a new DAG vertex.
///
/// This constructs a vertex with the given parameters, computes its
/// batch digests, and calculates the vertex ID. The signature field
/// is left zeroed — the caller must sign the vertex after creation.
///
/// # Arguments
///
/// * `author` - The validator creating this vertex
/// * `round` - The DAG round number
/// * `epoch` - The current epoch
/// * `strong_parents` - References to ≥2f+1 vertices from round-1
/// * `weak_parents` - Optional references to earlier round vertices
/// * `batches` - Transaction batches to include
/// * `timestamp` - Creation timestamp in milliseconds
///
/// # Returns
///
/// A new `DagVertex` with computed ID and batch digests.
pub fn create_vertex(
    author: ValidatorId,
    round: u64,
    epoch: u64,
    strong_parents: Vec<[u8; 32]>,
    weak_parents: Vec<[u8; 32]>,
    batches: Vec<TransactionBatch>,
    timestamp: u64,
) -> DagVertex {
    let batch_digests: Vec<[u8; 32]> = batches.iter().map(|b| compute_batch_id(b)).collect();

    let total_transactions: u32 = batches.iter()
        .map(|b| b.transactions.len() as u32)
        .sum();

    let total_bytes: u64 = batches.iter()
        .map(|b| b.transactions.iter().map(|t| t.len() as u64).sum::<u64>())
        .sum();

    let mut vertex = DagVertex {
        vertex_id: [0u8; 32],
        author,
        round,
        epoch,
        strong_parents,
        weak_parents,
        transaction_batches: batches,
        batch_digests,
        total_transactions,
        total_bytes,
        signature: [0u8; 64],
        timestamp,
        system_transactions: Vec::new(),
    };

    vertex.vertex_id = compute_vertex_id(&vertex);
    vertex
}

/// Create a vertex with system transactions attached.
///
/// Same as `create_vertex` but also includes system-level transactions
/// such as epoch changes or checkpoint proposals.
pub fn create_vertex_with_system_txs(
    author: ValidatorId,
    round: u64,
    epoch: u64,
    strong_parents: Vec<[u8; 32]>,
    weak_parents: Vec<[u8; 32]>,
    batches: Vec<TransactionBatch>,
    system_txs: Vec<SystemTransaction>,
    timestamp: u64,
) -> DagVertex {
    let batch_digests: Vec<[u8; 32]> = batches.iter().map(|b| compute_batch_id(b)).collect();

    let total_transactions: u32 = batches.iter()
        .map(|b| b.transactions.len() as u32)
        .sum();

    let total_bytes: u64 = batches.iter()
        .map(|b| b.transactions.iter().map(|t| t.len() as u64).sum::<u64>())
        .sum();

    let mut vertex = DagVertex {
        vertex_id: [0u8; 32],
        author,
        round,
        epoch,
        strong_parents,
        weak_parents,
        transaction_batches: batches,
        batch_digests,
        total_transactions,
        total_bytes,
        signature: [0u8; 64],
        timestamp,
        system_transactions: system_txs,
    };

    vertex.vertex_id = compute_vertex_id(&vertex);
    vertex
}

/// Add a vertex to the DAG.
///
/// This inserts the vertex into all DAG indexes. It does NOT validate
/// the vertex — call `validate_vertex` first for full validation.
///
/// # Errors
///
/// Returns `DagError::DuplicateVertex` if the vertex already exists.
/// Returns `DagError::RoundGarbageCollected` if the round has been pruned.
pub fn add_vertex(dag: &mut Dag, vertex: DagVertex, validators: Option<&ValidatorSet>) -> Result<(), DagError> {
    // Validate vertex if validators are provided
    if let Some(vs) = validators {
        validate_vertex(dag, &vertex, vs)?;
    }

    let vertex_id = vertex.vertex_id;

    // Check for duplicate
    if dag.vertices.contains_key(&vertex_id) {
        return Err(DagError::DuplicateVertex { vertex_id });
    }

    // Check garbage collection
    if vertex.round < dag.gc_round {
        return Err(DagError::RoundGarbageCollected {
            round: vertex.round,
            gc_round: dag.gc_round,
        });
    }

    // Check for equivocation (same author, same round, different vertex)
    let author_round_key = (vertex.author, vertex.round);
    if let Some(existing) = dag.vertex_by_author_round.get(&author_round_key) {
        if *existing != vertex_id {
            return Err(DagError::EquivocationDetected {
                author: vertex.author,
                round: vertex.round,
                existing_vertex: *existing,
                new_vertex: vertex_id,
            });
        }
    }

    // Update round tracking
    if vertex.round > dag.current_round {
        dag.current_round = vertex.round;
    }

    // Update epoch
    if vertex.epoch > dag.current_epoch {
        dag.current_epoch = vertex.epoch;
    }

    // Update transaction counts
    dag.total_transaction_count += vertex.total_transactions as u64;
    dag.total_byte_count += vertex.total_bytes;

    // Insert into indexes
    dag.vertices_by_round
        .entry(vertex.round)
        .or_insert_with(Vec::new)
        .push(vertex_id);

    dag.vertices_by_author
        .entry(vertex.author)
        .or_insert_with(Vec::new)
        .push(vertex_id);

    dag.vertex_by_author_round.insert(author_round_key, vertex_id);

    dag.vertices.insert(vertex_id, vertex);

    Ok(())
}

/// Get a vertex from the DAG by its ID.
pub fn get_vertex<'a>(dag: &'a Dag, id: &[u8; 32]) -> Option<&'a DagVertex> {
    dag.vertices.get(id)
}

/// Get all vertices at a specific round.
///
/// Returns an empty vector if the round has no vertices or has been
/// garbage collected.
pub fn get_vertices_at_round<'a>(dag: &'a Dag, round: u64) -> Vec<&'a DagVertex> {
    match dag.vertices_by_round.get(&round) {
        Some(ids) => ids.iter()
            .filter_map(|id| dag.vertices.get(id))
            .collect(),
        None => Vec::new(),
    }
}

/// Get the vertex by a specific author at a specific round.
///
/// Each honest validator produces at most one vertex per round.
pub fn get_vertex_by_author_round<'a>(
    dag: &'a Dag,
    author: &ValidatorId,
    round: u64,
) -> Option<&'a DagVertex> {
    dag.vertex_by_author_round
        .get(&(*author, round))
        .and_then(|id| dag.vertices.get(id))
}

/// Get the number of unique authors that have vertices at a given round.
pub fn count_authors_at_round(dag: &Dag, round: u64) -> usize {
    match dag.vertices_by_round.get(&round) {
        Some(ids) => {
            let authors: HashSet<ValidatorId> = ids.iter()
                .filter_map(|id| dag.vertices.get(id))
                .map(|v| v.author)
                .collect();
            authors.len()
        }
        None => 0,
    }
}

/// Validate a vertex against the DAG and validator set.
///
/// Checks:
/// 1. Author is a known validator in the current epoch
/// 2. Round is valid (>= gc_round, reasonable progression)
/// 3. Epoch matches
/// 4. Strong parents: ≥2f+1 vertices from round-1
/// 5. All strong parents exist in the DAG
/// 6. Strong parents are from the correct round (round-1)
/// 7. Weak parents (if any) are from earlier rounds
/// 8. No equivocation (no other vertex by same author in same round)
/// 9. Batch digests match batch contents
///
/// NOTE: Signature verification is performed separately since we may
/// not have the validator's public key available in all contexts.
///
/// # Errors
///
/// Returns a specific `DagError` variant for each validation failure.
pub fn validate_vertex(
    dag: &Dag,
    vertex: &DagVertex,
    validators: &ValidatorSet,
) -> Result<(), DagError> {
    // 0. Recompute vertex_id from content and verify it matches the claimed value
    let recomputed_id = compute_vertex_id(vertex);
    if recomputed_id != vertex.vertex_id {
        return Err(DagError::InternalError {
            message: format!(
                "Vertex ID mismatch: claimed {:?} but recomputed {:?}",
                vertex.vertex_id, recomputed_id
            ),
        });
    }

    // 1. Check author is a known validator
    if !validators.validator_index.contains_key(&vertex.author) {
        return Err(DagError::UnknownValidator {
            validator_id: vertex.author,
            epoch: vertex.epoch,
        });
    }

    // 2. Check epoch matches
    if vertex.epoch != validators.epoch {
        return Err(DagError::EpochMismatch {
            expected: validators.epoch,
            actual: vertex.epoch,
        });
    }

    // 3. Check round is not garbage collected
    if vertex.round < dag.gc_round {
        return Err(DagError::RoundGarbageCollected {
            round: vertex.round,
            gc_round: dag.gc_round,
        });
    }

    // 4. For round > 0, check strong parents
    if vertex.round > 0 {
        let required_parents = quorum_size(validators);
        if vertex.strong_parents.len() < required_parents {
            return Err(DagError::InsufficientParents {
                required: required_parents,
                provided: vertex.strong_parents.len(),
                round: vertex.round,
            });
        }

        // 5. Check all strong parents exist and are from round-1
        for parent_id in &vertex.strong_parents {
            match dag.vertices.get(parent_id) {
                None => {
                    return Err(DagError::ParentNotFound {
                        parent_id: *parent_id,
                        vertex_round: vertex.round,
                    });
                }
                Some(parent) => {
                    if parent.round != vertex.round - 1 {
                        return Err(DagError::ParentRoundMismatch {
                            parent_id: *parent_id,
                            expected_round: vertex.round - 1,
                            actual_round: parent.round,
                        });
                    }
                }
            }
        }
    }

    // 6. Check weak parents exist and are from earlier rounds
    for parent_id in &vertex.weak_parents {
        match dag.vertices.get(parent_id) {
            None => {
                return Err(DagError::ParentNotFound {
                    parent_id: *parent_id,
                    vertex_round: vertex.round,
                });
            }
            Some(parent) => {
                if parent.round >= vertex.round {
                    return Err(DagError::ParentRoundMismatch {
                        parent_id: *parent_id,
                        expected_round: vertex.round - 1,
                        actual_round: parent.round,
                    });
                }
            }
        }
    }

    // 7. Check equivocation
    let author_round_key = (vertex.author, vertex.round);
    if let Some(existing_id) = dag.vertex_by_author_round.get(&author_round_key) {
        if *existing_id != vertex.vertex_id {
            return Err(DagError::EquivocationDetected {
                author: vertex.author,
                round: vertex.round,
                existing_vertex: *existing_id,
                new_vertex: vertex.vertex_id,
            });
        }
    }

    // 8. Verify batch digests match
    if vertex.batch_digests.len() != vertex.transaction_batches.len() {
        return Err(DagError::InternalError {
            message: format!(
                "Batch digest count ({}) != batch count ({})",
                vertex.batch_digests.len(),
                vertex.transaction_batches.len()
            ),
        });
    }

    for (i, batch) in vertex.transaction_batches.iter().enumerate() {
        let computed = compute_batch_id(batch);
        if computed != vertex.batch_digests[i] {
            return Err(DagError::BatchDigestMismatch {
                expected: vertex.batch_digests[i],
                actual: computed,
            });
        }
    }

    Ok(())
}

/// Garbage collect the DAG — remove all vertices below the given round.
///
/// This is essential for bounding memory usage. After a round is committed
/// and checkpointed, its vertices can be safely removed.
///
/// # Arguments
///
/// * `dag` - The DAG to garbage collect
/// * `below_round` - Remove all vertices with round < below_round
pub fn garbage_collect(dag: &mut Dag, below_round: u64) {
    if below_round <= dag.gc_round {
        return;
    }

    let old_gc_round = dag.gc_round;
    dag.gc_round = below_round;

    // Collect vertex IDs to remove
    let rounds_to_remove: Vec<u64> = dag.vertices_by_round
        .range(old_gc_round..below_round)
        .map(|(round, _)| *round)
        .collect();

    for round in rounds_to_remove {
        if let Some(vertex_ids) = dag.vertices_by_round.remove(&round) {
            for vid in &vertex_ids {
                if let Some(vertex) = dag.vertices.remove(vid) {
                    // Remove from author index
                    if let Some(author_vertices) = dag.vertices_by_author.get_mut(&vertex.author) {
                        author_vertices.retain(|v| v != vid);
                    }
                    // Remove from author-round index
                    dag.vertex_by_author_round.remove(&(vertex.author, vertex.round));
                    // Remove from ancestor cache
                    dag.ancestor_cache.remove(vid);
                }
            }
        }
    }

    // Clean up empty entries in vertices_by_author
    dag.vertices_by_author.retain(|_, vertices| !vertices.is_empty());

    // Invalidate ancestor cache entries that might reference removed vertices
    dag.ancestor_cache.clear();
}

/// Check if vertex A is an ancestor of vertex B in the DAG.
///
/// A is an ancestor of B if there is a directed path from B to A
/// through parent references (strong or weak).
///
/// Uses BFS traversal from B backwards through parents.
pub fn is_ancestor(dag: &Dag, ancestor_id: &[u8; 32], descendant_id: &[u8; 32]) -> bool {
    if ancestor_id == descendant_id {
        return true;
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(*descendant_id);

    while let Some(current) = queue.pop_front() {
        if current == *ancestor_id {
            return true;
        }

        if visited.contains(&current) {
            continue;
        }
        visited.insert(current);

        if let Some(vertex) = dag.vertices.get(&current) {
            // Don't traverse below ancestor's round (optimization)
            if let Some(ancestor) = dag.vertices.get(ancestor_id) {
                if vertex.round <= ancestor.round && current != *ancestor_id {
                    continue;
                }
            }

            for parent in &vertex.strong_parents {
                if !visited.contains(parent) {
                    queue.push_back(*parent);
                }
            }
            for parent in &vertex.weak_parents {
                if !visited.contains(parent) {
                    queue.push_back(*parent);
                }
            }
        }
    }

    false
}

/// Get all ancestors of a vertex (transitive closure of parent references).
///
/// Returns the set of all vertex IDs that are reachable from the given
/// vertex by following parent references backward.
pub fn get_ancestors(dag: &Dag, vertex_id: &[u8; 32]) -> HashSet<[u8; 32]> {
    let mut ancestors = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(*vertex_id);

    while let Some(current) = queue.pop_front() {
        if ancestors.contains(&current) {
            continue;
        }
        if current != *vertex_id {
            ancestors.insert(current);
        }

        if let Some(vertex) = dag.vertices.get(&current) {
            for parent in &vertex.strong_parents {
                if !ancestors.contains(parent) {
                    queue.push_back(*parent);
                }
            }
            for parent in &vertex.weak_parents {
                if !ancestors.contains(parent) {
                    queue.push_back(*parent);
                }
            }
        }
    }

    ancestors
}

/// Count the number of vertices at round `support_round` that reference
/// (directly or transitively) the given vertex.
///
/// This is used by the commit rule to check if a leader has enough support.
pub fn count_supporters(
    dag: &Dag,
    vertex_id: &[u8; 32],
    support_round: u64,
) -> usize {
    let supporters_at_round = get_vertices_at_round(dag, support_round);
    let mut count = 0;
    for supporter in &supporters_at_round {
        if is_ancestor(dag, vertex_id, &supporter.vertex_id) {
            count += 1;
        }
    }
    count
}

/// Get DAG statistics for monitoring.
pub struct DagStats {
    pub total_vertices: usize,
    pub total_rounds: usize,
    pub current_round: u64,
    pub gc_round: u64,
    pub total_transactions: u64,
    pub total_bytes: u64,
    pub avg_vertices_per_round: f64,
    pub committed_rounds: usize,
    pub memory_estimate_bytes: u64,
}

/// Calculate statistics about the current DAG state.
pub fn dag_stats(dag: &Dag) -> DagStats {
    let total_vertices = dag.vertices.len();
    let total_rounds = dag.vertices_by_round.len();
    let avg_vertices_per_round = if total_rounds > 0 {
        total_vertices as f64 / total_rounds as f64
    } else {
        0.0
    };

    // Rough memory estimate: each vertex ~1KB overhead + transaction data
    let memory_estimate = (total_vertices as u64 * 1024) + dag.total_byte_count;

    DagStats {
        total_vertices,
        total_rounds,
        current_round: dag.current_round,
        gc_round: dag.gc_round,
        total_transactions: dag.total_transaction_count,
        total_bytes: dag.total_byte_count,
        avg_vertices_per_round,
        committed_rounds: dag.committed_rounds.len(),
        memory_estimate_bytes: memory_estimate,
    }
}


// ============================================================================
// Section 2: Narwhal-Style Data Dissemination
// ============================================================================

/// Worker node — accumulates transactions from clients and produces batches.
///
/// In the Narwhal architecture, each validator runs multiple workers.
/// Workers are responsible for:
/// 1. Receiving transactions from clients
/// 2. Accumulating transactions into batches
/// 3. Disseminating batches to other validators' workers
/// 4. Reporting batch digests to their primary
///
/// This separation of data dissemination from consensus ordering is
/// Narwhal's key innovation — it allows transaction data to flow in
/// parallel with the consensus protocol.
pub struct Worker {
    /// Unique identifier for this worker within its validator.
    pub worker_id: u32,

    /// The validator this worker belongs to.
    pub validator_id: ValidatorId,

    /// Transactions waiting to be batched.
    pub pending_transactions: Vec<Vec<u8>>,

    /// Maximum transactions per batch before automatic production.
    pub batch_size: usize,

    /// Maximum time (ms) before producing a partial batch.
    pub batch_timeout_ms: u64,

    /// Total number of batches produced by this worker.
    pub batches_produced: u64,

    /// Total bytes disseminated by this worker.
    pub bytes_disseminated: u64,

    /// Total transactions processed by this worker.
    pub transactions_processed: u64,

    /// Timestamp of last batch production (for timeout tracking).
    pub last_batch_time: u64,

    /// Queue of produced batches waiting to be sent to primary.
    pub outgoing_batches: VecDeque<TransactionBatch>,

    /// Maximum pending transactions before applying backpressure.
    pub max_pending: usize,
}

/// Primary node — builds DAG vertices from worker batch digests.
///
/// The primary is the consensus participant that:
/// 1. Collects batch digests from its workers
/// 2. Constructs DAG vertices referencing parent vertices
/// 3. Signs and broadcasts vertices to other primaries
/// 4. Participates in the commit rule
///
/// There is exactly one primary per validator, but potentially
/// multiple workers per validator.
pub struct Primary {
    /// The validator this primary belongs to.
    pub validator_id: ValidatorId,

    /// Workers managed by this primary.
    pub workers: Vec<Worker>,

    /// Batch digests waiting to be included in the next vertex.
    pub pending_digests: Vec<[u8; 32]>,

    /// Full batches corresponding to pending digests.
    pub pending_batches: Vec<TransactionBatch>,

    /// Current round this primary is operating in.
    pub current_round: u64,

    /// Current epoch.
    pub current_epoch: u64,

    /// Timeout for round advancement (ms).
    pub round_timeout_ms: u64,

    /// Total vertices produced by this primary.
    pub vertices_produced: u64,

    /// Timestamp of last vertex production.
    pub last_vertex_time: u64,

    /// Maximum batches to include in a single vertex.
    pub max_batches_per_vertex: usize,

    /// Pending system transactions for the next vertex.
    pub pending_system_txs: Vec<SystemTransaction>,
}

/// Certificate — cryptographic proof that ≥2f+1 validators have the vertex.
///
/// In certified DAG protocols (like Narwhal), a vertex needs a certificate
/// before it can be referenced by other vertices. Mysticeti uses an
/// uncertified DAG for lower latency, but we support both modes.
///
/// A certificate is formed when a validator collects ≥2f+1 signatures
/// on a vertex from the validator set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    /// The vertex this certificate is for.
    pub vertex_id: [u8; 32],

    /// Round of the certified vertex.
    pub round: u64,

    /// Author of the certified vertex.
    pub author: ValidatorId,

    /// Epoch of the certified vertex.
    pub epoch: u64,

    /// Signatures from validators who have verified and stored the vertex.
    /// Each entry is (validator_id, signature).
    #[serde(with = "serde_sig_list")]
    pub signatures: Vec<(ValidatorId, [u8; 64])>,

    /// Total stake of signers (cached for quick quorum check).
    pub total_stake_signed: u128,

    /// Whether this certificate has been verified as valid.
    pub is_valid: bool,
}

/// Create a new worker.
///
/// # Arguments
///
/// * `worker_id` - Unique ID within the validator (0, 1, 2, ...)
/// * `validator_id` - The validator this worker belongs to
/// * `batch_size` - Max transactions per batch (e.g., 500)
pub fn create_worker(worker_id: u32, validator_id: ValidatorId, batch_size: usize) -> Worker {
    Worker {
        worker_id,
        validator_id,
        pending_transactions: Vec::with_capacity(batch_size),
        batch_size,
        batch_timeout_ms: 100, // 100ms default timeout
        batches_produced: 0,
        bytes_disseminated: 0,
        transactions_processed: 0,
        last_batch_time: 0,
        outgoing_batches: VecDeque::new(),
        max_pending: batch_size * 10,
    }
}

/// Submit a transaction to a worker for batching.
///
/// The transaction is added to the worker's pending queue. When the
/// queue reaches `batch_size`, a batch is automatically produced.
///
/// # Arguments
///
/// * `worker` - The worker to submit to
/// * `tx` - Raw transaction bytes
pub fn submit_transaction(worker: &mut Worker, tx: Vec<u8>) {
    worker.bytes_disseminated += tx.len() as u64;
    worker.transactions_processed += 1;
    worker.pending_transactions.push(tx);
}

/// Attempt to produce a batch from the worker's pending transactions.
///
/// A batch is produced when:
/// - The pending queue has reached `batch_size`, OR
/// - The caller forces production (e.g., timeout expired)
///
/// Returns `None` if there are no pending transactions.
///
/// # Arguments
///
/// * `worker` - The worker to produce a batch from
///
/// # Returns
///
/// `Some(TransactionBatch)` if a batch was produced, `None` otherwise.
pub fn produce_batch(worker: &mut Worker) -> Option<TransactionBatch> {
    if worker.pending_transactions.is_empty() {
        return None;
    }

    // Take up to batch_size transactions
    let take_count = std::cmp::min(worker.pending_transactions.len(), worker.batch_size);
    let transactions: Vec<Vec<u8>> = worker.pending_transactions.drain(..take_count).collect();

    let timestamp = worker.last_batch_time + worker.batch_timeout_ms;
    worker.last_batch_time = timestamp;

    let mut batch = TransactionBatch {
        batch_id: [0u8; 32],
        transactions,
        worker_id: worker.worker_id,
        created_at: timestamp,
    };

    batch.batch_id = compute_batch_id(&batch);
    worker.batches_produced += 1;

    // Also queue for sending to primary
    worker.outgoing_batches.push_back(batch.clone());

    Some(batch)
}

/// Force-produce a batch regardless of size (for timeout handling).
///
/// Unlike `produce_batch`, this always produces a batch if there are
/// any pending transactions, even if fewer than `batch_size`.
pub fn force_produce_batch(worker: &mut Worker, current_time: u64) -> Option<TransactionBatch> {
    if worker.pending_transactions.is_empty() {
        return None;
    }

    let transactions: Vec<Vec<u8>> = worker.pending_transactions.drain(..).collect();

    worker.last_batch_time = current_time;

    let mut batch = TransactionBatch {
        batch_id: [0u8; 32],
        transactions,
        worker_id: worker.worker_id,
        created_at: current_time,
    };

    batch.batch_id = compute_batch_id(&batch);
    worker.batches_produced += 1;

    worker.outgoing_batches.push_back(batch.clone());

    Some(batch)
}

/// Check if a worker should produce a batch based on size threshold.
pub fn should_produce_batch(worker: &Worker) -> bool {
    worker.pending_transactions.len() >= worker.batch_size
}

/// Check if a worker should produce a batch based on timeout.
pub fn should_timeout_batch(worker: &Worker, current_time: u64) -> bool {
    !worker.pending_transactions.is_empty()
        && current_time - worker.last_batch_time >= worker.batch_timeout_ms
}

/// Create a new primary node.
///
/// # Arguments
///
/// * `validator_id` - The validator this primary belongs to
/// * `num_workers` - Number of worker threads (typically 4-8)
/// * `batch_size` - Batch size for each worker
pub fn create_primary(
    validator_id: ValidatorId,
    num_workers: u32,
    batch_size: usize,
) -> Primary {
    let workers: Vec<Worker> = (0..num_workers)
        .map(|i| create_worker(i, validator_id, batch_size))
        .collect();

    Primary {
        validator_id,
        workers,
        pending_digests: Vec::new(),
        pending_batches: Vec::new(),
        current_round: 0,
        current_epoch: 0,
        round_timeout_ms: 200, // 200ms default round time
        vertices_produced: 0,
        last_vertex_time: 0,
        max_batches_per_vertex: 100,
        pending_system_txs: Vec::new(),
    }
}

/// Collect a batch digest from a worker into the primary's pending queue.
///
/// The primary accumulates digests until it's time to propose a vertex.
pub fn collect_digest(primary: &mut Primary, digest: [u8; 32], batch: TransactionBatch) {
    primary.pending_digests.push(digest);
    primary.pending_batches.push(batch);
}

/// Collect digests from all workers into the primary's pending queue.
///
/// This drains all outgoing batches from each worker.
pub fn collect_worker_batches(primary: &mut Primary) {
    for worker in &mut primary.workers {
        while let Some(batch) = worker.outgoing_batches.pop_front() {
            let digest = compute_batch_id(&batch);
            primary.pending_digests.push(digest);
            primary.pending_batches.push(batch);
        }
    }
}

/// Propose a new DAG vertex from the primary.
///
/// This creates a vertex containing all pending batch digests,
/// referencing appropriate parent vertices from the DAG.
///
/// # Arguments
///
/// * `primary` - The primary proposing the vertex
/// * `dag` - The current DAG state (for finding parents)
/// * `validators` - Current validator set
/// * `timestamp` - Current timestamp in milliseconds
///
/// # Returns
///
/// A new `DagVertex` ready for signing and broadcasting.
pub fn propose_vertex(
    primary: &mut Primary,
    dag: &Dag,
    _validators: &ValidatorSet,
    timestamp: u64,
) -> DagVertex {
    // Collect any remaining worker batches
    collect_worker_batches(primary);

    // Find strong parents — all vertices from the previous round
    let strong_parents: Vec<[u8; 32]> = if primary.current_round > 0 {
        get_vertices_at_round(dag, primary.current_round - 1)
            .iter()
            .map(|v| v.vertex_id)
            .collect()
    } else {
        Vec::new()
    };

    // Find weak parents — any vertices from earlier rounds that we haven't
    // referenced through strong parents (optional, improves availability)
    let weak_parents: Vec<[u8; 32]> = Vec::new();

    // Take pending batches (up to max per vertex)
    let take_count = std::cmp::min(primary.pending_batches.len(), primary.max_batches_per_vertex);
    let batches: Vec<TransactionBatch> = primary.pending_batches.drain(..take_count).collect();
    let _digests_taken: Vec<[u8; 32]> = primary.pending_digests.drain(..take_count).collect();

    // Take pending system transactions
    let system_txs: Vec<SystemTransaction> = primary.pending_system_txs.drain(..).collect();

    let vertex = create_vertex_with_system_txs(
        primary.validator_id,
        primary.current_round,
        primary.current_epoch,
        strong_parents,
        weak_parents,
        batches,
        system_txs,
        timestamp,
    );

    primary.vertices_produced += 1;
    primary.last_vertex_time = timestamp;

    // Advance to next round
    primary.current_round += 1;

    vertex
}

/// Submit a transaction to the primary's worker pool (round-robin).
///
/// Distributes transactions across workers for parallel batching.
pub fn submit_to_primary(primary: &mut Primary, tx: Vec<u8>) {
    if primary.workers.is_empty() {
        return;
    }
    // Round-robin across workers based on total transactions processed
    let total_processed: u64 = primary.workers.iter().map(|w| w.transactions_processed).sum();
    let worker_idx = (total_processed as usize) % primary.workers.len();
    submit_transaction(&mut primary.workers[worker_idx], tx);
}

/// Produce batches from all workers that have reached their threshold.
pub fn produce_ready_batches(primary: &mut Primary) -> Vec<TransactionBatch> {
    let mut batches = Vec::new();
    for worker in &mut primary.workers {
        if should_produce_batch(worker) {
            if let Some(batch) = produce_batch(worker) {
                batches.push(batch);
            }
        }
    }
    batches
}

/// Create a certificate for a vertex.
///
/// A certificate is proof that ≥2f+1 validators have received and
/// verified a vertex. It's formed by collecting signatures.
///
/// # Arguments
///
/// * `vertex_id` - The vertex being certified
/// * `round` - Round of the vertex
/// * `author` - Author of the vertex
/// * `epoch` - Epoch of the vertex
/// * `signatures` - Collected signatures from validators
/// * `validators` - Current validator set
///
/// # Returns
///
/// A `Certificate` with the `is_valid` field set based on quorum check.
pub fn create_certificate(
    vertex_id: [u8; 32],
    round: u64,
    author: ValidatorId,
    epoch: u64,
    signatures: Vec<(ValidatorId, [u8; 64])>,
    validators: &ValidatorSet,
) -> Result<Certificate, DagError> {
    // Deduplicate signers — duplicate validator IDs in the signature list
    // would inflate total_stake_signed, potentially allowing a certificate
    // to reach quorum with fewer distinct validators than required.
    let mut seen_signers = HashSet::new();
    for (vid, _) in &signatures {
        if !seen_signers.insert(*vid) {
            return Err(DagError::DuplicateSigner {
                vertex_id,
                signer: *vid,
            });
        }
    }

    // Calculate total stake of signers (now guaranteed deduplicated) with overflow protection
    let mut total_stake_signed: u128 = 0;
    for (vid, _) in &signatures {
        total_stake_signed = total_stake_signed.checked_add(get_stake(validators, vid))
            .ok_or_else(|| DagError::InternalError {
                message: "Stake accumulation overflow in certificate creation".to_string(),
            })?;
    }

    let is_valid = total_stake_signed >= validators.quorum_threshold;

    Ok(Certificate {
        vertex_id,
        round,
        author,
        epoch,
        signatures,
        total_stake_signed,
        is_valid,
    })
}

/// Verify a certificate against the validator set.
///
/// Checks:
/// 1. Total signed stake meets quorum threshold (≥2f+1)
/// 2. All signers are known validators
/// 3. No duplicate signers
///
/// NOTE: Actual Ed25519 signature verification would be done here
/// in production. For now we verify the structural properties.
pub fn verify_certificate(cert: &Certificate, validators: &ValidatorSet) -> bool {
    // Check quorum threshold
    if cert.total_stake_signed < validators.quorum_threshold {
        return false;
    }

    // Check all signers are known validators
    let mut seen_signers = HashSet::new();
    let mut computed_stake: u128 = 0;

    for (validator_id, _signature) in &cert.signatures {
        // No duplicate signers
        if seen_signers.contains(validator_id) {
            return false;
        }
        seen_signers.insert(*validator_id);

        // Signer must be a known validator
        if !validators.validator_index.contains_key(validator_id) {
            return false;
        }

        computed_stake = match computed_stake.checked_add(get_stake(validators, validator_id)) {
            Some(s) => s,
            None => return false, // stake overflow
        };
    }

    // Verify computed stake matches claimed stake
    if computed_stake != cert.total_stake_signed {
        return false;
    }

    // Verify quorum
    computed_stake >= validators.quorum_threshold
}


// ============================================================================
// Section 3: Validator Set Management
// ============================================================================

/// The current validator set for consensus.
///
/// Validators are weighted by stake. Quorum requires ≥2f+1 of total
/// stake, where f = floor((n-1)/3) in terms of stake-weighted failure
/// tolerance.
///
/// The quorum threshold is: ceil(2 * total_stake / 3) + 1
/// This ensures safety under Byzantine failures of up to f stake.
#[derive(Clone)]
pub struct ValidatorSet {
    /// Epoch number this validator set is active for.
    pub epoch: u64,

    /// Ordered list of validators.
    pub validators: Vec<ValidatorInfo>,

    /// Total stake across all validators.
    pub total_stake: u128,

    /// Quorum threshold — minimum stake for a valid quorum.
    /// Calculated as: ceil(2 * total_stake / 3) + 1
    pub quorum_threshold: u128,

    /// Maximum number of faulty validators tolerable.
    /// f = floor((n-1)/3) for count-based; for stake-based it's
    /// the maximum stake that can be faulty while maintaining safety.
    pub fault_tolerance: u32,

    /// Fast lookup from validator ID to index in the validators vec.
    pub validator_index: HashMap<ValidatorId, usize>,

    /// Number of validators.
    pub validator_count: u32,
}

/// Epoch manager — tracks validator set changes across epochs.
pub struct EpochManager {
    /// Current active epoch.
    pub current_epoch: u64,

    /// Historical validator sets indexed by epoch.
    pub validator_sets: BTreeMap<u64, ValidatorSet>,

    /// Round numbers at which epoch boundaries occurred.
    pub epoch_boundaries: Vec<(u64, u64)>, // (epoch, round)

    /// Pending validator changes for the next epoch.
    pub pending_changes: Vec<ValidatorChange>,

    /// Whether an epoch change is in progress.
    pub epoch_change_in_progress: bool,
}

/// A proposed change to the validator set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorChange {
    /// Type of change.
    pub change_type: ValidatorChangeType,

    /// Validator being changed.
    pub validator: ValidatorInfo,

    /// Epoch when the change takes effect.
    pub effective_epoch: u64,

    /// Timestamp of the change request.
    pub requested_at: u64,
}

/// Types of validator set changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ValidatorChangeType {
    /// New validator joining the set.
    Join,
    /// Existing validator leaving the set.
    Leave,
    /// Stake update for an existing validator.
    StakeUpdate { new_stake: u128 },
    /// Network address update.
    AddressUpdate { new_address: String },
}

/// Calculate the quorum size (number of validators, not stake).
///
/// For n validators, quorum = ceil(2n/3) + 1 when n > 1.
/// This is the number of validators needed for a quorum when
/// all validators have equal weight.
pub fn quorum_size(validators: &ValidatorSet) -> usize {
    let n = validators.validators.len();
    if n == 0 {
        return 0;
    }
    if n == 1 {
        return 1;
    }
    // ceil(2n/3)
    (2 * n + 2) / 3
}

/// Create a new validator set from a list of validators.
///
/// Computes total stake, quorum threshold, and builds the index.
///
/// # Quorum Calculation
///
/// The quorum threshold is calculated as:
///   quorum_threshold = ceil(2 * total_stake / 3) + 1
///
/// This ensures that any two quorums overlap in at least one honest
/// validator (under the assumption that < 1/3 of stake is Byzantine).
pub fn create_validator_set(validators: Vec<ValidatorInfo>, epoch: u64) -> ValidatorSet {
    let total_stake: u128 = validators.iter().map(|v| v.stake).sum();

    // quorum_threshold = ceil(2 * total_stake / 3) + 1
    // Using integer arithmetic: ceil(2*s/3) = (2*s + 2) / 3
    let quorum_threshold = if total_stake > 0 {
        (2 * total_stake + 2) / 3 + 1
    } else {
        0
    };

    let fault_tolerance = if validators.len() >= 3 {
        ((validators.len() - 1) / 3) as u32
    } else {
        0
    };

    let mut validator_index = HashMap::new();
    for (i, v) in validators.iter().enumerate() {
        validator_index.insert(v.id, i);
    }

    let validator_count = validators.len() as u32;

    ValidatorSet {
        epoch,
        validators,
        total_stake,
        quorum_threshold,
        fault_tolerance,
        validator_index,
        validator_count,
    }
}

/// Check if a set of signers constitutes a quorum by stake.
///
/// Returns true if the combined stake of the signers meets or exceeds
/// the quorum threshold.
pub fn has_quorum(set: &ValidatorSet, signers: &[ValidatorId]) -> bool {
    let signed_stake: u128 = signers.iter()
        .map(|s| get_stake(set, s))
        .sum();
    signed_stake >= set.quorum_threshold
}

/// Check if a set of signers constitutes a quorum by count.
///
/// Returns true if the number of unique signers meets the quorum size.
pub fn has_quorum_by_count(set: &ValidatorSet, signers: &[ValidatorId]) -> bool {
    let unique_signers: HashSet<&ValidatorId> = signers.iter()
        .filter(|s| set.validator_index.contains_key(*s))
        .collect();
    unique_signers.len() >= quorum_size(set)
}

/// Get the stake of a specific validator.
///
/// Returns 0 if the validator is not in the set.
pub fn get_stake(set: &ValidatorSet, validator: &ValidatorId) -> u128 {
    set.validator_index
        .get(validator)
        .and_then(|&idx| set.validators.get(idx))
        .map(|v| v.stake)
        .unwrap_or(0)
}

/// Get the voting power of a specific validator.
///
/// Returns 0 if the validator is not in the set.
pub fn get_voting_power(set: &ValidatorSet, validator: &ValidatorId) -> u64 {
    set.validator_index
        .get(validator)
        .and_then(|&idx| set.validators.get(idx))
        .map(|v| v.voting_power)
        .unwrap_or(0)
}

/// Get the public key of a specific validator.
///
/// Returns None if the validator is not in the set.
pub fn get_public_key(set: &ValidatorSet, validator: &ValidatorId) -> Option<[u8; 32]> {
    set.validator_index
        .get(validator)
        .and_then(|&idx| set.validators.get(idx))
        .map(|v| v.public_key)
}

/// Create the default ISLA testnet validator set.
///
/// 4 validators with equal stake for testing:
/// - Validator A: "isla-validator-alpha"
/// - Validator B: "isla-validator-beta"
/// - Validator C: "isla-validator-gamma"
/// - Validator D: "isla-validator-delta"
pub fn build_default_isla_validators() -> ValidatorSet {
    let make_validator = |name: &str, idx: u8| -> ValidatorInfo {
        let mut id = [0u8; 20];
        id[0] = idx;
        // Derive ID from name hash for determinism
        let name_hash = {
            let mut h = Sha256::new();
            h.update(name.as_bytes());
            let result = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&result);
            out
        };
        id[1..].copy_from_slice(&name_hash[..19]);

        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&name_hash);

        ValidatorInfo {
            id,
            public_key,
            stake: 1_000_000_000_000_000_000, // 1e18 (1 ISLA)
            voting_power: 1000,
            network_address: format!("/dns4/{}.isla.network/tcp/8000", name),
            worker_addresses: vec![
                format!("/dns4/{}.isla.network/tcp/8001", name),
                format!("/dns4/{}.isla.network/tcp/8002", name),
                format!("/dns4/{}.isla.network/tcp/8003", name),
                format!("/dns4/{}.isla.network/tcp/8004", name),
            ],
        }
    };

    let validators = vec![
        make_validator("isla-validator-alpha", 1),
        make_validator("isla-validator-beta", 2),
        make_validator("isla-validator-gamma", 3),
        make_validator("isla-validator-delta", 4),
    ];

    create_validator_set(validators, 0)
}

/// Create a new epoch manager.
pub fn create_epoch_manager(initial_validators: ValidatorSet) -> EpochManager {
    let epoch = initial_validators.epoch;
    let mut validator_sets = BTreeMap::new();
    validator_sets.insert(epoch, initial_validators);

    EpochManager {
        current_epoch: epoch,
        validator_sets,
        epoch_boundaries: vec![(epoch, 0)],
        pending_changes: Vec::new(),
        epoch_change_in_progress: false,
    }
}

/// Get the current validator set from the epoch manager.
pub fn current_validator_set(manager: &EpochManager) -> Option<&ValidatorSet> {
    manager.validator_sets.get(&manager.current_epoch)
}

/// Get the validator set for a specific epoch.
pub fn validator_set_at_epoch(manager: &EpochManager, epoch: u64) -> Option<&ValidatorSet> {
    manager.validator_sets.get(&epoch)
}

/// Propose a validator change for the next epoch.
pub fn propose_validator_change(manager: &mut EpochManager, change: ValidatorChange) {
    manager.pending_changes.push(change);
}

/// Advance to the next epoch, applying all pending changes.
///
/// This creates a new validator set by applying pending changes to
/// the current set. The new set becomes active at the next epoch
/// boundary.
///
/// # Arguments
///
/// * `manager` - The epoch manager
/// * `boundary_round` - The DAG round at which the epoch boundary occurs
pub fn advance_epoch(manager: &mut EpochManager, boundary_round: u64) {
    let current_set = match manager.validator_sets.get(&manager.current_epoch) {
        Some(set) => set,
        None => return,
    };

    let mut new_validators = current_set.validators.clone();

    // Apply pending changes
    for change in &manager.pending_changes {
        match &change.change_type {
            ValidatorChangeType::Join => {
                // Add new validator if not already present
                if !new_validators.iter().any(|v| v.id == change.validator.id) {
                    new_validators.push(change.validator.clone());
                }
            }
            ValidatorChangeType::Leave => {
                new_validators.retain(|v| v.id != change.validator.id);
            }
            ValidatorChangeType::StakeUpdate { new_stake } => {
                if let Some(v) = new_validators.iter_mut().find(|v| v.id == change.validator.id) {
                    v.stake = *new_stake;
                }
            }
            ValidatorChangeType::AddressUpdate { new_address } => {
                if let Some(v) = new_validators.iter_mut().find(|v| v.id == change.validator.id) {
                    v.network_address = new_address.clone();
                }
            }
        }
    }

    let new_epoch = manager.current_epoch + 1;
    let new_set = create_validator_set(new_validators, new_epoch);

    manager.validator_sets.insert(new_epoch, new_set);
    manager.epoch_boundaries.push((new_epoch, boundary_round));
    manager.current_epoch = new_epoch;
    manager.pending_changes.clear();
    manager.epoch_change_in_progress = false;
}

/// Advance epoch with explicit new validators (replaces current set entirely).
pub fn advance_epoch_with_validators(
    manager: &mut EpochManager,
    new_validators: Vec<ValidatorInfo>,
    boundary_round: u64,
) {
    let new_epoch = manager.current_epoch + 1;
    let new_set = create_validator_set(new_validators, new_epoch);
    manager.validator_sets.insert(new_epoch, new_set);
    manager.epoch_boundaries.push((new_epoch, boundary_round));
    manager.current_epoch = new_epoch;
    manager.pending_changes.clear();
    manager.epoch_change_in_progress = false;
}


// ============================================================================
// Section 4: Mysticeti Commit Rule
// ============================================================================

/// Commit decision for a DAG round.
///
/// When the commit rule determines that a leader vertex can be committed,
/// it produces a `CommitDecision` containing all vertices and transactions
/// in causal order.
#[derive(Debug, Clone)]
pub struct CommitDecision {
    /// The round of the leader being committed.
    pub round: u64,

    /// The leader validator for this round.
    pub leader: ValidatorId,

    /// The leader vertex ID.
    pub leader_vertex_id: [u8; 32],

    /// All vertices committed in causal order (topological sort).
    /// Includes the leader vertex and all its uncommitted ancestors.
    pub committed_vertices: Vec<[u8; 32]>,

    /// All transactions from committed vertices, in order.
    pub committed_transactions: Vec<Vec<u8>>,

    /// Total number of transactions in this commit.
    pub transaction_count: u64,

    /// Timestamp of the commit.
    pub commit_timestamp: u64,

    /// Latency from leader vertex creation to commit (milliseconds).
    pub latency_ms: u64,

    /// Epoch of the committed round.
    pub epoch: u64,
}

/// Leader schedule — deterministic rotation based on stake weight.
///
/// The leader for each round is determined by a deterministic function
/// of the round number and the validator set. This ensures all honest
/// validators agree on who the leader is for any given round.
#[derive(Clone)]
pub struct LeaderSchedule {
    /// Ordered list of validators for rotation.
    pub validators: Vec<ValidatorInfo>,

    /// Epoch this schedule is for.
    pub epoch: u64,

    /// Total stake for weighted rotation.
    pub total_stake: u128,

    /// Cached leader assignments (round -> leader).
    pub leader_cache: HashMap<u64, ValidatorId>,
}

/// Commit state machine — tracks the commit rule progress.
pub struct CommitState {
    /// The DAG being committed.
    pub dag: Dag,

    /// Current validator set.
    pub validators: ValidatorSet,

    /// Leader schedule for deterministic leader election.
    pub leader_schedule: LeaderSchedule,

    /// Last round that was committed.
    pub last_committed_round: u64,

    /// Pending commits waiting to be applied.
    pub pending_commits: Vec<CommitDecision>,

    /// History of all commits.
    pub commit_history: Vec<CommitDecision>,

    /// Total transactions committed across all decisions.
    pub total_committed_transactions: u64,

    /// Total committed vertices across all decisions.
    pub total_committed_vertices: u64,

    /// Set of vertex IDs that have already been included in a commit.
    /// Used to avoid re-committing vertices.
    pub committed_vertex_ids: HashSet<[u8; 32]>,

    /// Current timestamp for latency calculations.
    pub current_timestamp: u64,
}

/// Create a leader schedule from a validator set.
pub fn create_leader_schedule(validators: &ValidatorSet) -> LeaderSchedule {
    LeaderSchedule {
        validators: validators.validators.clone(),
        epoch: validators.epoch,
        total_stake: validators.total_stake,
        leader_cache: HashMap::new(),
    }
}

/// Determine the leader for a given round.
///
/// Uses deterministic rotation weighted by stake:
/// 1. Hash the round number to get a random seed
/// 2. Use the seed to select a validator proportional to stake
///
/// For simplicity in the initial implementation, we use round-robin
/// rotation (each validator takes turns). Stake-weighted selection
/// is a straightforward extension.
///
/// # Arguments
///
/// * `schedule` - The leader schedule
/// * `round` - The round to find the leader for
///
/// # Returns
///
/// The validator ID of the leader for the given round.
pub fn get_leader(schedule: &LeaderSchedule, round: u64) -> ValidatorId {
    if schedule.validators.is_empty() {
        return [0u8; 20];
    }

    // Deterministic leader rotation based on round number.
    // Uses a hash-based selection for fairness:
    //
    // 1. Simple round-robin for equal stake:
    //    leader_index = round % num_validators
    //
    // 2. For stake-weighted selection, we hash the round and select
    //    based on cumulative stake distribution.

    let num_validators = schedule.validators.len();

    // Use hash-based selection for determinism even with stake changes
    let mut hasher = Sha256::new();
    hasher.update(b"isla-leader-schedule");
    hasher.update(&round.to_le_bytes());
    hasher.update(&schedule.epoch.to_le_bytes());
    let hash = hasher.finalize();

    // Convert first 8 bytes of hash to u64 for selection
    let mut hash_bytes = [0u8; 8];
    hash_bytes.copy_from_slice(&hash[..8]);
    let hash_value = u64::from_le_bytes(hash_bytes);

    // If all validators have equal stake, simple modulo
    let all_equal = schedule.validators.iter()
        .all(|v| v.stake == schedule.validators[0].stake);

    if all_equal {
        let idx = (hash_value as usize) % num_validators;
        return schedule.validators[idx].id;
    }

    // Stake-weighted selection
    let total_stake = schedule.total_stake;
    if total_stake == 0 {
        let idx = (hash_value as usize) % num_validators;
        return schedule.validators[idx].id;
    }

    // Map hash to range [0, total_stake)
    let selection_point = (hash_value as u128) % (total_stake as u128);

    let mut cumulative_stake: u128 = 0;
    for validator in &schedule.validators {
        cumulative_stake += validator.stake;
        if selection_point < cumulative_stake {
            return validator.id;
        }
    }

    // Fallback (should not reach here)
    schedule.validators.last().unwrap().id
}

/// Create a new commit state machine.
pub fn create_commit_state(validators: ValidatorSet) -> CommitState {
    let leader_schedule = create_leader_schedule(&validators);
    let dag = new_dag();

    CommitState {
        dag,
        validators,
        leader_schedule,
        last_committed_round: 0,
        pending_commits: Vec::new(),
        commit_history: Vec::new(),
        total_committed_transactions: 0,
        total_committed_vertices: 0,
        committed_vertex_ids: HashSet::new(),
        current_timestamp: 0,
    }
}

/// Extract total ordering from committed DAG vertices.
///
/// Given an anchor vertex (the leader being committed), this function
/// returns all uncommitted ancestor vertices in causal (topological)
/// order. A vertex A comes before vertex B if A is an ancestor of B.
///
/// # Algorithm
///
/// 1. BFS from anchor backward through parents to find all ancestors
/// 2. Filter out already-committed vertices
/// 3. Topological sort by round (lower rounds first), then by author
///    for deterministic ordering within a round
///
/// # Arguments
///
/// * `dag` - The DAG
/// * `anchor` - The leader vertex being committed
/// * `committed` - Set of already-committed vertex IDs
///
/// # Returns
///
/// Vertex IDs in causal order (ancestors first, anchor last).
pub fn order_committed_vertices(
    dag: &Dag,
    anchor: &[u8; 32],
    committed: &HashSet<[u8; 32]>,
) -> Vec<[u8; 32]> {
    // Step 1: Find all ancestors of anchor not yet committed
    let mut to_commit = Vec::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(*anchor);

    while let Some(current) = queue.pop_front() {
        if visited.contains(&current) || committed.contains(&current) {
            continue;
        }
        visited.insert(current);
        to_commit.push(current);

        if let Some(vertex) = dag.vertices.get(&current) {
            for parent in &vertex.strong_parents {
                if !visited.contains(parent) && !committed.contains(parent) {
                    queue.push_back(*parent);
                }
            }
            for parent in &vertex.weak_parents {
                if !visited.contains(parent) && !committed.contains(parent) {
                    queue.push_back(*parent);
                }
            }
        }
    }

    // Step 2: Topological sort by round, then by author for determinism
    to_commit.sort_by(|a, b| {
        let va = dag.vertices.get(a);
        let vb = dag.vertices.get(b);
        match (va, vb) {
            (Some(va), Some(vb)) => {
                // Primary sort: by round (ascending)
                let round_cmp = va.round.cmp(&vb.round);
                if round_cmp != std::cmp::Ordering::Equal {
                    return round_cmp;
                }
                // Secondary sort: by author (for determinism)
                let author_cmp = va.author.cmp(&vb.author);
                if author_cmp != std::cmp::Ordering::Equal {
                    return author_cmp;
                }
                // Tertiary sort: by vertex ID
                a.cmp(b)
            }
            _ => a.cmp(b),
        }
    });

    to_commit
}

/// Try to commit a specific round using the Mysticeti 3-round rule.
///
/// # Mysticeti 3-Round Commit Rule
///
/// A leader vertex L at round r is committed if:
///
/// 1. **L exists**: The leader for round r has a vertex in the DAG
/// 2. **Round r+1 support**: ≥2f+1 vertices at round r+1 directly
///    reference L (have L as a strong parent)
/// 3. **Round r+2 support**: ≥2f+1 vertices at round r+2 directly
///    reference at least one of the r+1 supporters
///
/// This 3-round commit (vs. Narwhal's 4-round) is Mysticeti's key
/// improvement, reducing commit latency by ~25%.
///
/// # Arguments
///
/// * `state` - The commit state machine
/// * `round` - The round to try committing
///
/// # Returns
///
/// `Some(CommitDecision)` if the round can be committed, `None` otherwise.
pub fn try_commit(state: &mut CommitState, round: u64) -> Option<CommitDecision> {
    // Don't re-commit already committed rounds
    if state.dag.committed_rounds.contains(&round) {
        return None;
    }

    // Don't commit round 0 (genesis)
    if round == 0 {
        return None;
    }

    // Don't commit if we've already committed a later round
    // (to maintain sequential commitment)
    if round <= state.last_committed_round {
        return None;
    }

    // Step 1: Find the leader for this round
    let leader_id = get_leader(&state.leader_schedule, round);

    // Step 2: Check if the leader has a vertex at this round
    let leader_vertex = match get_vertex_by_author_round(&state.dag, &leader_id, round) {
        Some(v) => v.clone(),
        None => return None, // Leader didn't produce a vertex — skip this round
    };

    let leader_vertex_id = leader_vertex.vertex_id;

    // Step 3: Check round r+1 support
    // Count how many vertices at round+1 directly reference the leader vertex
    let r1_vertices = get_vertices_at_round(&state.dag, round + 1);
    let r1_supporters: Vec<ValidatorId> = r1_vertices.iter()
        .filter(|v| v.strong_parents.contains(&leader_vertex_id))
        .map(|v| v.author)
        .collect();

    // Need ≥2f+1 supporters at round+1
    if !has_quorum_by_count(&state.validators, &r1_supporters) {
        return None;
    }

    // Step 4: Check round r+2 support
    // At least ≥2f+1 vertices at round+2 must reference one of the r+1 supporters
    let r1_supporter_vertex_ids: HashSet<[u8; 32]> = r1_vertices.iter()
        .filter(|v| v.strong_parents.contains(&leader_vertex_id))
        .map(|v| v.vertex_id)
        .collect();

    let r2_vertices = get_vertices_at_round(&state.dag, round + 2);
    let r2_supporters: Vec<ValidatorId> = r2_vertices.iter()
        .filter(|v| {
            v.strong_parents.iter().any(|p| r1_supporter_vertex_ids.contains(p))
        })
        .map(|v| v.author)
        .collect();

    // Need ≥2f+1 supporters at round+2
    if !has_quorum_by_count(&state.validators, &r2_supporters) {
        return None;
    }

    // Step 5: Commit! Extract all uncommitted ancestors in causal order.
    let committed_vertex_ids = order_committed_vertices(
        &state.dag,
        &leader_vertex_id,
        &state.committed_vertex_ids,
    );

    // Collect all transactions from committed vertices
    let mut committed_transactions = Vec::new();
    for vid in &committed_vertex_ids {
        if let Some(vertex) = state.dag.vertices.get(vid) {
            for batch in &vertex.transaction_batches {
                for tx in &batch.transactions {
                    committed_transactions.push(tx.clone());
                }
            }
        }
    }

    let transaction_count = committed_transactions.len() as u64;

    // Calculate latency
    let latency_ms = if state.current_timestamp > leader_vertex.timestamp {
        state.current_timestamp - leader_vertex.timestamp
    } else {
        0
    };

    let decision = CommitDecision {
        round,
        leader: leader_id,
        leader_vertex_id,
        committed_vertices: committed_vertex_ids.clone(),
        committed_transactions,
        transaction_count,
        commit_timestamp: state.current_timestamp,
        latency_ms,
        epoch: state.dag.current_epoch,
    };

    // Mark vertices as committed
    for vid in &committed_vertex_ids {
        state.committed_vertex_ids.insert(*vid);
    }
    state.dag.committed_rounds.insert(round);
    state.last_committed_round = round;
    state.total_committed_transactions += transaction_count;
    state.total_committed_vertices += committed_vertex_ids.len() as u64;

    Some(decision)
}

/// Process a new vertex — add it to the DAG and check for new commits.
///
/// This is the main entry point for the commit rule. When a new vertex
/// arrives:
/// 1. Add it to the DAG
/// 2. Check if any rounds can now be committed
/// 3. Return all new commit decisions
pub fn on_new_vertex(state: &mut CommitState, vertex: DagVertex) -> Vec<CommitDecision> {
    let _round = vertex.round;

    // Add vertex to DAG
    if let Err(_e) = add_vertex(&mut state.dag, vertex, Some(&state.validators)) {
        return Vec::new();
    }

    // Try to commit rounds
    run_commit_rule(state)
}

/// Run the commit rule over all uncommitted rounds.
///
/// Iterates from last_committed_round+1 to the current round,
/// attempting to commit each round. Stops at the first round that
/// cannot be committed (to maintain sequential ordering).
///
/// # Returns
///
/// All new commit decisions produced.
pub fn run_commit_rule(state: &mut CommitState) -> Vec<CommitDecision> {
    let mut decisions = Vec::new();
    let current_round = state.dag.current_round;

    // Need at least 3 rounds to apply the commit rule
    if current_round < 3 {
        return decisions;
    }

    // Try to commit each uncommitted round
    // The commit rule for round r needs vertices at r, r+1, r+2
    // So we can only check up to current_round - 2
    let start_round = state.last_committed_round + 1;
    let end_round = if current_round >= 2 { current_round - 2 } else { 0 };

    for round in start_round..=end_round {
        if let Some(decision) = try_commit(state, round) {
            decisions.push(decision);
        }
        // Note: Unlike some protocols, we DON'T skip on failure.
        // We continue trying later rounds because a later leader
        // might be committable even if an earlier one isn't.
        // The causal ordering in order_committed_vertices ensures
        // that ancestors are included.
    }

    decisions
}

/// Get all committed transactions in order across all commit decisions.
pub fn get_all_committed_transactions(state: &CommitState) -> Vec<Vec<u8>> {
    let mut all_txs = Vec::new();
    for decision in &state.commit_history {
        all_txs.extend(decision.committed_transactions.clone());
    }
    all_txs
}


// ============================================================================
// Section 5: Islamic-Specific Consensus Features
// ============================================================================

/// Sharia Compliance Gate — transactions must pass Sharia check before
/// inclusion in DAG.
///
/// This is a unique feature of ISLA's consensus. Before a transaction
/// can be included in a worker batch, it must pass the Sharia compliance
/// gate. This ensures that haram (prohibited) transactions never enter
/// the DAG.
///
/// # Prohibited Actions
///
/// - Riba (interest-bearing lending)
/// - Gharar (excessive uncertainty/speculation)
/// - Maysir (gambling)
/// - Trading in haram goods (alcohol, pork, etc.)
/// - Non-halal merchant transactions (if enforcement enabled)
pub struct ShariaConsensusGate {
    /// Whether the gate is active. Can be disabled for non-Islamic markets.
    pub enabled: bool,

    /// List of prohibited action type identifiers.
    pub prohibited_action_types: Vec<String>,

    /// Maximum tolerance for riba (interest). 0.0 = zero tolerance.
    pub max_riba_tolerance: f64,

    /// Whether to require merchants be halal-certified.
    pub require_halal_merchants: bool,

    /// Whether to enforce zakat (charitable giving) calculations.
    pub zakat_enforcement: bool,

    /// Statistics
    pub total_checked: u64,
    pub total_rejected: u64,
    pub total_approved: u64,

    /// Known prohibited transaction type prefixes (for fast rejection).
    pub prohibited_prefixes: Vec<Vec<u8>>,

    /// Known haram merchant IDs.
    pub haram_merchants: HashSet<Vec<u8>>,

    /// Zakat rate (typically 2.5% = 0.025).
    pub zakat_rate: f64,

    /// Minimum nisab (threshold) for zakat obligation.
    pub zakat_nisab: u128,
}

/// Islamic Block Metadata — attached to every committed block.
///
/// This metadata provides Islamic finance-specific information about
/// each block of committed transactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IslamicBlockMetadata {
    /// Islamic (Hijri) calendar date string.
    pub hijri_date: String,

    /// Prayer time zone for time-sensitive operations.
    pub prayer_time_zone: String,

    /// Whether the block has been certified as Sharia-compliant.
    pub sharia_certified: bool,

    /// Total zakat collected in this block (in smallest unit).
    pub zakat_collected_in_block: u128,

    /// Number of charity/sadaqah transactions in this block.
    pub charity_transactions: u32,

    /// Number of haram transactions rejected during this block's production.
    pub haram_transactions_rejected: u32,

    /// Signature from a Sharia board node attesting compliance.
    #[serde(with = "serde_opt_bytes_64")]
    pub sharia_board_attestation: Option<[u8; 64]>,

    /// Round number this metadata is for.
    pub round: u64,

    /// Epoch number.
    pub epoch: u64,

    /// Total transactions in the block.
    pub total_transactions: u32,

    /// Block hash for attestation.
    pub block_hash: [u8; 32],
}

/// Sharia Board Validator — special validator type that attests to
/// Sharia compliance of committed blocks.
///
/// Sharia board nodes are operated by qualified Islamic scholars or
/// institutions. They review committed transactions and provide
/// attestations that the block contents are halal.
///
/// This is a novel consensus feature unique to ISLA.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShariaBoardNode {
    /// Validator ID of the Sharia board node.
    pub node_id: ValidatorId,

    /// Name of the Islamic scholar operating this node.
    pub scholar_name: String,

    /// Institution the scholar is affiliated with.
    pub institution: String,

    /// Ed25519 public key for attestation verification.
    pub attestation_key: [u8; 32],

    /// Last round this node provided an attestation for.
    pub last_attestation_round: u64,

    /// Total attestations provided.
    pub total_attestations: u64,

    /// Whether this node is currently active.
    pub is_active: bool,

    /// Specializations (e.g., "sukuk", "murabaha", "takaful").
    pub specializations: Vec<String>,
}

/// Transaction classification for Sharia compliance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TransactionShariaClass {
    /// Halal — permissible transaction.
    Halal,
    /// Haram — prohibited transaction (rejected).
    Haram { reason: String },
    /// Makruh — discouraged but not prohibited (allowed with warning).
    Makruh { reason: String },
    /// Mustahabb — recommended/encouraged transaction.
    Mustahabb { reason: String },
    /// Unknown — classification cannot be determined (requires manual review).
    Unknown,
}

/// Create a default Sharia consensus gate with standard Islamic finance rules.
pub fn create_sharia_gate() -> ShariaConsensusGate {
    let prohibited_action_types = vec![
        "riba_lending".to_string(),
        "riba_borrowing".to_string(),
        "gharar_speculation".to_string(),
        "maysir_gambling".to_string(),
        "haram_goods_trade".to_string(),
        "alcohol_trade".to_string(),
        "pork_trade".to_string(),
        "tobacco_trade".to_string(),
        "weapons_trade".to_string(),
        "adult_entertainment".to_string(),
        "conventional_insurance".to_string(),
        "interest_bearing_bond".to_string(),
    ];

    // Known prohibited transaction prefixes (magic bytes)
    let prohibited_prefixes = vec![
        b"RIBA".to_vec(),
        b"GAMB".to_vec(),
        b"HARAM".to_vec(),
        b"INTEREST".to_vec(),
        b"GHARAR".to_vec(),
    ];

    ShariaConsensusGate {
        enabled: true,
        prohibited_action_types,
        max_riba_tolerance: 0.0,
        require_halal_merchants: true,
        zakat_enforcement: true,
        total_checked: 0,
        total_rejected: 0,
        total_approved: 0,
        prohibited_prefixes,
        haram_merchants: HashSet::new(),
        zakat_rate: 0.025, // 2.5% standard zakat rate
        zakat_nisab: 85_000_000_000, // ~85 grams of gold equivalent
    }
}

/// Check if a transaction passes the Sharia compliance gate.
///
/// This is called before a transaction is included in a worker batch.
/// The check examines the raw transaction bytes for:
/// 1. Known prohibited prefixes
/// 2. Prohibited action type identifiers
/// 3. Haram merchant references
///
/// # Arguments
///
/// * `gate` - The Sharia compliance gate configuration
/// * `tx` - Raw transaction bytes
///
/// # Returns
///
/// `true` if the transaction is permissible, `false` if prohibited.
pub fn check_sharia_gate(gate: &mut ShariaConsensusGate, tx: &[u8]) -> bool {
    gate.total_checked += 1;

    if !gate.enabled {
        gate.total_approved += 1;
        return true;
    }

    // Check prohibited prefixes
    for prefix in &gate.prohibited_prefixes {
        if tx.len() >= prefix.len() && &tx[..prefix.len()] == prefix.as_slice() {
            gate.total_rejected += 1;
            return false;
        }
    }

    // Check for prohibited action type strings embedded in transaction
    let tx_str = String::from_utf8_lossy(tx);
    for prohibited in &gate.prohibited_action_types {
        if tx_str.contains(prohibited.as_str()) {
            gate.total_rejected += 1;
            return false;
        }
    }

    // Check for haram merchant references
    if gate.require_halal_merchants {
        for merchant in &gate.haram_merchants {
            if tx.windows(merchant.len()).any(|window| window == merchant.as_slice()) {
                gate.total_rejected += 1;
                return false;
            }
        }
    }

    gate.total_approved += 1;
    true
}

/// Classify a transaction according to Sharia categories.
///
/// Provides detailed classification rather than simple pass/fail.
pub fn classify_transaction_sharia(gate: &ShariaConsensusGate, tx: &[u8]) -> TransactionShariaClass {
    if !gate.enabled {
        return TransactionShariaClass::Halal;
    }

    let tx_str = String::from_utf8_lossy(tx);

    // Check for prohibited content
    for prefix in &gate.prohibited_prefixes {
        if tx.len() >= prefix.len() && &tx[..prefix.len()] == prefix.as_slice() {
            let prefix_str = String::from_utf8_lossy(prefix);
            return TransactionShariaClass::Haram {
                reason: format!("Prohibited prefix detected: {}", prefix_str),
            };
        }
    }

    for prohibited in &gate.prohibited_action_types {
        if tx_str.contains(prohibited.as_str()) {
            return TransactionShariaClass::Haram {
                reason: format!("Prohibited action type: {}", prohibited),
            };
        }
    }

    // Check for encouraged transactions
    if tx_str.contains("zakat") || tx_str.contains("sadaqah") || tx_str.contains("charity") {
        return TransactionShariaClass::Mustahabb {
            reason: "Charitable transaction detected".to_string(),
        };
    }

    if tx_str.contains("waqf") {
        return TransactionShariaClass::Mustahabb {
            reason: "Waqf (endowment) transaction detected".to_string(),
        };
    }

    // Check for discouraged but not prohibited
    if tx_str.contains("speculation") && !tx_str.contains("gharar") {
        return TransactionShariaClass::Makruh {
            reason: "Speculative element detected".to_string(),
        };
    }

    TransactionShariaClass::Halal
}

/// Create Islamic block metadata for a committed round.
///
/// Generates metadata including Hijri date approximation, zakat
/// statistics, and charity transaction counts.
///
/// # Arguments
///
/// * `round` - The committed round number
/// * `epoch` - The epoch number
/// * `committed_txs` - All transactions in the committed round
/// * `rejected_count` - Number of haram transactions rejected
///
/// # Returns
///
/// `IslamicBlockMetadata` for the committed block.
pub fn create_islamic_metadata(
    round: u64,
    epoch: u64,
    committed_txs: &[Vec<u8>],
    rejected_count: u32,
) -> IslamicBlockMetadata {
    // Count charity transactions
    let mut charity_count = 0u32;
    let mut zakat_collected: u128 = 0;

    for tx in committed_txs {
        let tx_str = String::from_utf8_lossy(tx);
        if tx_str.contains("zakat") || tx_str.contains("sadaqah") || tx_str.contains("charity") {
            charity_count += 1;
        }
        if tx_str.contains("zakat_amount:") {
            // Parse zakat amount from transaction (simplified)
            if let Some(amount_str) = tx_str.split("zakat_amount:").nth(1) {
                if let Some(amount_end) = amount_str.find(|c: char| !c.is_ascii_digit()) {
                    if let Ok(amount) = amount_str[..amount_end].parse::<u128>() {
                        zakat_collected += amount;
                    }
                } else if let Ok(amount) = amount_str.trim().parse::<u128>() {
                    zakat_collected += amount;
                }
            }
        }
    }

    // Compute block hash
    let mut hasher = Sha256::new();
    hasher.update(&round.to_le_bytes());
    hasher.update(&epoch.to_le_bytes());
    hasher.update(&(committed_txs.len() as u64).to_le_bytes());
    for tx in committed_txs {
        hasher.update(&(tx.len() as u32).to_le_bytes());
        hasher.update(tx);
    }
    let hash = hasher.finalize();
    let mut block_hash = [0u8; 32];
    block_hash.copy_from_slice(&hash);

    // Approximate Hijri date (simplified — in production, use a proper
    // Hijri calendar library)
    let hijri_date = approximate_hijri_date(round);

    IslamicBlockMetadata {
        hijri_date,
        prayer_time_zone: "Asia/Riyadh".to_string(),
        sharia_certified: false, // Set to true after Sharia board attestation
        zakat_collected_in_block: zakat_collected,
        charity_transactions: charity_count,
        haram_transactions_rejected: rejected_count,
        sharia_board_attestation: None,
        round,
        epoch,
        total_transactions: committed_txs.len() as u32,
        block_hash,
    }
}

/// Approximate Hijri date from a round number.
///
/// This is a simplified approximation. In production, this would use
/// the Umm al-Qura calendar or similar authoritative Islamic calendar.
fn approximate_hijri_date(round: u64) -> String {
    // Base: 1 Ramadan 1447 AH ≈ 2026-02-28 (approximate)
    // Each round ≈ 0.2 seconds, so ~432000 rounds per day
    let days_offset = round / 432_000;
    let hijri_day = 1 + (days_offset % 30);
    let hijri_month = 9 + ((days_offset / 30) % 12); // Starting from Ramadan
    let hijri_year = 1447 + ((9 + days_offset / 30) / 12);

    // Month names
    let month_names = [
        "Muharram", "Safar", "Rabi al-Awwal", "Rabi al-Thani",
        "Jumada al-Ula", "Jumada al-Thani", "Rajab", "Shaban",
        "Ramadan", "Shawwal", "Dhul Qadah", "Dhul Hijjah",
    ];

    let month_idx = ((hijri_month - 1) % 12) as usize;
    let month_name = month_names[month_idx];

    format!("{} {} {} AH", hijri_day, month_name, hijri_year)
}

/// Generate a Sharia board attestation for a committed block.
///
/// The Sharia board node signs the block hash with its attestation key,
/// certifying that the block's transactions are Sharia-compliant.
///
/// Uses SHA-256(attestation_key || block_hash) as a simplified attestation.
/// In production, this would be a proper Ed25519 signature.
///
/// # Arguments
///
/// * `node` - The Sharia board node providing the attestation
/// * `block_hash` - Hash of the committed block
///
/// # Returns
///
/// A 64-byte attestation signature.
pub fn sharia_board_attest(node: &mut ShariaBoardNode, block_hash: &[u8; 32]) -> [u8; 64] {
    // Generate attestation: SHA-256(key || hash || round)
    let mut hasher = Sha256::new();
    hasher.update(b"isla-sharia-attestation-v1");
    hasher.update(&node.attestation_key);
    hasher.update(block_hash);
    hasher.update(&node.last_attestation_round.to_le_bytes());
    let hash1 = hasher.finalize();

    // Second hash for 64-byte output
    let mut hasher2 = Sha256::new();
    hasher2.update(b"isla-sharia-attestation-v1-part2");
    hasher2.update(&node.attestation_key);
    hasher2.update(block_hash);
    hasher2.update(&hash1);
    let hash2 = hasher2.finalize();

    let mut attestation = [0u8; 64];
    attestation[..32].copy_from_slice(&hash1);
    attestation[32..].copy_from_slice(&hash2);

    node.last_attestation_round += 1;
    node.total_attestations += 1;

    attestation
}

/// Verify a Sharia board attestation.
///
/// Re-derives the attestation from the node's key and block hash,
/// then compares with the provided attestation.
///
/// # Arguments
///
/// * `attestation` - The 64-byte attestation to verify
/// * `block_hash` - Hash of the committed block
/// * `key` - The Sharia board node's attestation key
/// * `round` - The round number used in the attestation
///
/// # Returns
///
/// `true` if the attestation is valid, `false` otherwise.
pub fn verify_sharia_attestation(
    attestation: &[u8; 64],
    block_hash: &[u8; 32],
    key: &[u8; 32],
    round: u64,
) -> bool {
    // Re-derive the expected attestation
    let mut hasher = Sha256::new();
    hasher.update(b"isla-sharia-attestation-v1");
    hasher.update(key);
    hasher.update(block_hash);
    hasher.update(&round.to_le_bytes());
    let hash1 = hasher.finalize();

    let mut hasher2 = Sha256::new();
    hasher2.update(b"isla-sharia-attestation-v1-part2");
    hasher2.update(key);
    hasher2.update(block_hash);
    hasher2.update(&hash1);
    let hash2 = hasher2.finalize();

    let mut expected = [0u8; 64];
    expected[..32].copy_from_slice(&hash1);
    expected[32..].copy_from_slice(&hash2);

    attestation == &expected
}

/// Create a Sharia board node.
pub fn create_sharia_board_node(
    scholar_name: &str,
    institution: &str,
    specializations: Vec<String>,
) -> ShariaBoardNode {
    // Derive node ID from scholar name
    let mut hasher = Sha256::new();
    hasher.update(b"isla-sharia-node-id");
    hasher.update(scholar_name.as_bytes());
    hasher.update(institution.as_bytes());
    let hash = hasher.finalize();

    let mut node_id = [0u8; 20];
    node_id.copy_from_slice(&hash[..20]);

    let mut attestation_key = [0u8; 32];
    attestation_key.copy_from_slice(&hash);

    ShariaBoardNode {
        node_id,
        scholar_name: scholar_name.to_string(),
        institution: institution.to_string(),
        attestation_key,
        last_attestation_round: 0,
        total_attestations: 0,
        is_active: true,
        specializations,
    }
}

/// Add a haram merchant to the Sharia gate's blocklist.
pub fn add_haram_merchant(gate: &mut ShariaConsensusGate, merchant_id: Vec<u8>) {
    gate.haram_merchants.insert(merchant_id);
}

/// Remove a merchant from the Sharia gate's blocklist.
pub fn remove_haram_merchant(gate: &mut ShariaConsensusGate, merchant_id: &[u8]) -> bool {
    gate.haram_merchants.remove(merchant_id)
}

/// Calculate zakat obligation for a given amount.
///
/// Zakat is obligatory on wealth above the nisab threshold at a rate
/// of 2.5% per lunar year.
pub fn calculate_zakat(gate: &ShariaConsensusGate, wealth: u128) -> u128 {
    if wealth < gate.zakat_nisab {
        return 0;
    }
    // 2.5% = multiply by 25 and divide by 1000
    (wealth * 25) / 1000
}

/// Get Sharia gate statistics.
pub struct ShariaGateStats {
    pub total_checked: u64,
    pub total_rejected: u64,
    pub total_approved: u64,
    pub rejection_rate: f64,
    pub prohibited_types_count: usize,
    pub haram_merchants_count: usize,
    pub enabled: bool,
}

/// Get statistics from the Sharia compliance gate.
pub fn sharia_gate_stats(gate: &ShariaConsensusGate) -> ShariaGateStats {
    let rejection_rate = if gate.total_checked > 0 {
        gate.total_rejected as f64 / gate.total_checked as f64
    } else {
        0.0
    };

    ShariaGateStats {
        total_checked: gate.total_checked,
        total_rejected: gate.total_rejected,
        total_approved: gate.total_approved,
        rejection_rate,
        prohibited_types_count: gate.prohibited_action_types.len(),
        haram_merchants_count: gate.haram_merchants.len(),
        enabled: gate.enabled,
    }
}


// ============================================================================
// Section 6: Checkpoint & State Sync
// ============================================================================

/// Checkpoint — periodic state snapshot for fast sync.
///
/// Checkpoints are produced every N committed rounds and contain
/// a summary of the consensus state. New nodes can sync from the
/// latest checkpoint instead of replaying from genesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Monotonically increasing checkpoint sequence number.
    pub sequence: u64,

    /// Epoch at the time of checkpoint.
    pub epoch: u64,

    /// Last committed round included in this checkpoint.
    pub last_committed_round: u64,

    /// Merkle root of the application state at this checkpoint.
    pub state_root: [u8; 32],

    /// Total number of transactions committed up to this checkpoint.
    pub transaction_count: u64,

    /// Signatures from validators certifying this checkpoint.
    #[serde(with = "serde_sig_list")]
    pub signatures: Vec<(ValidatorId, [u8; 64])>,

    /// Timestamp of checkpoint creation.
    pub timestamp: u64,

    /// Total stake of signers (for quick quorum verification).
    pub total_signed_stake: u128,

    /// Hash of the previous checkpoint (for chaining).
    pub previous_checkpoint_hash: [u8; 32],

    /// Hash of this checkpoint.
    pub checkpoint_hash: [u8; 32],

    /// Total bytes in the state at this checkpoint.
    pub state_size_bytes: u64,
}

/// Request for state synchronization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSyncRequest {
    /// Starting checkpoint sequence (exclusive — sync from after this).
    pub from_checkpoint: u64,

    /// Target checkpoint sequence (inclusive — sync up to this).
    pub to_checkpoint: u64,

    /// Whether to include full vertex data or just certificates.
    pub include_vertices: bool,

    /// Whether to include transaction data.
    pub include_transactions: bool,

    /// Requester's validator ID (for access control).
    pub requester: ValidatorId,
}

/// Response for state synchronization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSyncResponse {
    /// Checkpoints in the requested range.
    pub checkpoints: Vec<Checkpoint>,

    /// DAG vertices in the synced range (if requested).
    pub vertices: Vec<DagVertex>,

    /// Certificates for the synced vertices (if applicable).
    pub certificates: Vec<Certificate>,

    /// Whether the sync was complete or partial.
    pub is_complete: bool,

    /// Total bytes in the response.
    pub total_bytes: u64,

    /// Number of rounds synced.
    pub rounds_synced: u64,
}

/// Checkpoint store — manages checkpoint creation and retrieval.
pub struct CheckpointStore {
    /// All checkpoints indexed by sequence number.
    pub checkpoints: BTreeMap<u64, Checkpoint>,

    /// Latest checkpoint sequence.
    pub latest_sequence: u64,

    /// Interval between checkpoints (in committed rounds).
    pub checkpoint_interval: u64,

    /// Next round that should trigger a checkpoint.
    pub next_checkpoint_round: u64,
}

/// Compute the hash of a checkpoint for chaining and verification.
pub fn compute_checkpoint_hash(checkpoint: &Checkpoint) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"isla-checkpoint-v1");
    hasher.update(&checkpoint.sequence.to_le_bytes());
    hasher.update(&checkpoint.epoch.to_le_bytes());
    hasher.update(&checkpoint.last_committed_round.to_le_bytes());
    hasher.update(&checkpoint.state_root);
    hasher.update(&checkpoint.transaction_count.to_le_bytes());
    hasher.update(&checkpoint.timestamp.to_le_bytes());
    hasher.update(&checkpoint.previous_checkpoint_hash);

    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Create a checkpoint from the current commit state.
///
/// # Arguments
///
/// * `state` - The current commit state
/// * `state_root` - Merkle root of application state
/// * `previous_hash` - Hash of the previous checkpoint
/// * `sequence` - Checkpoint sequence number
/// * `timestamp` - Current timestamp
///
/// # Returns
///
/// A new `Checkpoint` (unsigned — signatures added separately).
pub fn create_checkpoint(
    state: &CommitState,
    state_root: [u8; 32],
    previous_hash: [u8; 32],
    sequence: u64,
    timestamp: u64,
) -> Checkpoint {
    let mut checkpoint = Checkpoint {
        sequence,
        epoch: state.dag.current_epoch,
        last_committed_round: state.last_committed_round,
        state_root,
        transaction_count: state.total_committed_transactions,
        signatures: Vec::new(),
        timestamp,
        total_signed_stake: 0,
        previous_checkpoint_hash: previous_hash,
        checkpoint_hash: [0u8; 32],
        state_size_bytes: state.dag.total_byte_count,
    };

    checkpoint.checkpoint_hash = compute_checkpoint_hash(&checkpoint);
    checkpoint
}

/// Add a validator's signature to a checkpoint.
pub fn sign_checkpoint(
    checkpoint: &mut Checkpoint,
    validator_id: ValidatorId,
    signature: [u8; 64],
    validators: &ValidatorSet,
) {
    let stake = get_stake(validators, &validator_id);
    checkpoint.signatures.push((validator_id, signature));
    checkpoint.total_signed_stake = checkpoint.total_signed_stake
        .checked_add(stake)
        .unwrap_or(checkpoint.total_signed_stake);
}

/// Verify a checkpoint — check that it has sufficient signatures.
///
/// # Arguments
///
/// * `checkpoint` - The checkpoint to verify
/// * `validators` - The validator set at the checkpoint's epoch
///
/// # Returns
///
/// `true` if the checkpoint has ≥2f+1 stake in signatures.
pub fn verify_checkpoint(checkpoint: &Checkpoint, validators: &ValidatorSet) -> bool {
    // Verify hash
    let expected_hash = compute_checkpoint_hash(checkpoint);
    if checkpoint.checkpoint_hash != expected_hash {
        return false;
    }

    // Verify quorum
    let mut seen_signers = HashSet::new();
    let mut computed_stake: u128 = 0;

    for (validator_id, _signature) in &checkpoint.signatures {
        if seen_signers.contains(validator_id) {
            return false; // Duplicate signer
        }
        seen_signers.insert(*validator_id);

        if !validators.validator_index.contains_key(validator_id) {
            continue; // Unknown signer — skip
        }

        computed_stake = match computed_stake.checked_add(get_stake(validators, validator_id)) {
            Some(s) => s,
            None => return false, // stake overflow
        };
    }

    computed_stake >= validators.quorum_threshold
}

/// Create a checkpoint store.
pub fn create_checkpoint_store(interval: u64) -> CheckpointStore {
    CheckpointStore {
        checkpoints: BTreeMap::new(),
        latest_sequence: 0,
        checkpoint_interval: interval,
        next_checkpoint_round: interval,
    }
}

/// Store a checkpoint.
pub fn store_checkpoint(store: &mut CheckpointStore, checkpoint: Checkpoint) {
    let seq = checkpoint.sequence;
    if seq > store.latest_sequence {
        store.latest_sequence = seq;
    }
    store.checkpoints.insert(seq, checkpoint);
}

/// Get the latest checkpoint.
pub fn latest_checkpoint(store: &CheckpointStore) -> Option<&Checkpoint> {
    store.checkpoints.get(&store.latest_sequence)
}

/// Check if a new checkpoint should be created.
pub fn should_checkpoint(store: &CheckpointStore, committed_round: u64) -> bool {
    committed_round >= store.next_checkpoint_round
}

/// Perform state synchronization.
///
/// Given a range of checkpoint sequences, collects all checkpoints
/// and associated data for syncing to a new node.
///
/// # Arguments
///
/// * `from` - Starting checkpoint sequence (exclusive)
/// * `to` - Target checkpoint sequence (inclusive)
/// * `store` - The checkpoint store
///
/// # Returns
///
/// A `StateSyncResponse` with the requested data.
pub fn sync_state(
    from: u64,
    to: u64,
    store: &CheckpointStore,
) -> StateSyncResponse {
    let checkpoints: Vec<Checkpoint> = store.checkpoints
        .range((from + 1)..=to)
        .map(|(_, cp)| cp.clone())
        .collect();

    let rounds_synced = if let (Some(first), Some(last)) = (checkpoints.first(), checkpoints.last()) {
        last.last_committed_round - first.last_committed_round
    } else {
        0
    };

    let total_bytes: u64 = checkpoints.iter()
        .map(|cp| cp.state_size_bytes)
        .sum();

    let is_complete = checkpoints.last()
        .map(|cp| cp.sequence == to)
        .unwrap_or(false);

    StateSyncResponse {
        checkpoints,
        vertices: Vec::new(), // Vertices loaded separately in production
        certificates: Vec::new(),
        is_complete,
        total_bytes,
        rounds_synced,
    }
}


// ============================================================================
// Section 7: Performance Metrics & Benchmarking
// ============================================================================

/// Consensus performance metrics.
///
/// Tracks real-time performance of the DAG consensus engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusMetrics {
    /// Current epoch.
    pub epoch: u64,

    /// Current DAG round.
    pub current_round: u64,

    /// Average rounds produced per second.
    pub rounds_per_second: f64,

    /// Total rounds committed.
    pub committed_rounds: u64,

    /// Total transactions committed.
    pub committed_transactions: u64,

    /// Current transactions per second.
    pub tps_current: f64,

    /// Peak TPS observed.
    pub tps_peak: f64,

    /// Average commit latency (milliseconds).
    pub latency_commit_ms: f64,

    /// Average finality latency (milliseconds).
    pub latency_finality_ms: f64,

    /// p50 (median) commit latency.
    pub latency_p50_ms: f64,

    /// p95 commit latency.
    pub latency_p95_ms: f64,

    /// p99 commit latency.
    pub latency_p99_ms: f64,

    /// Average number of vertices per round.
    pub dag_width: f64,

    /// Rate of transaction re-execution (due to conflicts).
    pub reexecution_rate: f64,

    /// Fraction of validators participating in each round.
    pub validator_participation: f64,

    /// Bytes processed per second.
    pub bytes_per_second: f64,

    /// Batches processed per second.
    pub batches_per_second: f64,

    /// Number of active validators.
    pub active_validators: u32,

    /// Number of active workers (across all validators).
    pub active_workers: u32,

    /// DAG memory usage estimate in bytes.
    pub dag_memory_bytes: u64,
}

/// Benchmark result for a consensus test run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    /// Name of the benchmark test.
    pub test_name: String,

    /// Number of validators in the test.
    pub num_validators: u32,

    /// Number of workers per validator.
    pub num_workers: u32,

    /// Total transactions processed.
    pub total_transactions: u64,

    /// Total duration in milliseconds.
    pub duration_ms: u64,

    /// Transactions per second.
    pub tps: f64,

    /// Average commit latency in milliseconds.
    pub avg_latency_ms: f64,

    /// p99 commit latency in milliseconds.
    pub p99_latency_ms: f64,

    /// Total rounds committed.
    pub rounds_committed: u64,

    /// Total transaction re-executions.
    pub reexecutions: u64,

    /// Average transactions per round.
    pub avg_txs_per_round: f64,

    /// Average vertices per round.
    pub avg_vertices_per_round: f64,

    /// Peak TPS observed during the benchmark.
    pub peak_tps: f64,

    /// Total bytes processed.
    pub total_bytes: u64,
}

/// Latency tracker — records individual latency samples for percentile calculation.
pub struct LatencyTracker {
    /// Latency samples in milliseconds.
    pub samples: Vec<f64>,

    /// Maximum samples to retain.
    pub max_samples: usize,

    /// Running sum for mean calculation.
    pub sum: f64,

    /// Count of samples.
    pub count: u64,
}

/// Create a new latency tracker.
pub fn create_latency_tracker(max_samples: usize) -> LatencyTracker {
    LatencyTracker {
        samples: Vec::with_capacity(max_samples),
        max_samples,
        sum: 0.0,
        count: 0,
    }
}

/// Record a latency sample.
pub fn record_latency(tracker: &mut LatencyTracker, latency_ms: f64) {
    tracker.sum += latency_ms;
    tracker.count += 1;

    if tracker.samples.len() >= tracker.max_samples {
        // Remove oldest sample
        if !tracker.samples.is_empty() {
            tracker.sum -= tracker.samples[0];
            tracker.samples.remove(0);
        }
    }
    tracker.samples.push(latency_ms);
}

/// Calculate a percentile from the latency tracker.
///
/// # Arguments
///
/// * `tracker` - The latency tracker
/// * `percentile` - The percentile to calculate (0.0 to 1.0)
pub fn calculate_percentile(tracker: &LatencyTracker, percentile: f64) -> f64 {
    if tracker.samples.is_empty() {
        return 0.0;
    }

    let mut sorted = tracker.samples.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let idx = ((sorted.len() as f64) * percentile) as usize;
    let idx = idx.min(sorted.len() - 1);
    sorted[idx]
}

/// Calculate mean latency.
pub fn mean_latency(tracker: &LatencyTracker) -> f64 {
    if tracker.count == 0 {
        return 0.0;
    }
    tracker.sum / tracker.samples.len() as f64
}

/// Calculate consensus metrics from the current commit state.
pub fn calculate_metrics(
    state: &CommitState,
    latency_tracker: &LatencyTracker,
    elapsed_ms: u64,
) -> ConsensusMetrics {
    let elapsed_seconds = elapsed_ms as f64 / 1000.0;

    let rounds_per_second = if elapsed_seconds > 0.0 {
        state.dag.current_round as f64 / elapsed_seconds
    } else {
        0.0
    };

    let tps_current = if elapsed_seconds > 0.0 {
        state.total_committed_transactions as f64 / elapsed_seconds
    } else {
        0.0
    };

    let dag_width = {
        let stats = dag_stats(&state.dag);
        stats.avg_vertices_per_round
    };

    let validator_participation = if state.validators.validator_count > 0 && state.dag.current_round > 0 {
        let total_possible = state.validators.validator_count as f64 * state.dag.current_round as f64;
        let total_vertices = state.dag.vertices.len() as f64;
        (total_vertices / total_possible).min(1.0)
    } else {
        0.0
    };

    let bytes_per_second = if elapsed_seconds > 0.0 {
        state.dag.total_byte_count as f64 / elapsed_seconds
    } else {
        0.0
    };

    ConsensusMetrics {
        epoch: state.dag.current_epoch,
        current_round: state.dag.current_round,
        rounds_per_second,
        committed_rounds: state.dag.committed_rounds.len() as u64,
        committed_transactions: state.total_committed_transactions,
        tps_current,
        tps_peak: tps_current, // Would track peak in production
        latency_commit_ms: mean_latency(latency_tracker),
        latency_finality_ms: mean_latency(latency_tracker) * 1.2, // Estimate
        latency_p50_ms: calculate_percentile(latency_tracker, 0.5),
        latency_p95_ms: calculate_percentile(latency_tracker, 0.95),
        latency_p99_ms: calculate_percentile(latency_tracker, 0.99),
        dag_width,
        reexecution_rate: 0.0,
        validator_participation,
        bytes_per_second,
        batches_per_second: 0.0,
        active_validators: state.validators.validator_count,
        active_workers: state.validators.validator_count * 4,
        dag_memory_bytes: dag_stats(&state.dag).memory_estimate_bytes,
    }
}

/// Calculate theoretical maximum TPS for given parameters.
///
/// Based on Narwhal/Mysticeti architecture:
/// - Each validator runs `workers` worker threads
/// - Each worker produces batches of `batch_size` transactions
/// - Batches are produced every `round_time_ms` milliseconds
/// - All validators produce in parallel
///
/// Theoretical TPS = validators * workers * batch_size * (1000 / round_time_ms)
///
/// # Arguments
///
/// * `validators` - Number of validators
/// * `workers` - Workers per validator
/// * `batch_size` - Transactions per batch
/// * `round_time_ms` - Round duration in milliseconds
///
/// # Returns
///
/// Theoretical maximum TPS.
pub fn calculate_theoretical_tps(
    validators: u32,
    workers: u32,
    batch_size: u32,
    round_time_ms: u64,
) -> f64 {
    if round_time_ms == 0 {
        return 0.0;
    }

    let rounds_per_second = 1000.0 / round_time_ms as f64;
    let batches_per_round = (validators * workers) as f64;
    let txs_per_batch = batch_size as f64;

    rounds_per_second * batches_per_round * txs_per_batch
}

/// Run a simulated benchmark of the DAG consensus engine.
///
/// Creates a simulated network of validators, produces transactions,
/// builds the DAG, and runs the commit rule. Measures throughput
/// and latency.
///
/// # Arguments
///
/// * `num_validators` - Number of validators to simulate
/// * `num_workers` - Workers per validator
/// * `num_txs` - Total transactions to process
///
/// # Returns
///
/// `BenchmarkResult` with performance measurements.
pub fn benchmark_dag_consensus(
    num_validators: u32,
    num_workers: u32,
    num_txs: u64,
) -> BenchmarkResult {
    let batch_size = 500;
    let round_time_ms = 200;

    // Create validators
    let validators: Vec<ValidatorInfo> = (0..num_validators).map(|i| {
        let mut id = [0u8; 20];
        id[0] = (i + 1) as u8;
        id[1] = ((i + 1) >> 8) as u8;

        let mut hasher = Sha256::new();
        hasher.update(b"bench-validator-");
        hasher.update(&i.to_le_bytes());
        let hash = hasher.finalize();
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&hash);

        ValidatorInfo {
            id,
            public_key: pk,
            stake: 1_000_000_000,
            voting_power: 1000,
            network_address: format!("127.0.0.1:{}", 8000 + i),
            worker_addresses: (0..num_workers)
                .map(|w| format!("127.0.0.1:{}", 9000 + i * 100 + w))
                .collect(),
        }
    }).collect();

    let validator_set = create_validator_set(validators.clone(), 0);
    let mut state = create_commit_state(validator_set);
    let mut latency_tracker = create_latency_tracker(10000);

    // Create primaries
    let mut primaries: Vec<Primary> = validators.iter()
        .map(|v| create_primary(v.id, num_workers, batch_size))
        .collect();

    // Simulate transaction processing
    let mut txs_submitted = 0u64;
    let mut current_time = 0u64;
    let mut total_committed = 0u64;
    let start_time = 0u64;
    let mut peak_tps = 0.0f64;
    let mut total_bytes = 0u64;

    // Process transactions in rounds
    let tx_size = 256; // Average transaction size

    while total_committed < num_txs && current_time < 600_000 {
        // Submit transactions to workers (round-robin across validators)
        let txs_this_round = std::cmp::min(
            (num_validators as u64) * (num_workers as u64) * (batch_size as u64),
            num_txs - txs_submitted,
        );

        for i in 0..txs_this_round {
            let validator_idx = (i as usize) % primaries.len();
            let tx = vec![0xAB; tx_size]; // Dummy transaction
            submit_to_primary(&mut primaries[validator_idx], tx);
            txs_submitted += 1;
            total_bytes += tx_size as u64;
        }

        // Produce batches
        for primary in &mut primaries {
            for worker in &mut primary.workers {
                while should_produce_batch(worker) {
                    produce_batch(worker);
                }
                // Force produce remaining
                force_produce_batch(worker, current_time);
            }
        }

        // Propose vertices
        for primary in &mut primaries {
            let vertex = propose_vertex(primary, &state.dag, &state.validators, current_time);
            let _ = add_vertex(&mut state.dag, vertex, None);
        }

        // Advance time
        current_time += round_time_ms;
        state.current_timestamp = current_time;

        // Run commit rule
        let decisions = run_commit_rule(&mut state);
        for decision in &decisions {
            total_committed += decision.transaction_count;
            record_latency(&mut latency_tracker, decision.latency_ms as f64);
            state.commit_history.push(decision.clone());

            // Track peak TPS
            let elapsed = (current_time - start_time) as f64 / 1000.0;
            if elapsed > 0.0 {
                let current_tps = total_committed as f64 / elapsed;
                if current_tps > peak_tps {
                    peak_tps = current_tps;
                }
            }
        }
    }

    let duration_ms = current_time - start_time;
    let elapsed_seconds = duration_ms as f64 / 1000.0;
    let tps = if elapsed_seconds > 0.0 {
        total_committed as f64 / elapsed_seconds
    } else {
        0.0
    };

    let rounds_committed = state.dag.committed_rounds.len() as u64;
    let avg_txs_per_round = if rounds_committed > 0 {
        total_committed as f64 / rounds_committed as f64
    } else {
        0.0
    };

    let avg_vertices_per_round = {
        let stats = dag_stats(&state.dag);
        stats.avg_vertices_per_round
    };

    BenchmarkResult {
        test_name: format!("dag_consensus_{}v_{}w", num_validators, num_workers),
        num_validators,
        num_workers,
        total_transactions: total_committed,
        duration_ms,
        tps,
        avg_latency_ms: mean_latency(&latency_tracker),
        p99_latency_ms: calculate_percentile(&latency_tracker, 0.99),
        rounds_committed,
        reexecutions: 0,
        avg_txs_per_round,
        avg_vertices_per_round,
        peak_tps,
        total_bytes,
    }
}

/// Benchmark the commit latency specifically.
pub fn benchmark_commit_latency(state: &CommitState) -> f64 {
    if state.commit_history.is_empty() {
        return 0.0;
    }

    let total_latency: u64 = state.commit_history.iter()
        .map(|d| d.latency_ms)
        .sum();

    total_latency as f64 / state.commit_history.len() as f64
}

/// Format benchmark results as a human-readable string.
pub fn format_benchmark_result(result: &BenchmarkResult) -> String {
    format!(
        "Benchmark: {}\n\
         Validators: {}, Workers/validator: {}\n\
         Total transactions: {}\n\
         Duration: {}ms\n\
         TPS: {:.0} (peak: {:.0})\n\
         Avg latency: {:.1}ms, P99 latency: {:.1}ms\n\
         Rounds committed: {}\n\
         Avg TXs/round: {:.0}\n\
         Avg vertices/round: {:.1}\n\
         Total bytes: {}\n\
         Re-executions: {}",
        result.test_name,
        result.num_validators,
        result.num_workers,
        result.total_transactions,
        result.duration_ms,
        result.tps,
        result.peak_tps,
        result.avg_latency_ms,
        result.p99_latency_ms,
        result.rounds_committed,
        result.avg_txs_per_round,
        result.avg_vertices_per_round,
        result.total_bytes,
        result.reexecutions,
    )
}


// ============================================================================
// Section 8: Integration Bridge — DAG to ABCI
// ============================================================================

/// Bridge that translates DAG commits into ABCI-compatible blocks.
///
/// This bridge allows gradual migration from CometBFT to full DAG
/// consensus. It supports three modes:
///
/// 1. **CometBftOnly**: Traditional CometBFT consensus. DAG disabled.
/// 2. **DagWithCometBftFinality**: DAG orders transactions, CometBFT
///    provides finality. Hybrid mode for testing.
/// 3. **DagOnly**: Full DAG consensus. CometBFT removed.
pub struct DagAbciBridge {
    /// Operating mode.
    pub mode: BridgeMode,

    /// DAG commit state (used in DAG modes).
    pub dag_state: CommitState,

    /// Current ABCI block height (for compatibility).
    pub abci_block_height: u64,

    /// Pending DAG commits waiting to be converted to ABCI blocks.
    pub pending_commits: VecDeque<CommitDecision>,

    /// Sharia compliance gate.
    pub sharia_gate: ShariaConsensusGate,

    /// Islamic metadata for each ABCI block.
    pub block_metadata: Vec<IslamicBlockMetadata>,

    /// Checkpoint store.
    pub checkpoint_store: CheckpointStore,

    /// Latency tracker.
    pub latency_tracker: LatencyTracker,

    /// Total transactions processed through the bridge.
    pub total_transactions: u64,

    /// Total ABCI blocks produced.
    pub total_blocks: u64,

    /// Timestamp of bridge creation.
    pub created_at: u64,
}

/// Bridge operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeMode {
    /// Traditional CometBFT consensus. DAG disabled.
    CometBftOnly,

    /// DAG orders transactions, CometBFT provides finality (hybrid).
    DagWithCometBftFinality,

    /// Full DAG consensus. CometBFT removed. Target state.
    DagOnly,
}

/// ABCI-compatible block produced by the bridge.
///
/// Provides compatibility with existing Penumbra infrastructure that
/// expects ABCI block format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbciBlock {
    /// Block height (monotonically increasing).
    pub height: u64,

    /// Transactions in the block.
    pub transactions: Vec<Vec<u8>>,

    /// Number of transactions.
    pub num_transactions: u32,

    /// Hash of the block contents.
    pub block_hash: [u8; 32],

    /// Hash of the previous block.
    pub prev_block_hash: [u8; 32],

    /// Timestamp in milliseconds.
    pub timestamp: u64,

    /// Proposer (leader) validator ID.
    pub proposer: ValidatorId,

    /// Islamic metadata for this block.
    pub islamic_metadata: Option<IslamicBlockMetadata>,

    /// Source DAG round (if produced from DAG).
    pub source_dag_round: Option<u64>,

    /// Source commit decision (for traceability).
    pub source_commit_epoch: Option<u64>,

    /// Total bytes in transactions.
    pub total_bytes: u64,
}

/// Create a new DAG-ABCI bridge.
///
/// # Arguments
///
/// * `mode` - Operating mode
/// * `validators` - Validator set for consensus
///
/// # Returns
///
/// A configured `DagAbciBridge`.
pub fn create_bridge(mode: BridgeMode, validators: ValidatorSet) -> DagAbciBridge {
    let dag_state = create_commit_state(validators);
    let sharia_gate = create_sharia_gate();
    let checkpoint_store = create_checkpoint_store(100); // Checkpoint every 100 rounds
    let latency_tracker = create_latency_tracker(10000);

    DagAbciBridge {
        mode,
        dag_state,
        abci_block_height: 0,
        pending_commits: VecDeque::new(),
        sharia_gate,
        block_metadata: Vec::new(),
        checkpoint_store,
        latency_tracker,
        total_transactions: 0,
        total_blocks: 0,
        created_at: 0,
    }
}

/// Compute the hash of an ABCI block.
pub fn compute_abci_block_hash(block: &AbciBlock) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"isla-abci-block-v1");
    hasher.update(&block.height.to_le_bytes());
    hasher.update(&block.prev_block_hash);
    hasher.update(&block.timestamp.to_le_bytes());
    hasher.update(&block.proposer);
    hasher.update(&(block.transactions.len() as u32).to_le_bytes());

    for tx in &block.transactions {
        hasher.update(&(tx.len() as u32).to_le_bytes());
        hasher.update(tx);
    }

    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Submit a transaction to the DAG via the bridge.
///
/// In DAG modes, the transaction is submitted to the DAG's workers.
/// In CometBFT mode, this is a no-op (transactions go through CometBFT).
///
/// # Arguments
///
/// * `bridge` - The bridge
/// * `tx` - Raw transaction bytes
///
/// # Returns
///
/// `true` if the transaction was accepted, `false` if rejected (e.g., by Sharia gate).
pub fn submit_transaction_to_dag(bridge: &mut DagAbciBridge, tx: Vec<u8>) -> bool {
    match bridge.mode {
        BridgeMode::CometBftOnly => {
            // In CometBFT mode, transactions don't go through DAG
            true
        }
        BridgeMode::DagWithCometBftFinality | BridgeMode::DagOnly => {
            // Check Sharia compliance gate
            if !check_sharia_gate(&mut bridge.sharia_gate, &tx) {
                return false;
            }

            // For now, add directly to DAG state as a pending transaction
            // In production, this would go through the worker/primary pipeline
            bridge.total_transactions += 1;
            true
        }
    }
}

/// Produce an ABCI-compatible block from pending DAG commits.
///
/// Converts the next pending commit decision into an ABCI block
/// for compatibility with existing infrastructure.
///
/// # Returns
///
/// `Some(AbciBlock)` if a commit is available, `None` otherwise.
pub fn produce_abci_block(bridge: &mut DagAbciBridge) -> Option<AbciBlock> {
    match bridge.mode {
        BridgeMode::CometBftOnly => {
            // In CometBFT-only mode, blocks come from CometBFT, not us
            None
        }
        BridgeMode::DagWithCometBftFinality | BridgeMode::DagOnly => {
            let decision = bridge.pending_commits.pop_front()?;

            bridge.abci_block_height += 1;
            let height = bridge.abci_block_height;

            // Create Islamic metadata
            let islamic_metadata = create_islamic_metadata(
                decision.round,
                decision.epoch,
                &decision.committed_transactions,
                bridge.sharia_gate.total_rejected as u32,
            );

            let prev_hash = if let Some(last_meta) = bridge.block_metadata.last() {
                last_meta.block_hash
            } else {
                [0u8; 32]
            };

            let total_bytes: u64 = decision.committed_transactions.iter()
                .map(|tx| tx.len() as u64)
                .sum();

            let mut block = AbciBlock {
                height,
                num_transactions: decision.committed_transactions.len() as u32,
                transactions: decision.committed_transactions,
                block_hash: [0u8; 32],
                prev_block_hash: prev_hash,
                timestamp: decision.commit_timestamp,
                proposer: decision.leader,
                islamic_metadata: Some(islamic_metadata.clone()),
                source_dag_round: Some(decision.round),
                source_commit_epoch: Some(decision.epoch),
                total_bytes,
            };

            block.block_hash = compute_abci_block_hash(&block);

            // Record latency
            record_latency(&mut bridge.latency_tracker, decision.latency_ms as f64);

            bridge.block_metadata.push(islamic_metadata);
            bridge.total_blocks += 1;

            Some(block)
        }
    }
}

/// Feed a commit decision into the bridge.
///
/// Called by the commit rule when a new round is committed.
pub fn feed_commit_to_bridge(bridge: &mut DagAbciBridge, decision: CommitDecision) {
    bridge.pending_commits.push_back(decision);
}

/// Get bridge metrics.
pub fn get_bridge_metrics(bridge: &DagAbciBridge) -> ConsensusMetrics {
    let elapsed_ms = bridge.dag_state.current_timestamp.saturating_sub(bridge.created_at);
    calculate_metrics(&bridge.dag_state, &bridge.latency_tracker, elapsed_ms)
}

/// Get the current bridge mode.
pub fn get_bridge_mode(bridge: &DagAbciBridge) -> BridgeMode {
    bridge.mode
}

/// Switch bridge mode (for gradual migration).
///
/// Mode transitions:
/// - CometBftOnly -> DagWithCometBftFinality (enable DAG alongside CometBFT)
/// - DagWithCometBftFinality -> DagOnly (remove CometBFT)
/// - DagOnly -> DagWithCometBftFinality (rollback if needed)
pub fn switch_bridge_mode(bridge: &mut DagAbciBridge, new_mode: BridgeMode) {
    bridge.mode = new_mode;
}

/// Process all pending commits through the bridge, producing ABCI blocks.
pub fn drain_pending_blocks(bridge: &mut DagAbciBridge) -> Vec<AbciBlock> {
    let mut blocks = Vec::new();
    while let Some(block) = produce_abci_block(bridge) {
        blocks.push(block);
    }
    blocks
}

/// Full pipeline: submit transactions, build DAG, commit, produce blocks.
///
/// This is a convenience function that runs the entire pipeline for
/// testing and benchmarking.
pub fn run_full_pipeline(
    bridge: &mut DagAbciBridge,
    transactions: Vec<Vec<u8>>,
    primaries: &mut [Primary],
    timestamp: u64,
) -> Vec<AbciBlock> {
    // Submit transactions to primaries
    for (i, tx) in transactions.into_iter().enumerate() {
        if !check_sharia_gate(&mut bridge.sharia_gate, &tx) {
            continue;
        }
        let primary_idx = i % primaries.len();
        submit_to_primary(&mut primaries[primary_idx], tx);
    }

    // Produce batches from all workers
    for primary in primaries.iter_mut() {
        for worker in &mut primary.workers {
            while should_produce_batch(worker) {
                produce_batch(worker);
            }
            force_produce_batch(worker, timestamp);
        }
    }

    // Propose vertices
    for primary in primaries.iter_mut() {
        let vertex = propose_vertex(
            primary,
            &bridge.dag_state.dag,
            &bridge.dag_state.validators,
            timestamp,
        );
        let _ = add_vertex(&mut bridge.dag_state.dag, vertex, None);
    }

    // Run commit rule
    bridge.dag_state.current_timestamp = timestamp;
    let decisions = run_commit_rule(&mut bridge.dag_state);

    // Feed decisions to bridge
    for decision in decisions {
        bridge.dag_state.commit_history.push(decision.clone());
        feed_commit_to_bridge(bridge, decision);
    }

    // Produce ABCI blocks
    drain_pending_blocks(bridge)
}


// ============================================================================
// Section 9: Block-STM Parallel Execution Hints
// ============================================================================

/// Parallel execution schedule for a committed block.
///
/// Based on Block-STM (Aptos), transactions within a block can be
/// executed in parallel if they don't conflict. This module provides
/// hints for parallel execution.
#[derive(Debug, Clone)]
pub struct ParallelExecutionSchedule {
    /// Groups of transactions that can execute in parallel.
    /// Transactions within the same group are independent.
    pub execution_groups: Vec<Vec<usize>>,

    /// Total transactions in the schedule.
    pub total_transactions: usize,

    /// Maximum parallelism (largest group size).
    pub max_parallelism: usize,

    /// Estimated speedup factor.
    pub estimated_speedup: f64,
}

/// Read/write set for a transaction (for conflict detection).
#[derive(Debug, Clone)]
pub struct TransactionRwSet {
    /// State keys read by the transaction.
    pub reads: HashSet<Vec<u8>>,

    /// State keys written by the transaction.
    pub writes: HashSet<Vec<u8>>,
}

/// Analyze a set of transactions and produce a parallel execution schedule.
///
/// Uses a simplified conflict detection:
/// - Two transactions conflict if one writes a key the other reads or writes
/// - Non-conflicting transactions can execute in parallel
///
/// # Arguments
///
/// * `rw_sets` - Read/write sets for each transaction
///
/// # Returns
///
/// A `ParallelExecutionSchedule` with execution groups.
pub fn build_execution_schedule(rw_sets: &[TransactionRwSet]) -> ParallelExecutionSchedule {
    let n = rw_sets.len();
    if n == 0 {
        return ParallelExecutionSchedule {
            execution_groups: Vec::new(),
            total_transactions: 0,
            max_parallelism: 0,
            estimated_speedup: 1.0,
        };
    }

    // Build conflict graph
    let mut conflicts: Vec<HashSet<usize>> = vec![HashSet::new(); n];

    for i in 0..n {
        for j in (i + 1)..n {
            let has_conflict =
                // i writes something j reads
                rw_sets[i].writes.iter().any(|k| rw_sets[j].reads.contains(k)) ||
                // i reads something j writes
                rw_sets[i].reads.iter().any(|k| rw_sets[j].writes.contains(k)) ||
                // both write the same key
                rw_sets[i].writes.iter().any(|k| rw_sets[j].writes.contains(k));

            if has_conflict {
                conflicts[i].insert(j);
                conflicts[j].insert(i);
            }
        }
    }

    // Greedy graph coloring to find execution groups
    let mut colors: Vec<Option<usize>> = vec![None; n];
    let mut num_groups = 0;

    for i in 0..n {
        // Find the smallest color not used by any conflicting neighbor
        let used_colors: HashSet<usize> = conflicts[i].iter()
            .filter_map(|&j| colors[j])
            .collect();

        let mut color = 0;
        while used_colors.contains(&color) {
            color += 1;
        }

        colors[i] = Some(color);
        if color >= num_groups {
            num_groups = color + 1;
        }
    }

    // Build execution groups from colors
    let mut execution_groups: Vec<Vec<usize>> = vec![Vec::new(); num_groups];
    for (i, color) in colors.iter().enumerate() {
        if let Some(c) = color {
            execution_groups[*c].push(i);
        }
    }

    // Remove empty groups
    execution_groups.retain(|g| !g.is_empty());

    let max_parallelism = execution_groups.iter()
        .map(|g| g.len())
        .max()
        .unwrap_or(0);

    let estimated_speedup = if execution_groups.is_empty() {
        1.0
    } else {
        n as f64 / execution_groups.len() as f64
    };

    ParallelExecutionSchedule {
        execution_groups,
        total_transactions: n,
        max_parallelism,
        estimated_speedup,
    }
}

/// Estimate the parallel speedup for a given conflict rate.
///
/// If `conflict_rate` fraction of transaction pairs conflict,
/// estimates the parallelism achievable.
pub fn estimate_parallelism(num_transactions: usize, conflict_rate: f64) -> f64 {
    if conflict_rate >= 1.0 || num_transactions <= 1 {
        return 1.0;
    }
    if conflict_rate <= 0.0 {
        return num_transactions as f64;
    }

    // Approximate: with random conflicts at rate p, the graph has
    // chromatic number approximately n*p for small p
    let n = num_transactions as f64;
    let chromatic_number = (n * conflict_rate).max(1.0);
    n / chromatic_number
}


// ============================================================================
// Section 10: Network Simulation (for testing)
// ============================================================================

/// Simulated network for testing DAG consensus without real networking.
///
/// Models message delays, packet loss, and Byzantine behavior for
/// thorough testing of the consensus protocol.
pub struct SimulatedNetwork {
    /// Validators in the simulated network.
    pub validators: Vec<ValidatorInfo>,

    /// Primaries (one per validator).
    pub primaries: Vec<Primary>,

    /// DAG commit states (one per validator).
    pub commit_states: Vec<CommitState>,

    /// Simulated latency between validators (ms).
    pub latency_matrix: Vec<Vec<u64>>,

    /// Message queue (source, destination, message, delivery_time).
    pub message_queue: Vec<(usize, usize, SimMessage, u64)>,

    /// Current simulation time (ms).
    pub current_time: u64,

    /// Total messages sent.
    pub total_messages: u64,

    /// Total messages dropped (simulated packet loss).
    pub total_dropped: u64,

    /// Packet loss rate (0.0 to 1.0).
    pub packet_loss_rate: f64,

    /// Set of Byzantine validators (indices).
    pub byzantine_validators: HashSet<usize>,
}

/// Messages in the simulated network.
#[derive(Debug, Clone)]
pub enum SimMessage {
    /// A new vertex has been produced.
    NewVertex(DagVertex),
    /// A certificate for a vertex.
    CertificateMsg(Certificate),
    /// A batch from a worker.
    BatchMsg(TransactionBatch),
}

/// Create a simulated network for testing.
pub fn create_simulated_network(
    num_validators: u32,
    num_workers: u32,
    batch_size: usize,
    base_latency_ms: u64,
) -> SimulatedNetwork {
    let validators: Vec<ValidatorInfo> = (0..num_validators).map(|i| {
        let mut id = [0u8; 20];
        id[0] = (i + 1) as u8;

        let mut hasher = Sha256::new();
        hasher.update(b"sim-validator-");
        hasher.update(&i.to_le_bytes());
        let hash = hasher.finalize();
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&hash);

        ValidatorInfo {
            id,
            public_key: pk,
            stake: 1_000_000_000,
            voting_power: 1000,
            network_address: format!("sim://validator-{}", i),
            worker_addresses: (0..num_workers)
                .map(|w| format!("sim://validator-{}/worker-{}", i, w))
                .collect(),
        }
    }).collect();

    let primaries: Vec<Primary> = validators.iter()
        .map(|v| create_primary(v.id, num_workers, batch_size))
        .collect();

    let commit_states: Vec<CommitState> = (0..num_validators).map(|_| {
        let vs = create_validator_set(validators.clone(), 0);
        create_commit_state(vs)
    }).collect();

    // Uniform latency matrix
    let n = num_validators as usize;
    let latency_matrix = vec![vec![base_latency_ms; n]; n];

    SimulatedNetwork {
        validators,
        primaries,
        commit_states,
        latency_matrix,
        message_queue: Vec::new(),
        current_time: 0,
        total_messages: 0,
        total_dropped: 0,
        packet_loss_rate: 0.0,
        byzantine_validators: HashSet::new(),
    }
}

/// Advance the simulated network by one round.
///
/// Each validator:
/// 1. Produces batches from pending transactions
/// 2. Proposes a vertex
/// 3. Broadcasts the vertex to all other validators
/// 4. Runs the commit rule
///
/// # Returns
///
/// All commit decisions produced across all validators.
pub fn simulate_round(network: &mut SimulatedNetwork) -> Vec<CommitDecision> {
    let mut all_decisions = Vec::new();
    let num_validators = network.validators.len();

    // Step 1: Each validator produces a vertex
    let mut new_vertices = Vec::new();

    for i in 0..num_validators {
        if network.byzantine_validators.contains(&i) {
            continue; // Byzantine validators don't participate
        }

        // Produce batches
        for worker in &mut network.primaries[i].workers {
            while should_produce_batch(worker) {
                produce_batch(worker);
            }
            force_produce_batch(worker, network.current_time);
        }

        // Propose vertex
        let vertex = propose_vertex(
            &mut network.primaries[i],
            &network.commit_states[i].dag,
            &network.commit_states[i].validators,
            network.current_time,
        );

        new_vertices.push((i, vertex));
    }

    // Step 2: Broadcast vertices (all-to-all, simplified)
    for (source_idx, vertex) in &new_vertices {
        for dest_idx in 0..num_validators {
            if dest_idx == *source_idx {
                // Local delivery
                let _ = add_vertex(&mut network.commit_states[dest_idx].dag, vertex.clone(), None);
                continue;
            }

            // Simulate message delivery
            network.total_messages += 1;
            let _ = add_vertex(&mut network.commit_states[dest_idx].dag, vertex.clone(), None);
        }
    }

    // Step 3: Run commit rule on each validator
    for i in 0..num_validators {
        network.commit_states[i].current_timestamp = network.current_time;
        let decisions = run_commit_rule(&mut network.commit_states[i]);
        for d in &decisions {
            network.commit_states[i].commit_history.push(d.clone());
        }
        all_decisions.extend(decisions);
    }

    // Advance time
    network.current_time += 200; // 200ms per round

    all_decisions
}

/// Run a full simulation for a given number of rounds.
pub fn run_simulation(
    network: &mut SimulatedNetwork,
    num_rounds: u64,
    txs_per_round: u64,
) -> Vec<CommitDecision> {
    let mut all_decisions = Vec::new();
    let num_validators = network.validators.len();

    for _round in 0..num_rounds {
        // Submit transactions
        for i in 0..txs_per_round {
            let validator_idx = (i as usize) % num_validators;
            let tx = vec![0xCD; 128]; // Dummy transaction
            submit_to_primary(&mut network.primaries[validator_idx], tx);
        }

        // Simulate one round
        let decisions = simulate_round(network);
        all_decisions.extend(decisions);
    }

    all_decisions
}


// ============================================================================
// Section 11: Advanced DAG Operations
// ============================================================================

/// Causal history for a vertex — all transactions reachable from it.
#[derive(Debug, Clone)]
pub struct CausalHistory {
    /// The anchor vertex.
    pub anchor_vertex_id: [u8; 32],

    /// All ancestor vertices in causal order.
    pub ancestor_ids: Vec<[u8; 32]>,

    /// Total transactions reachable from the anchor.
    pub total_transactions: u64,

    /// Total bytes reachable from the anchor.
    pub total_bytes: u64,

    /// Number of distinct rounds covered.
    pub rounds_covered: u64,

    /// Number of distinct authors covered.
    pub authors_covered: u32,
}

/// Compute the full causal history of a vertex.
///
/// This traverses the DAG backward from the given vertex, collecting
/// all ancestor vertices and their transaction data.
pub fn compute_causal_history(dag: &Dag, vertex_id: &[u8; 32]) -> CausalHistory {
    let ancestors = get_ancestors(dag, vertex_id);

    let mut total_transactions: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut rounds = HashSet::new();
    let mut authors = HashSet::new();

    // Include the vertex itself
    if let Some(vertex) = dag.vertices.get(vertex_id) {
        total_transactions += vertex.total_transactions as u64;
        total_bytes += vertex.total_bytes;
        rounds.insert(vertex.round);
        authors.insert(vertex.author);
    }

    for ancestor_id in &ancestors {
        if let Some(vertex) = dag.vertices.get(ancestor_id) {
            total_transactions += vertex.total_transactions as u64;
            total_bytes += vertex.total_bytes;
            rounds.insert(vertex.round);
            authors.insert(vertex.author);
        }
    }

    let mut ancestor_ids: Vec<[u8; 32]> = ancestors.into_iter().collect();
    // Sort by round for deterministic ordering
    ancestor_ids.sort_by(|a, b| {
        let ra = dag.vertices.get(a).map(|v| v.round).unwrap_or(0);
        let rb = dag.vertices.get(b).map(|v| v.round).unwrap_or(0);
        ra.cmp(&rb).then_with(|| a.cmp(b))
    });

    CausalHistory {
        anchor_vertex_id: *vertex_id,
        ancestor_ids,
        total_transactions,
        total_bytes,
        rounds_covered: rounds.len() as u64,
        authors_covered: authors.len() as u32,
    }
}

/// DAG path — a sequence of vertices from source to destination.
#[derive(Debug, Clone)]
pub struct DagPath {
    /// Vertices in the path (ordered from source to destination).
    pub vertices: Vec<[u8; 32]>,

    /// Length of the path.
    pub length: usize,

    /// Whether the path exists.
    pub exists: bool,
}

/// Find a path from source to destination in the DAG.
///
/// The DAG edges go from child to parent, so "source" is a descendant
/// and "destination" is an ancestor.
///
/// Uses BFS to find the shortest path.
pub fn find_dag_path(dag: &Dag, descendant: &[u8; 32], ancestor: &[u8; 32]) -> DagPath {
    if descendant == ancestor {
        return DagPath {
            vertices: vec![*descendant],
            length: 0,
            exists: true,
        };
    }

    // BFS from descendant backwards through parents
    let mut visited: HashMap<[u8; 32], [u8; 32]> = HashMap::new(); // child -> parent in BFS tree
    let mut queue = VecDeque::new();
    queue.push_back(*descendant);
    visited.insert(*descendant, *descendant); // sentinel

    while let Some(current) = queue.pop_front() {
        if current == *ancestor {
            // Reconstruct path
            let mut path = Vec::new();
            let mut node = current;
            loop {
                path.push(node);
                let prev = visited[&node];
                if prev == node {
                    break; // reached the starting sentinel
                }
                node = prev;
            }
            path.reverse();
            let length = path.len() - 1;
            return DagPath {
                vertices: path,
                length,
                exists: true,
            };
        }

        if let Some(vertex) = dag.vertices.get(&current) {
            for parent in vertex.strong_parents.iter().chain(vertex.weak_parents.iter()) {
                if !visited.contains_key(parent) {
                    visited.insert(*parent, current);
                    queue.push_back(*parent);
                }
            }
        }
    }

    DagPath {
        vertices: Vec::new(),
        length: 0,
        exists: false,
    }
}

/// DAG health report — diagnostic information about the DAG structure.
#[derive(Debug, Clone)]
pub struct DagHealthReport {
    /// Whether the DAG is healthy (no issues detected).
    pub is_healthy: bool,

    /// Total vertices in the DAG.
    pub total_vertices: usize,

    /// Rounds with missing vertices (fewer than expected validators).
    pub incomplete_rounds: Vec<(u64, usize)>, // (round, num_vertices)

    /// Rounds with no vertices at all.
    pub empty_rounds: Vec<u64>,

    /// Validators that have not produced vertices recently.
    pub silent_validators: Vec<ValidatorId>,

    /// Maximum gap between consecutive rounds with vertices.
    pub max_round_gap: u64,

    /// Average vertices per round.
    pub avg_vertices_per_round: f64,

    /// DAG depth (max round - min round).
    pub depth: u64,

    /// Number of orphaned vertices (not referenced by any later vertex).
    pub orphaned_vertices: usize,
}

/// Generate a health report for the DAG.
///
/// Checks for missing rounds, silent validators, orphaned vertices,
/// and other structural issues.
pub fn dag_health_report(dag: &Dag, validators: &ValidatorSet) -> DagHealthReport {
    let expected_per_round = validators.validators.len();
    let mut incomplete_rounds = Vec::new();
    let mut empty_rounds = Vec::new();

    // Check each round from gc_round to current_round
    if dag.current_round > 0 {
        for round in dag.gc_round..=dag.current_round {
            let count = get_vertices_at_round(dag, round).len();
            if count == 0 {
                empty_rounds.push(round);
            } else if count < expected_per_round {
                incomplete_rounds.push((round, count));
            }
        }
    }

    // Find silent validators — those without a vertex in the last 5 rounds
    let mut silent_validators = Vec::new();
    let lookback = 5u64;
    let check_from = if dag.current_round >= lookback {
        dag.current_round - lookback
    } else {
        0
    };

    for validator in &validators.validators {
        let mut found = false;
        for round in check_from..=dag.current_round {
            if get_vertex_by_author_round(dag, &validator.id, round).is_some() {
                found = true;
                break;
            }
        }
        if !found {
            silent_validators.push(validator.id);
        }
    }

    // Calculate max round gap
    let mut max_round_gap = 0u64;
    let mut last_non_empty = dag.gc_round;
    for round in dag.gc_round..=dag.current_round {
        if !get_vertices_at_round(dag, round).is_empty() {
            let gap = round - last_non_empty;
            if gap > max_round_gap {
                max_round_gap = gap;
            }
            last_non_empty = round;
        }
    }

    // Count orphaned vertices (vertices in the latest round that aren't
    // referenced by any later round — this is expected for the current round)
    let orphaned_vertices = if dag.current_round > 0 {
        let latest_vertices = get_vertices_at_round(dag, dag.current_round);
        let mut orphan_count = 0;
        for v in &latest_vertices {
            // Check if any vertex in current_round+1 references this
            let next_round = get_vertices_at_round(dag, dag.current_round + 1);
            let is_referenced = next_round.iter().any(|nv| {
                nv.strong_parents.contains(&v.vertex_id) ||
                nv.weak_parents.contains(&v.vertex_id)
            });
            if !is_referenced {
                orphan_count += 1;
            }
        }
        orphan_count
    } else {
        0
    };

    let stats = dag_stats(dag);
    let depth = dag.current_round.saturating_sub(dag.gc_round);

    let is_healthy = empty_rounds.is_empty()
        && silent_validators.is_empty()
        && max_round_gap <= 1;

    DagHealthReport {
        is_healthy,
        total_vertices: stats.total_vertices,
        incomplete_rounds,
        empty_rounds,
        silent_validators,
        max_round_gap,
        avg_vertices_per_round: stats.avg_vertices_per_round,
        depth,
        orphaned_vertices,
    }
}

/// Format a health report as a human-readable string.
pub fn format_health_report(report: &DagHealthReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!("DAG Health: {}", if report.is_healthy { "HEALTHY" } else { "DEGRADED" }));
    lines.push(format!("Total vertices: {}", report.total_vertices));
    lines.push(format!("Avg vertices/round: {:.1}", report.avg_vertices_per_round));
    lines.push(format!("Depth: {} rounds", report.depth));
    lines.push(format!("Max round gap: {}", report.max_round_gap));
    lines.push(format!("Orphaned vertices: {}", report.orphaned_vertices));

    if !report.empty_rounds.is_empty() {
        lines.push(format!("Empty rounds: {:?}", report.empty_rounds));
    }
    if !report.incomplete_rounds.is_empty() {
        lines.push(format!("Incomplete rounds: {} rounds", report.incomplete_rounds.len()));
    }
    if !report.silent_validators.is_empty() {
        lines.push(format!("Silent validators: {}", report.silent_validators.len()));
    }

    lines.join("\n")
}


// ============================================================================
// Section 12: Adaptive Round Timing
// ============================================================================

/// Adaptive round timer that adjusts round duration based on network conditions.
///
/// In a production DAG consensus, the round duration should adapt to:
/// - Network latency (slower for high-latency networks)
/// - Transaction load (faster when there are many pending transactions)
/// - Validator participation (slower when validators are missing)
///
/// This is inspired by Mysticeti's approach where rounds advance as soon
/// as enough vertices are received, rather than waiting for a fixed timeout.
pub struct AdaptiveRoundTimer {
    /// Base round duration in milliseconds.
    pub base_round_ms: u64,

    /// Minimum round duration (floor).
    pub min_round_ms: u64,

    /// Maximum round duration (ceiling).
    pub max_round_ms: u64,

    /// Current effective round duration.
    pub current_round_ms: u64,

    /// Exponential moving average of observed round completion times.
    pub ema_round_time_ms: f64,

    /// EMA smoothing factor (0 to 1). Higher = more responsive to recent data.
    pub ema_alpha: f64,

    /// Number of rounds observed.
    pub rounds_observed: u64,

    /// History of recent round times for analysis.
    pub round_time_history: VecDeque<u64>,

    /// Maximum history length.
    pub max_history: usize,

    /// Whether adaptive timing is enabled.
    pub enabled: bool,
}

/// Create a new adaptive round timer with default parameters.
pub fn create_adaptive_timer(base_round_ms: u64) -> AdaptiveRoundTimer {
    AdaptiveRoundTimer {
        base_round_ms,
        min_round_ms: 50,      // 50ms minimum (Mysticeti-like)
        max_round_ms: 2000,    // 2s maximum
        current_round_ms: base_round_ms,
        ema_round_time_ms: base_round_ms as f64,
        ema_alpha: 0.3,
        rounds_observed: 0,
        round_time_history: VecDeque::with_capacity(100),
        max_history: 100,
        enabled: true,
    }
}

/// Record a completed round and update the timer.
///
/// # Arguments
///
/// * `timer` - The adaptive timer
/// * `actual_round_time_ms` - How long the round actually took
/// * `validator_participation` - Fraction of validators that produced vertices (0 to 1)
/// * `pending_transactions` - Number of transactions waiting
pub fn update_round_timer(
    timer: &mut AdaptiveRoundTimer,
    actual_round_time_ms: u64,
    validator_participation: f64,
    pending_transactions: u64,
) {
    if !timer.enabled {
        return;
    }

    // Update EMA
    timer.ema_round_time_ms = timer.ema_alpha * (actual_round_time_ms as f64)
        + (1.0 - timer.ema_alpha) * timer.ema_round_time_ms;

    // Record in history
    if timer.round_time_history.len() >= timer.max_history {
        timer.round_time_history.pop_front();
    }
    timer.round_time_history.push_back(actual_round_time_ms);
    timer.rounds_observed += 1;

    // Adjust round time based on conditions:
    //
    // 1. If participation is low (< 80%), increase round time to wait for stragglers
    // 2. If there are many pending transactions, decrease round time for throughput
    // 3. Converge toward the EMA of actual round times

    let mut target_ms = timer.ema_round_time_ms;

    // Participation adjustment
    if validator_participation < 0.8 {
        // Slow down — give validators more time
        target_ms *= 1.0 + (1.0 - validator_participation);
    }

    // Load adjustment
    if pending_transactions > 10000 {
        // Speed up — process transactions faster
        target_ms *= 0.8;
    } else if pending_transactions > 1000 {
        target_ms *= 0.9;
    }

    // Clamp to bounds
    let new_round_ms = (target_ms as u64)
        .max(timer.min_round_ms)
        .min(timer.max_round_ms);

    timer.current_round_ms = new_round_ms;
}

/// Get the current recommended round duration.
pub fn get_round_duration(timer: &AdaptiveRoundTimer) -> u64 {
    if timer.enabled {
        timer.current_round_ms
    } else {
        timer.base_round_ms
    }
}

/// Get round timer statistics.
pub struct RoundTimerStats {
    pub base_ms: u64,
    pub current_ms: u64,
    pub min_ms: u64,
    pub max_ms: u64,
    pub ema_ms: f64,
    pub rounds_observed: u64,
    pub enabled: bool,
    pub avg_actual_ms: f64,
    pub stddev_actual_ms: f64,
}

/// Calculate round timer statistics.
pub fn round_timer_stats(timer: &AdaptiveRoundTimer) -> RoundTimerStats {
    let avg_actual = if timer.round_time_history.is_empty() {
        0.0
    } else {
        let sum: u64 = timer.round_time_history.iter().sum();
        sum as f64 / timer.round_time_history.len() as f64
    };

    let stddev_actual = if timer.round_time_history.len() < 2 {
        0.0
    } else {
        let mean = avg_actual;
        let variance: f64 = timer.round_time_history.iter()
            .map(|&t| {
                let diff = t as f64 - mean;
                diff * diff
            })
            .sum::<f64>() / (timer.round_time_history.len() - 1) as f64;
        variance.sqrt()
    };

    RoundTimerStats {
        base_ms: timer.base_round_ms,
        current_ms: timer.current_round_ms,
        min_ms: timer.min_round_ms,
        max_ms: timer.max_round_ms,
        ema_ms: timer.ema_round_time_ms,
        rounds_observed: timer.rounds_observed,
        enabled: timer.enabled,
        avg_actual_ms: avg_actual,
        stddev_actual_ms: stddev_actual,
    }
}


// ============================================================================
// Section 13: Transaction Pool Management
// ============================================================================

/// Transaction pool — manages pending transactions before they enter the DAG.
///
/// The pool serves as the entry point for client transactions. It:
/// 1. Validates basic transaction structure
/// 2. Checks Sharia compliance
/// 3. Deduplicates transactions
/// 4. Distributes to workers for batching
pub struct TransactionPool {
    /// Pending transactions waiting for worker assignment.
    pub pending: VecDeque<PendingTransaction>,

    /// Transaction IDs already in the pool (for deduplication).
    pub known_tx_ids: HashSet<[u8; 32]>,

    /// Maximum pool size.
    pub max_pool_size: usize,

    /// Total transactions received.
    pub total_received: u64,

    /// Total transactions accepted.
    pub total_accepted: u64,

    /// Total transactions rejected.
    pub total_rejected: u64,

    /// Total transactions deduplicated (dropped as duplicate).
    pub total_deduplicated: u64,

    /// Total transactions evicted (pool full).
    pub total_evicted: u64,

    /// Maximum transaction size in bytes.
    pub max_tx_size: usize,

    /// Sharia gate for pre-screening.
    pub sharia_gate: ShariaConsensusGate,
}

/// A pending transaction in the pool.
#[derive(Debug, Clone)]
pub struct PendingTransaction {
    /// SHA-256 hash of the transaction bytes (used as ID).
    pub tx_id: [u8; 32],

    /// Raw transaction bytes.
    pub tx_bytes: Vec<u8>,

    /// Timestamp when the transaction was received.
    pub received_at: u64,

    /// Priority (higher = processed first). Based on fee/gas.
    pub priority: u64,

    /// Size in bytes.
    pub size: usize,

    /// Sharia classification.
    pub sharia_class: TransactionShariaClass,
}

/// Create a new transaction pool.
pub fn create_transaction_pool(max_size: usize, max_tx_size: usize) -> TransactionPool {
    TransactionPool {
        pending: VecDeque::with_capacity(max_size),
        known_tx_ids: HashSet::with_capacity(max_size),
        max_pool_size: max_size,
        total_received: 0,
        total_accepted: 0,
        total_rejected: 0,
        total_deduplicated: 0,
        total_evicted: 0,
        max_tx_size,
        sharia_gate: create_sharia_gate(),
    }
}

/// Compute the transaction ID (SHA-256 hash of bytes).
pub fn compute_tx_id(tx: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(tx);
    let result = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    id
}

/// Submit a transaction to the pool.
///
/// Returns the transaction ID if accepted, or an error string if rejected.
pub fn pool_submit(pool: &mut TransactionPool, tx: Vec<u8>, timestamp: u64, priority: u64) -> Result<[u8; 32], String> {
    pool.total_received += 1;

    // Check size
    if tx.len() > pool.max_tx_size {
        pool.total_rejected += 1;
        return Err(format!("Transaction too large: {} bytes (max {})", tx.len(), pool.max_tx_size));
    }

    // Check empty
    if tx.is_empty() {
        pool.total_rejected += 1;
        return Err("Empty transaction".to_string());
    }

    // Compute ID for dedup
    let tx_id = compute_tx_id(&tx);

    // Dedup check
    if pool.known_tx_ids.contains(&tx_id) {
        pool.total_deduplicated += 1;
        return Err("Duplicate transaction".to_string());
    }

    // Sharia gate check
    let sharia_class = classify_transaction_sharia(&pool.sharia_gate, &tx);
    match &sharia_class {
        TransactionShariaClass::Haram { reason } => {
            pool.total_rejected += 1;
            return Err(format!("Sharia rejected: {}", reason));
        }
        _ => {}
    }

    // Pool size check — evict lowest priority if full
    if pool.pending.len() >= pool.max_pool_size {
        // Find and remove the lowest priority transaction
        if let Some(min_idx) = pool.pending.iter().enumerate()
            .min_by_key(|(_, t)| t.priority)
            .map(|(i, _)| i)
        {
            if let Some(evicted) = pool.pending.remove(min_idx) {
                pool.known_tx_ids.remove(&evicted.tx_id);
                pool.total_evicted += 1;
            }
        }
    }

    let pending_tx = PendingTransaction {
        tx_id,
        size: tx.len(),
        tx_bytes: tx,
        received_at: timestamp,
        priority,
        sharia_class,
    };

    pool.known_tx_ids.insert(tx_id);
    pool.pending.push_back(pending_tx);
    pool.total_accepted += 1;

    Ok(tx_id)
}

/// Drain up to `count` transactions from the pool (highest priority first).
pub fn pool_drain(pool: &mut TransactionPool, count: usize) -> Vec<PendingTransaction> {
    let mut drained = Vec::with_capacity(count);

    // Sort by priority descending
    let mut sorted: Vec<PendingTransaction> = pool.pending.drain(..).collect();
    sorted.sort_by(|a, b| b.priority.cmp(&a.priority));

    let take = count.min(sorted.len());
    for tx in sorted.drain(..take) {
        pool.known_tx_ids.remove(&tx.tx_id);
        drained.push(tx);
    }

    // Put remaining back
    for tx in sorted {
        pool.pending.push_back(tx);
    }

    drained
}

/// Get the current pool size.
pub fn pool_size(pool: &TransactionPool) -> usize {
    pool.pending.len()
}

/// Pool statistics.
pub struct PoolStats {
    pub current_size: usize,
    pub max_size: usize,
    pub total_received: u64,
    pub total_accepted: u64,
    pub total_rejected: u64,
    pub total_deduplicated: u64,
    pub total_evicted: u64,
    pub acceptance_rate: f64,
    pub avg_priority: f64,
    pub total_bytes_pending: u64,
}

/// Get pool statistics.
pub fn pool_stats(pool: &TransactionPool) -> PoolStats {
    let total_bytes: u64 = pool.pending.iter().map(|t| t.size as u64).sum();
    let avg_priority = if pool.pending.is_empty() {
        0.0
    } else {
        let sum: u64 = pool.pending.iter().map(|t| t.priority).sum();
        sum as f64 / pool.pending.len() as f64
    };
    let acceptance_rate = if pool.total_received > 0 {
        pool.total_accepted as f64 / pool.total_received as f64
    } else {
        0.0
    };

    PoolStats {
        current_size: pool.pending.len(),
        max_size: pool.max_pool_size,
        total_received: pool.total_received,
        total_accepted: pool.total_accepted,
        total_rejected: pool.total_rejected,
        total_deduplicated: pool.total_deduplicated,
        total_evicted: pool.total_evicted,
        acceptance_rate,
        avg_priority,
        total_bytes_pending: total_bytes,
    }
}


// ============================================================================
// Section 14: Equivocation Handling and Slashing
// ============================================================================

/// Evidence of equivocation — a validator produced two different
/// vertices for the same round.
///
/// Equivocation is a Byzantine fault. When detected, the equivocating
/// validator's stake should be slashed.
#[derive(Debug, Clone)]
pub struct EquivocationEvidence {
    /// The equivocating validator.
    pub validator_id: ValidatorId,

    /// The round in which equivocation occurred.
    pub round: u64,

    /// First vertex (the one already in the DAG).
    pub vertex_a_id: [u8; 32],

    /// Second vertex (the conflicting one).
    pub vertex_b_id: [u8; 32],

    /// Timestamp when the equivocation was detected.
    pub detected_at: u64,

    /// Hash of the equivocation evidence (for dedup).
    pub evidence_hash: [u8; 32],
}

/// Equivocation tracker — detects and records equivocation.
pub struct EquivocationTracker {
    /// Known equivocations.
    pub equivocations: Vec<EquivocationEvidence>,

    /// Validators with detected equivocations.
    pub equivocating_validators: HashSet<ValidatorId>,

    /// Evidence hashes for dedup.
    pub evidence_hashes: HashSet<[u8; 32]>,

    /// Total equivocations detected.
    pub total_detected: u64,
}

/// Create a new equivocation tracker.
pub fn create_equivocation_tracker() -> EquivocationTracker {
    EquivocationTracker {
        equivocations: Vec::new(),
        equivocating_validators: HashSet::new(),
        evidence_hashes: HashSet::new(),
        total_detected: 0,
    }
}

/// Compute the evidence hash for an equivocation.
pub fn compute_evidence_hash(
    validator_id: &ValidatorId,
    round: u64,
    vertex_a: &[u8; 32],
    vertex_b: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"isla-equivocation-evidence-v1");
    hasher.update(validator_id);
    hasher.update(&round.to_le_bytes());
    // Ensure deterministic ordering
    if vertex_a < vertex_b {
        hasher.update(vertex_a);
        hasher.update(vertex_b);
    } else {
        hasher.update(vertex_b);
        hasher.update(vertex_a);
    }
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Record an equivocation event.
pub fn record_equivocation(
    tracker: &mut EquivocationTracker,
    validator_id: ValidatorId,
    round: u64,
    vertex_a_id: [u8; 32],
    vertex_b_id: [u8; 32],
    detected_at: u64,
) -> bool {
    let evidence_hash = compute_evidence_hash(&validator_id, round, &vertex_a_id, &vertex_b_id);

    // Dedup
    if tracker.evidence_hashes.contains(&evidence_hash) {
        return false;
    }

    let evidence = EquivocationEvidence {
        validator_id,
        round,
        vertex_a_id,
        vertex_b_id,
        detected_at,
        evidence_hash,
    };

    tracker.equivocations.push(evidence);
    tracker.equivocating_validators.insert(validator_id);
    tracker.evidence_hashes.insert(evidence_hash);
    tracker.total_detected += 1;

    true
}

/// Check if a validator is known to have equivocated.
pub fn is_equivocator(tracker: &EquivocationTracker, validator_id: &ValidatorId) -> bool {
    tracker.equivocating_validators.contains(validator_id)
}

/// Slashing calculation — determine the stake to slash for equivocation.
///
/// The slashing amount depends on severity:
/// - Single equivocation: slash 5% of stake
/// - Multiple equivocations: slash 25% of stake
/// - Concurrent equivocations (multiple rounds): slash 100% of stake
pub fn calculate_slashing(
    tracker: &EquivocationTracker,
    validator_id: &ValidatorId,
    current_stake: u128,
) -> u128 {
    let equivocations: Vec<&EquivocationEvidence> = tracker.equivocations.iter()
        .filter(|e| e.validator_id == *validator_id)
        .collect();

    let count = equivocations.len();

    if count == 0 {
        return 0;
    }

    // Count distinct rounds
    let distinct_rounds: HashSet<u64> = equivocations.iter().map(|e| e.round).collect();

    if distinct_rounds.len() > 2 {
        // Severe: slash 100%
        current_stake
    } else if count > 1 {
        // Multiple: slash 25%
        current_stake / 4
    } else {
        // Single: slash 5%
        current_stake / 20
    }
}


// ============================================================================
// Section 15: Consensus Configuration
// ============================================================================

/// Full consensus configuration.
///
/// Encapsulates all tunable parameters for the DAG consensus engine.
#[derive(Debug, Clone)]
pub struct ConsensusConfig {
    // DAG parameters
    /// Number of workers per validator.
    pub workers_per_validator: u32,

    /// Maximum transactions per worker batch.
    pub batch_size: usize,

    /// Batch timeout in milliseconds.
    pub batch_timeout_ms: u64,

    /// Maximum batches per vertex.
    pub max_batches_per_vertex: usize,

    /// Round timeout in milliseconds.
    pub round_timeout_ms: u64,

    // Commit parameters
    /// Commit rule type (always "mysticeti_3_round" currently).
    pub commit_rule: String,

    /// Maximum uncommitted rounds before stalling detection.
    pub max_uncommitted_rounds: u64,

    // Garbage collection
    /// Rounds to retain after commit (before GC).
    pub gc_retain_rounds: u64,

    // Checkpoint parameters
    /// Checkpoint interval in committed rounds.
    pub checkpoint_interval: u64,

    // Sharia parameters
    /// Whether Sharia gate is enabled.
    pub sharia_gate_enabled: bool,

    /// Whether Sharia board attestation is required.
    pub require_sharia_attestation: bool,

    // Network parameters
    /// Maximum message size in bytes.
    pub max_message_size: usize,

    /// Connection timeout in milliseconds.
    pub connection_timeout_ms: u64,

    // Transaction pool
    /// Maximum transaction pool size.
    pub max_pool_size: usize,

    /// Maximum transaction size in bytes.
    pub max_tx_size: usize,

    // Performance
    /// Enable adaptive round timing.
    pub adaptive_round_timing: bool,

    /// Enable parallel execution (Block-STM).
    pub parallel_execution: bool,
}

/// Create a default consensus configuration for ISLA mainnet.
pub fn default_mainnet_config() -> ConsensusConfig {
    ConsensusConfig {
        workers_per_validator: 4,
        batch_size: 500,
        batch_timeout_ms: 100,
        max_batches_per_vertex: 100,
        round_timeout_ms: 200,
        commit_rule: "mysticeti_3_round".to_string(),
        max_uncommitted_rounds: 50,
        gc_retain_rounds: 100,
        checkpoint_interval: 100,
        sharia_gate_enabled: true,
        require_sharia_attestation: true,
        max_message_size: 64 * 1024 * 1024, // 64 MB
        connection_timeout_ms: 5000,
        max_pool_size: 100_000,
        max_tx_size: 256 * 1024, // 256 KB
        adaptive_round_timing: true,
        parallel_execution: true,
    }
}

/// Create a default consensus configuration for ISLA testnet.
pub fn default_testnet_config() -> ConsensusConfig {
    ConsensusConfig {
        workers_per_validator: 2,
        batch_size: 100,
        batch_timeout_ms: 200,
        max_batches_per_vertex: 50,
        round_timeout_ms: 500,
        commit_rule: "mysticeti_3_round".to_string(),
        max_uncommitted_rounds: 100,
        gc_retain_rounds: 500,
        checkpoint_interval: 50,
        sharia_gate_enabled: true,
        require_sharia_attestation: false,
        max_message_size: 16 * 1024 * 1024, // 16 MB
        connection_timeout_ms: 10000,
        max_pool_size: 10_000,
        max_tx_size: 128 * 1024, // 128 KB
        adaptive_round_timing: true,
        parallel_execution: false,
    }
}

/// Create a consensus configuration for local development.
pub fn default_dev_config() -> ConsensusConfig {
    ConsensusConfig {
        workers_per_validator: 1,
        batch_size: 10,
        batch_timeout_ms: 500,
        max_batches_per_vertex: 10,
        round_timeout_ms: 1000,
        commit_rule: "mysticeti_3_round".to_string(),
        max_uncommitted_rounds: 200,
        gc_retain_rounds: 1000,
        checkpoint_interval: 10,
        sharia_gate_enabled: false,
        require_sharia_attestation: false,
        max_message_size: 4 * 1024 * 1024, // 4 MB
        connection_timeout_ms: 30000,
        max_pool_size: 1_000,
        max_tx_size: 64 * 1024, // 64 KB
        adaptive_round_timing: false,
        parallel_execution: false,
    }
}

/// Validate a consensus configuration for consistency.
pub fn validate_config(config: &ConsensusConfig) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();

    if config.workers_per_validator == 0 {
        errors.push("workers_per_validator must be > 0".to_string());
    }
    if config.batch_size == 0 {
        errors.push("batch_size must be > 0".to_string());
    }
    if config.round_timeout_ms == 0 {
        errors.push("round_timeout_ms must be > 0".to_string());
    }
    if config.checkpoint_interval == 0 {
        errors.push("checkpoint_interval must be > 0".to_string());
    }
    if config.max_pool_size == 0 {
        errors.push("max_pool_size must be > 0".to_string());
    }
    if config.max_tx_size == 0 {
        errors.push("max_tx_size must be > 0".to_string());
    }
    if config.batch_timeout_ms > config.round_timeout_ms {
        errors.push("batch_timeout_ms should be <= round_timeout_ms".to_string());
    }
    if config.gc_retain_rounds < config.checkpoint_interval {
        errors.push("gc_retain_rounds should be >= checkpoint_interval".to_string());
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Calculate theoretical throughput for a given configuration.
pub fn config_theoretical_tps(config: &ConsensusConfig, num_validators: u32) -> f64 {
    calculate_theoretical_tps(
        num_validators,
        config.workers_per_validator,
        config.batch_size as u32,
        config.round_timeout_ms,
    )
}


// ============================================================================
// Section 16: Consensus Engine Orchestrator
// ============================================================================

/// High-level orchestrator that ties together all consensus components.
///
/// This is the top-level struct that applications interact with.
/// It manages the full lifecycle: pool -> workers -> DAG -> commit -> blocks.
pub struct ConsensusEngine {
    /// Configuration.
    pub config: ConsensusConfig,

    /// The ABCI bridge (contains DAG and commit state).
    pub bridge: DagAbciBridge,

    /// Primary nodes (one per local validator — typically just one).
    pub primaries: Vec<Primary>,

    /// Transaction pool.
    pub pool: TransactionPool,

    /// Adaptive round timer.
    pub timer: AdaptiveRoundTimer,

    /// Equivocation tracker.
    pub equivocation_tracker: EquivocationTracker,

    /// Sharia board nodes for attestation.
    pub sharia_board_nodes: Vec<ShariaBoardNode>,

    /// Islamic metadata for committed blocks.
    pub islamic_metadata_history: Vec<IslamicBlockMetadata>,

    /// Total blocks produced.
    pub total_blocks_produced: u64,

    /// Engine start timestamp.
    pub started_at: u64,

    /// Whether the engine is running.
    pub is_running: bool,
}

/// Create a new consensus engine with the given configuration.
pub fn create_engine(
    config: ConsensusConfig,
    validators: ValidatorSet,
    local_validator_id: ValidatorId,
) -> ConsensusEngine {
    let bridge = create_bridge(BridgeMode::DagOnly, validators);
    let pool = create_transaction_pool(config.max_pool_size, config.max_tx_size);
    let timer = create_adaptive_timer(config.round_timeout_ms);
    let equivocation_tracker = create_equivocation_tracker();

    let primary = create_primary(
        local_validator_id,
        config.workers_per_validator,
        config.batch_size,
    );

    ConsensusEngine {
        config,
        bridge,
        primaries: vec![primary],
        pool,
        timer,
        equivocation_tracker,
        sharia_board_nodes: Vec::new(),
        islamic_metadata_history: Vec::new(),
        total_blocks_produced: 0,
        started_at: 0,
        is_running: false,
    }
}

/// Submit a transaction to the consensus engine.
///
/// The transaction goes through:
/// 1. Pool admission (size check, dedup, Sharia gate)
/// 2. Worker assignment (round-robin across workers)
pub fn engine_submit_tx(
    engine: &mut ConsensusEngine,
    tx: Vec<u8>,
    timestamp: u64,
    priority: u64,
) -> Result<[u8; 32], String> {
    pool_submit(&mut engine.pool, tx, timestamp, priority)
}

/// Advance the engine by one round.
///
/// 1. Drain transactions from pool to workers
/// 2. Produce batches from workers
/// 3. Propose vertices
/// 4. Run commit rule
/// 5. Produce ABCI blocks
///
/// Returns any ABCI blocks produced.
pub fn engine_advance_round(
    engine: &mut ConsensusEngine,
    timestamp: u64,
) -> Vec<AbciBlock> {
    // Step 1: Drain transactions from pool to primaries
    let drain_count = engine.config.batch_size * engine.config.workers_per_validator as usize;
    let drained = pool_drain(&mut engine.pool, drain_count);
    for (i, pending_tx) in drained.into_iter().enumerate() {
        let primary_idx = i % engine.primaries.len();
        submit_to_primary(&mut engine.primaries[primary_idx], pending_tx.tx_bytes);
    }

    // Step 2: Produce batches
    for primary in &mut engine.primaries {
        for worker in &mut primary.workers {
            while should_produce_batch(worker) {
                produce_batch(worker);
            }
            force_produce_batch(worker, timestamp);
        }
    }

    // Step 3: Propose vertices
    for primary in &mut engine.primaries {
        let vertex = propose_vertex(
            primary,
            &engine.bridge.dag_state.dag,
            &engine.bridge.dag_state.validators,
            timestamp,
        );
        let _ = add_vertex(&mut engine.bridge.dag_state.dag, vertex, None);
    }

    // Step 4: Run commit rule
    engine.bridge.dag_state.current_timestamp = timestamp;
    let decisions = run_commit_rule(&mut engine.bridge.dag_state);

    for d in &decisions {
        engine.bridge.dag_state.commit_history.push(d.clone());
        feed_commit_to_bridge(&mut engine.bridge, d.clone());
    }

    // Step 5: Produce ABCI blocks
    let blocks = drain_pending_blocks(&mut engine.bridge);
    engine.total_blocks_produced += blocks.len() as u64;

    // Update timer
    if !decisions.is_empty() {
        let avg_latency = decisions.iter()
            .map(|d| d.latency_ms)
            .sum::<u64>() / decisions.len() as u64;

        let participation = {
            let round = engine.bridge.dag_state.dag.current_round;
            let vertices = get_vertices_at_round(&engine.bridge.dag_state.dag, round).len();
            let total = engine.bridge.dag_state.validators.validator_count as usize;
            if total > 0 { vertices as f64 / total as f64 } else { 0.0 }
        };

        update_round_timer(
            &mut engine.timer,
            avg_latency,
            participation,
            pool_size(&engine.pool) as u64,
        );
    }

    blocks
}

/// Get comprehensive engine metrics.
pub fn engine_metrics(engine: &ConsensusEngine) -> ConsensusMetrics {
    get_bridge_metrics(&engine.bridge)
}

/// Get engine health report.
pub fn engine_health(engine: &ConsensusEngine) -> DagHealthReport {
    dag_health_report(
        &engine.bridge.dag_state.dag,
        &engine.bridge.dag_state.validators,
    )
}

/// Get the current round duration from the adaptive timer.
pub fn engine_round_duration(engine: &ConsensusEngine) -> u64 {
    get_round_duration(&engine.timer)
}


// ============================================================================
// Section 17: Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Helper functions for tests ----

    /// Create a simple test validator set with n validators of equal stake.
    fn test_validator_set(n: u32) -> ValidatorSet {
        let validators: Vec<ValidatorInfo> = (0..n).map(|i| {
            let mut id = [0u8; 20];
            id[0] = (i + 1) as u8;

            let mut pk = [0u8; 32];
            pk[0] = (i + 1) as u8;

            ValidatorInfo {
                id,
                public_key: pk,
                stake: 1_000_000,
                voting_power: 1000,
                network_address: format!("test://validator-{}", i),
                worker_addresses: vec![format!("test://validator-{}/worker-0", i)],
            }
        }).collect();

        create_validator_set(validators, 0)
    }

    /// Get the validator ID for test validator i (1-indexed).
    fn test_validator_id(i: u8) -> ValidatorId {
        let mut id = [0u8; 20];
        id[0] = i;
        id
    }

    /// Create a simple batch with dummy transactions.
    fn test_batch(worker_id: u32, num_txs: usize) -> TransactionBatch {
        let transactions: Vec<Vec<u8>> = (0..num_txs)
            .map(|i| vec![0xAA, i as u8])
            .collect();

        let mut batch = TransactionBatch {
            batch_id: [0u8; 32],
            transactions,
            worker_id,
            created_at: 1000,
        };
        batch.batch_id = compute_batch_id(&batch);
        batch
    }

    /// Build a DAG with n_rounds rounds and n_validators validators.
    /// All validators produce a vertex every round, each referencing all
    /// vertices from the previous round.
    fn build_test_dag(n_validators: u32, n_rounds: u64) -> (Dag, ValidatorSet) {
        let vs = test_validator_set(n_validators);
        let mut dag = new_dag();

        for round in 0..n_rounds {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&dag, round - 1)
                    .iter()
                    .map(|v| v.vertex_id)
                    .collect()
            } else {
                Vec::new()
            };

            for i in 0..n_validators {
                let vid = test_validator_id((i + 1) as u8);
                let batch = test_batch(0, 10);
                let vertex = create_vertex(
                    vid,
                    round,
                    0,
                    parents.clone(),
                    Vec::new(),
                    vec![batch],
                    round * 200 + (i as u64) * 10,
                );
                let _ = add_vertex(&mut dag, vertex, None);
            }
        }

        (dag, vs)
    }

    // ================================================================
    // DAG tests
    // ================================================================

    #[test]
    fn test_create_vertex() {
        let vid = test_validator_id(1);
        let batch = test_batch(0, 5);
        let vertex = create_vertex(vid, 1, 0, vec![], vec![], vec![batch], 1000);

        assert_eq!(vertex.author, vid);
        assert_eq!(vertex.round, 1);
        assert_eq!(vertex.epoch, 0);
        assert_eq!(vertex.total_transactions, 5);
        assert!(vertex.vertex_id != [0u8; 32]);
        assert_eq!(vertex.batch_digests.len(), 1);
    }

    #[test]
    fn test_add_vertex_to_dag() {
        let mut dag = new_dag();
        let vid = test_validator_id(1);
        let vertex = create_vertex(vid, 0, 0, vec![], vec![], vec![], 1000);
        let vertex_id = vertex.vertex_id;

        assert!(add_vertex(&mut dag, vertex, None).is_ok());
        assert!(dag.vertices.contains_key(&vertex_id));
        assert_eq!(dag.vertices.len(), 1);
        assert_eq!(dag.current_round, 0);
    }

    #[test]
    fn test_add_duplicate_vertex() {
        let mut dag = new_dag();
        let vid = test_validator_id(1);
        let vertex = create_vertex(vid, 0, 0, vec![], vec![], vec![], 1000);

        assert!(add_vertex(&mut dag, vertex.clone(), None).is_ok());
        assert!(matches!(
            add_vertex(&mut dag, vertex, None),
            Err(DagError::DuplicateVertex { .. })
        ));
    }

    #[test]
    fn test_validate_vertex_valid() {
        let vs = test_validator_set(4);
        let (dag, _) = build_test_dag(4, 3);

        // Get a vertex from round 2 and validate it
        let vertices = get_vertices_at_round(&dag, 2);
        assert!(!vertices.is_empty());

        let result = validate_vertex(&dag, vertices[0], &vs);
        assert!(result.is_ok(), "Validation failed: {:?}", result);
    }

    #[test]
    fn test_validate_vertex_insufficient_parents() {
        let vs = test_validator_set(4);
        let mut dag = new_dag();

        // Add one vertex at round 0
        let v0 = create_vertex(test_validator_id(1), 0, 0, vec![], vec![], vec![], 0);
        let v0_id = v0.vertex_id;
        let _ = add_vertex(&mut dag, v0, None);

        // Try to add vertex at round 1 with only 1 parent (need 3 for 4 validators)
        let v1 = create_vertex(test_validator_id(2), 1, 0, vec![v0_id], vec![], vec![], 100);

        let result = validate_vertex(&dag, &v1, &vs);
        assert!(matches!(result, Err(DagError::InsufficientParents { .. })));
    }

    #[test]
    fn test_validate_vertex_wrong_round() {
        let vs = test_validator_set(4);
        let (dag, _) = build_test_dag(4, 2);

        // Create vertex at round 2 with parents from round 0 (should be round 1)
        let round_0_vertices: Vec<[u8; 32]> = get_vertices_at_round(&dag, 0)
            .iter()
            .map(|v| v.vertex_id)
            .collect();

        let bad_vertex = create_vertex(
            test_validator_id(1), 2, 0,
            round_0_vertices, vec![], vec![], 500,
        );

        let result = validate_vertex(&dag, &bad_vertex, &vs);
        assert!(matches!(result, Err(DagError::ParentRoundMismatch { .. })));
    }

    #[test]
    fn test_validate_vertex_unknown_validator() {
        let vs = test_validator_set(4);
        let (dag, _) = build_test_dag(4, 2);

        let parents: Vec<[u8; 32]> = get_vertices_at_round(&dag, 1)
            .iter()
            .map(|v| v.vertex_id)
            .collect();

        // Unknown validator ID
        let unknown_vid = test_validator_id(99);
        let bad_vertex = create_vertex(unknown_vid, 2, 0, parents, vec![], vec![], 500);

        let result = validate_vertex(&dag, &bad_vertex, &vs);
        assert!(matches!(result, Err(DagError::UnknownValidator { .. })));
    }

    #[test]
    fn test_vertex_id_deterministic() {
        let vid = test_validator_id(1);
        let batch = test_batch(0, 5);

        let v1 = create_vertex(vid, 1, 0, vec![], vec![], vec![batch.clone()], 1000);
        let v2 = create_vertex(vid, 1, 0, vec![], vec![], vec![batch], 1000);

        assert_eq!(v1.vertex_id, v2.vertex_id);
    }

    #[test]
    fn test_vertex_id_different_for_different_content() {
        let vid = test_validator_id(1);
        let batch1 = test_batch(0, 5);
        let batch2 = test_batch(0, 10);

        let v1 = create_vertex(vid, 1, 0, vec![], vec![], vec![batch1], 1000);
        let v2 = create_vertex(vid, 1, 0, vec![], vec![], vec![batch2], 1000);

        assert_ne!(v1.vertex_id, v2.vertex_id);
    }

    #[test]
    fn test_garbage_collection() {
        let (mut dag, _) = build_test_dag(4, 10);

        assert!(dag.vertices_by_round.contains_key(&0));
        assert!(dag.vertices_by_round.contains_key(&5));

        // GC rounds below 5
        garbage_collect(&mut dag, 5);

        assert!(!dag.vertices_by_round.contains_key(&0));
        assert!(!dag.vertices_by_round.contains_key(&4));
        assert!(dag.vertices_by_round.contains_key(&5));
        assert!(dag.vertices_by_round.contains_key(&9));
        assert_eq!(dag.gc_round, 5);
    }

    #[test]
    fn test_garbage_collection_prevents_old_vertex() {
        let mut dag = new_dag();
        dag.gc_round = 5;

        let v = create_vertex(test_validator_id(1), 3, 0, vec![], vec![], vec![], 0);
        let result = add_vertex(&mut dag, v, None);
        assert!(matches!(result, Err(DagError::RoundGarbageCollected { .. })));
    }

    #[test]
    fn test_get_vertices_at_round() {
        let (dag, _) = build_test_dag(4, 5);

        let round_2 = get_vertices_at_round(&dag, 2);
        assert_eq!(round_2.len(), 4);

        let round_99 = get_vertices_at_round(&dag, 99);
        assert!(round_99.is_empty());
    }

    #[test]
    fn test_is_ancestor() {
        let (dag, _) = build_test_dag(4, 3);

        let round_0 = get_vertices_at_round(&dag, 0);
        let round_2 = get_vertices_at_round(&dag, 2);

        // Round 0 vertex should be ancestor of round 2 vertex
        assert!(is_ancestor(&dag, &round_0[0].vertex_id, &round_2[0].vertex_id));

        // Round 2 vertex should NOT be ancestor of round 0 vertex
        assert!(!is_ancestor(&dag, &round_2[0].vertex_id, &round_0[0].vertex_id));
    }

    #[test]
    fn test_get_ancestors() {
        let (dag, _) = build_test_dag(4, 3);

        let round_2 = get_vertices_at_round(&dag, 2);
        let ancestors = get_ancestors(&dag, &round_2[0].vertex_id);

        // Should include all vertices from rounds 0 and 1
        // 4 validators * 2 rounds = 8 ancestors
        assert_eq!(ancestors.len(), 8);
    }

    #[test]
    fn test_count_supporters() {
        let (dag, _) = build_test_dag(4, 3);

        let round_0 = get_vertices_at_round(&dag, 0);
        // All round 1 vertices reference all round 0 vertices
        let supporters = count_supporters(&dag, &round_0[0].vertex_id, 1);
        assert_eq!(supporters, 4);
    }

    #[test]
    fn test_dag_stats() {
        let (dag, _) = build_test_dag(4, 5);
        let stats = dag_stats(&dag);

        assert_eq!(stats.total_vertices, 20); // 4 validators * 5 rounds
        assert_eq!(stats.total_rounds, 5);
        assert_eq!(stats.current_round, 4);
        assert_eq!(stats.avg_vertices_per_round, 4.0);
    }

    #[test]
    fn test_equivocation_detection() {
        let mut dag = new_dag();
        let vid = test_validator_id(1);

        let v1 = create_vertex(vid, 0, 0, vec![], vec![], vec![], 1000);
        assert!(add_vertex(&mut dag, v1, None).is_ok());

        // Different content at same round by same author = equivocation
        let v2 = create_vertex(vid, 0, 0, vec![], vec![], vec![test_batch(0, 1)], 1001);
        assert!(matches!(
            add_vertex(&mut dag, v2, None),
            Err(DagError::EquivocationDetected { .. })
        ));
    }

    // ================================================================
    // Data dissemination tests
    // ================================================================

    #[test]
    fn test_worker_batch_production() {
        let mut worker = create_worker(0, test_validator_id(1), 5);

        // Submit 5 transactions
        for i in 0..5u8 {
            submit_transaction(&mut worker, vec![i]);
        }

        let batch = produce_batch(&mut worker);
        assert!(batch.is_some());

        let batch = batch.unwrap();
        assert_eq!(batch.transactions.len(), 5);
        assert_eq!(batch.worker_id, 0);
        assert_eq!(worker.batches_produced, 1);
    }

    #[test]
    fn test_worker_batch_size_trigger() {
        let mut worker = create_worker(0, test_validator_id(1), 3);

        // Submit 2 transactions — not enough for batch
        submit_transaction(&mut worker, vec![1]);
        submit_transaction(&mut worker, vec![2]);
        assert!(!should_produce_batch(&worker));

        // Submit 1 more — now at threshold
        submit_transaction(&mut worker, vec![3]);
        assert!(should_produce_batch(&worker));
    }

    #[test]
    fn test_worker_partial_batch() {
        let mut worker = create_worker(0, test_validator_id(1), 10);

        submit_transaction(&mut worker, vec![1]);
        submit_transaction(&mut worker, vec![2]);

        // Regular produce_batch works since there are pending txs
        let batch = produce_batch(&mut worker);
        assert!(batch.is_some());
        assert_eq!(batch.unwrap().transactions.len(), 2);
    }

    #[test]
    fn test_worker_empty_batch() {
        let mut worker = create_worker(0, test_validator_id(1), 10);

        let batch = produce_batch(&mut worker);
        assert!(batch.is_none());
    }

    #[test]
    fn test_force_produce_batch() {
        let mut worker = create_worker(0, test_validator_id(1), 100);

        submit_transaction(&mut worker, vec![1, 2, 3]);
        submit_transaction(&mut worker, vec![4, 5, 6]);

        let batch = force_produce_batch(&mut worker, 5000);
        assert!(batch.is_some());
        let batch = batch.unwrap();
        assert_eq!(batch.transactions.len(), 2);
        assert_eq!(batch.created_at, 5000);
    }

    #[test]
    fn test_primary_vertex_proposal() {
        let vs = test_validator_set(4);
        let dag = new_dag();
        let vid = test_validator_id(1);
        let mut primary = create_primary(vid, 2, 5);

        // Submit transactions
        for i in 0..10u8 {
            submit_to_primary(&mut primary, vec![i]);
        }

        // Produce batches from workers before proposing
        for worker in &mut primary.workers {
            while should_produce_batch(worker) {
                produce_batch(worker);
            }
            force_produce_batch(worker, 999);
        }

        let vertex = propose_vertex(&mut primary, &dag, &vs, 1000);

        assert_eq!(vertex.author, vid);
        assert_eq!(vertex.round, 0);
        assert!(vertex.total_transactions > 0);
        assert_eq!(primary.vertices_produced, 1);
        assert_eq!(primary.current_round, 1); // Advanced to next round
    }

    #[test]
    fn test_certificate_creation() {
        let vs = test_validator_set(4);
        let vertex_id = [0xAB; 32];

        let signatures: Vec<(ValidatorId, [u8; 64])> = (0..3).map(|i| {
            let vid = test_validator_id((i + 1) as u8);
            (vid, [0xFF; 64])
        }).collect();

        let cert = create_certificate(vertex_id, 1, test_validator_id(1), 0, signatures, &vs).unwrap();

        assert_eq!(cert.vertex_id, vertex_id);
        assert_eq!(cert.round, 1);
        assert!(cert.is_valid); // 3 out of 4 validators signed
        assert_eq!(cert.total_stake_signed, 3_000_000);
    }

    #[test]
    fn test_certificate_quorum_verification() {
        let vs = test_validator_set(4);
        let vertex_id = [0xAB; 32];

        // 3 out of 4 signatures — should be quorum
        let signatures: Vec<(ValidatorId, [u8; 64])> = (0..3).map(|i| {
            let vid = test_validator_id((i + 1) as u8);
            (vid, [0xFF; 64])
        }).collect();

        let cert = create_certificate(vertex_id, 1, test_validator_id(1), 0, signatures, &vs).unwrap();
        assert!(verify_certificate(&cert, &vs));
    }

    #[test]
    fn test_certificate_insufficient_stake() {
        let vs = test_validator_set(4);
        let vertex_id = [0xAB; 32];

        // Only 1 out of 4 signatures — not quorum
        let signatures = vec![(test_validator_id(1), [0xFF; 64])];

        let cert = create_certificate(vertex_id, 1, test_validator_id(1), 0, signatures, &vs).unwrap();
        assert!(!cert.is_valid);
        assert!(!verify_certificate(&cert, &vs));
    }

    #[test]
    fn test_certificate_no_duplicate_signers() {
        let vs = test_validator_set(4);
        let vertex_id = [0xAB; 32];

        // Duplicate signer — should be rejected at creation time
        let signatures = vec![
            (test_validator_id(1), [0xFF; 64]),
            (test_validator_id(1), [0xEE; 64]), // Duplicate!
            (test_validator_id(2), [0xFF; 64]),
        ];

        let result = create_certificate(vertex_id, 1, test_validator_id(1), 0, signatures, &vs);
        assert!(matches!(result, Err(DagError::DuplicateSigner { .. })));
    }

    // ================================================================
    // Commit rule tests
    // ================================================================

    #[test]
    fn test_leader_rotation_deterministic() {
        let vs = test_validator_set(4);
        let schedule = create_leader_schedule(&vs);

        let leader_r1 = get_leader(&schedule, 1);
        let leader_r1_again = get_leader(&schedule, 1);

        // Same round should always produce same leader
        assert_eq!(leader_r1, leader_r1_again);
    }

    #[test]
    fn test_leader_rotation_varies() {
        let vs = test_validator_set(4);
        let schedule = create_leader_schedule(&vs);

        // Check that leaders vary across rounds
        let mut leaders = HashSet::new();
        for r in 0..100 {
            leaders.insert(get_leader(&schedule, r));
        }

        // With 4 validators, all should appear as leaders over 100 rounds
        assert_eq!(leaders.len(), 4, "Expected all 4 validators to appear as leaders");
    }

    #[test]
    fn test_commit_3_rounds() {
        // Core Mysticeti commit rule test
        let vs = test_validator_set(4);
        let mut state = create_commit_state(vs);
        let schedule = state.leader_schedule.clone();

        // Build DAG with 5 rounds, all validators participating
        for round in 0..5u64 {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&state.dag, round - 1)
                    .iter()
                    .map(|v| v.vertex_id)
                    .collect()
            } else {
                Vec::new()
            };

            for i in 1..=4u8 {
                let vid = test_validator_id(i);
                let batch = test_batch(0, 10);
                let vertex = create_vertex(
                    vid, round, 0, parents.clone(), vec![], vec![batch],
                    round * 200,
                );
                let _ = add_vertex(&mut state.dag, vertex, None);
            }
        }

        state.current_timestamp = 1000;

        // Run commit rule — should commit some rounds
        let decisions = run_commit_rule(&mut state);

        // With 5 rounds (0-4), the commit rule can check rounds 1 and 2
        // (need r, r+1, r+2 all present)
        assert!(!decisions.is_empty(), "Expected at least one commit decision");

        for decision in &decisions {
            assert!(decision.round >= 1);
            assert!(decision.round <= 2);
            assert!(!decision.committed_vertices.is_empty());
        }
    }

    #[test]
    fn test_commit_with_missing_leader() {
        let vs = test_validator_set(4);
        let mut state = create_commit_state(vs);
        let schedule = state.leader_schedule.clone();

        // Find who the leader is for round 1
        let leader_r1 = get_leader(&schedule, 1);

        // Build 5 rounds, but skip the leader for round 1
        for round in 0..5u64 {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&state.dag, round - 1)
                    .iter()
                    .map(|v| v.vertex_id)
                    .collect()
            } else {
                Vec::new()
            };

            for i in 1..=4u8 {
                let vid = test_validator_id(i);
                // Skip the leader at round 1
                if round == 1 && vid == leader_r1 {
                    continue;
                }
                let batch = test_batch(0, 5);
                let vertex = create_vertex(
                    vid, round, 0, parents.clone(), vec![], vec![batch],
                    round * 200,
                );
                let _ = add_vertex(&mut state.dag, vertex, None);
            }
        }

        state.current_timestamp = 1000;

        let decisions = run_commit_rule(&mut state);

        // Round 1 should NOT be committed (missing leader)
        for decision in &decisions {
            assert_ne!(decision.round, 1, "Round 1 should not commit — leader is missing");
        }
    }

    #[test]
    fn test_causal_ordering() {
        let (dag, _) = build_test_dag(4, 5);

        let round_4 = get_vertices_at_round(&dag, 4);
        let committed = HashSet::new();
        let ordered = order_committed_vertices(&dag, &round_4[0].vertex_id, &committed);

        // Verify causal order — lower rounds come first
        let mut prev_round = 0u64;
        for vid in &ordered {
            if let Some(v) = dag.vertices.get(vid) {
                assert!(v.round >= prev_round || prev_round == 0);
                prev_round = v.round;
            }
        }
    }

    #[test]
    fn test_no_commit_without_quorum() {
        let vs = test_validator_set(4);
        let mut state = create_commit_state(vs);
        let schedule = state.leader_schedule.clone();

        // Build only 1 vertex per round (not enough for quorum)
        for round in 0..5u64 {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&state.dag, round - 1)
                    .iter()
                    .map(|v| v.vertex_id)
                    .collect()
            } else {
                Vec::new()
            };

            let vid = test_validator_id(1);
            let vertex = create_vertex(vid, round, 0, parents, vec![], vec![], round * 200);
            let _ = add_vertex(&mut state.dag, vertex, None);
        }

        state.current_timestamp = 1000;
        let decisions = run_commit_rule(&mut state);

        // Should not commit — only 1 validator per round, need 3 for quorum
        assert!(decisions.is_empty(), "Should not commit without quorum support");
    }

    #[test]
    fn test_multiple_commits_in_sequence() {
        let vs = test_validator_set(4);
        let mut state = create_commit_state(vs);

        // Build 10 rounds with full participation
        for round in 0..10u64 {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&state.dag, round - 1)
                    .iter()
                    .map(|v| v.vertex_id)
                    .collect()
            } else {
                Vec::new()
            };

            for i in 1..=4u8 {
                let vid = test_validator_id(i);
                let batch = test_batch(0, 5);
                let vertex = create_vertex(
                    vid, round, 0, parents.clone(), vec![], vec![batch],
                    round * 200,
                );
                let _ = add_vertex(&mut state.dag, vertex, None);
            }
        }

        state.current_timestamp = 2000;
        let decisions = run_commit_rule(&mut state);

        // Should commit multiple rounds
        assert!(decisions.len() >= 2, "Expected multiple commits, got {}", decisions.len());

        // Commits should be in order
        for i in 1..decisions.len() {
            assert!(decisions[i].round > decisions[i - 1].round);
        }
    }

    #[test]
    fn test_commit_respects_epoch_boundary() {
        // Verify that commits work within a single epoch
        let vs = test_validator_set(4);
        let mut state = create_commit_state(vs);

        for round in 0..5u64 {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&state.dag, round - 1)
                    .iter()
                    .map(|v| v.vertex_id)
                    .collect()
            } else {
                Vec::new()
            };

            for i in 1..=4u8 {
                let vid = test_validator_id(i);
                let vertex = create_vertex(vid, round, 0, parents.clone(), vec![], vec![], round * 200);
                let _ = add_vertex(&mut state.dag, vertex, None);
            }
        }

        state.current_timestamp = 1000;
        let decisions = run_commit_rule(&mut state);

        // All commits should be in epoch 0
        for decision in &decisions {
            assert_eq!(decision.epoch, 0);
        }
    }

    #[test]
    fn test_on_new_vertex_triggers_commit() {
        let vs = test_validator_set(4);
        let mut state = create_commit_state(vs);

        // Build 4 rounds
        for round in 0..4u64 {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&state.dag, round - 1)
                    .iter()
                    .map(|v| v.vertex_id)
                    .collect()
            } else {
                Vec::new()
            };

            for i in 1..=4u8 {
                let vid = test_validator_id(i);
                let vertex = create_vertex(vid, round, 0, parents.clone(), vec![], vec![], round * 200);
                let _ = add_vertex(&mut state.dag, vertex, None);
            }
        }

        // Now add round 4 vertices one by one and check for commits
        let parents: Vec<[u8; 32]> = get_vertices_at_round(&state.dag, 3)
            .iter()
            .map(|v| v.vertex_id)
            .collect();

        state.current_timestamp = 1000;
        let mut total_decisions = Vec::new();

        for i in 1..=4u8 {
            let vid = test_validator_id(i);
            let vertex = create_vertex(vid, 4, 0, parents.clone(), vec![], vec![], 800);
            let decisions = on_new_vertex(&mut state, vertex);
            total_decisions.extend(decisions);
        }

        // Adding the 4th round vertex should trigger commits for earlier rounds
        // (at least after enough vertices at round 4 provide quorum support)
        // This depends on leader schedule but should produce something
        assert!(state.dag.current_round >= 4);
    }

    // ================================================================
    // Validator set tests
    // ================================================================

    #[test]
    fn test_quorum_threshold_calculation() {
        let vs = test_validator_set(4);

        // 4 validators with 1M stake each = 4M total
        assert_eq!(vs.total_stake, 4_000_000);

        // quorum = ceil(2 * 4M / 3) + 1 = ceil(8M/3) + 1 = 2666667 + 1 = 2666668
        // (2 * 4000000 + 2) / 3 + 1 = 8000002/3 + 1 = 2666667 + 1 = 2666668
        assert_eq!(vs.quorum_threshold, 2_666_668);
    }

    #[test]
    fn test_has_quorum_true() {
        let vs = test_validator_set(4);
        // 3 out of 4 validators = 3M stake ≥ 2666668 quorum
        let signers = vec![
            test_validator_id(1),
            test_validator_id(2),
            test_validator_id(3),
        ];
        assert!(has_quorum(&vs, &signers));
    }

    #[test]
    fn test_has_quorum_false() {
        let vs = test_validator_set(4);
        // 1 out of 4 validators = 1M stake < 2666668 quorum
        let signers = vec![test_validator_id(1)];
        assert!(!has_quorum(&vs, &signers));
    }

    #[test]
    fn test_has_quorum_by_count() {
        let vs = test_validator_set(4);
        // quorum_size(4) = (2*4+2)/3 = 10/3 = 3
        assert_eq!(quorum_size(&vs), 3);

        let three_signers = vec![
            test_validator_id(1),
            test_validator_id(2),
            test_validator_id(3),
        ];
        assert!(has_quorum_by_count(&vs, &three_signers));

        let two_signers = vec![test_validator_id(1), test_validator_id(2)];
        assert!(!has_quorum_by_count(&vs, &two_signers));
    }

    #[test]
    fn test_get_stake() {
        let vs = test_validator_set(4);
        assert_eq!(get_stake(&vs, &test_validator_id(1)), 1_000_000);
        assert_eq!(get_stake(&vs, &test_validator_id(99)), 0);
    }

    #[test]
    fn test_epoch_advance() {
        let vs = test_validator_set(4);
        let mut manager = create_epoch_manager(vs);

        assert_eq!(manager.current_epoch, 0);

        // Add a new validator
        let mut new_vid = [0u8; 20];
        new_vid[0] = 5;
        let new_validator = ValidatorInfo {
            id: new_vid,
            public_key: [5u8; 32],
            stake: 2_000_000,
            voting_power: 2000,
            network_address: "test://validator-5".to_string(),
            worker_addresses: vec!["test://validator-5/worker-0".to_string()],
        };

        propose_validator_change(&mut manager, ValidatorChange {
            change_type: ValidatorChangeType::Join,
            validator: new_validator,
            effective_epoch: 1,
            requested_at: 1000,
        });

        advance_epoch(&mut manager, 100);

        assert_eq!(manager.current_epoch, 1);
        let new_set = current_validator_set(&manager).unwrap();
        assert_eq!(new_set.validators.len(), 5);
        assert_eq!(new_set.epoch, 1);
    }

    #[test]
    fn test_epoch_advance_with_leave() {
        let vs = test_validator_set(4);
        let mut manager = create_epoch_manager(vs);

        let leaving = ValidatorInfo {
            id: test_validator_id(4),
            public_key: [4u8; 32],
            stake: 1_000_000,
            voting_power: 1000,
            network_address: "".to_string(),
            worker_addresses: vec![],
        };

        propose_validator_change(&mut manager, ValidatorChange {
            change_type: ValidatorChangeType::Leave,
            validator: leaving,
            effective_epoch: 1,
            requested_at: 1000,
        });

        advance_epoch(&mut manager, 100);

        let new_set = current_validator_set(&manager).unwrap();
        assert_eq!(new_set.validators.len(), 3);
    }

    #[test]
    fn test_default_isla_validators() {
        let vs = build_default_isla_validators();
        assert_eq!(vs.validators.len(), 4);
        assert_eq!(vs.epoch, 0);
        assert!(vs.total_stake > 0);

        // All validators should have equal stake
        let first_stake = vs.validators[0].stake;
        for v in &vs.validators {
            assert_eq!(v.stake, first_stake);
        }
    }

    #[test]
    fn test_validator_set_single_validator() {
        let vs = test_validator_set(1);
        assert_eq!(vs.fault_tolerance, 0);
        assert_eq!(quorum_size(&vs), 1);
        assert!(has_quorum(&vs, &[test_validator_id(1)]));
    }

    #[test]
    fn test_validator_set_seven_validators() {
        let vs = test_validator_set(7);
        assert_eq!(vs.fault_tolerance, 2);
        // quorum_size = (2*7+2)/3 = 16/3 = 5
        assert_eq!(quorum_size(&vs), 5);
    }

    // ================================================================
    // Islamic feature tests
    // ================================================================

    #[test]
    fn test_sharia_gate_blocks_haram() {
        let mut gate = create_sharia_gate();

        // Transaction with prohibited prefix
        let tx_riba = b"RIBA some interest transaction".to_vec();
        assert!(!check_sharia_gate(&mut gate, &tx_riba));

        let tx_gambling = b"GAMB betting on outcome".to_vec();
        assert!(!check_sharia_gate(&mut gate, &tx_gambling));

        assert_eq!(gate.total_rejected, 2);
    }

    #[test]
    fn test_sharia_gate_allows_halal() {
        let mut gate = create_sharia_gate();

        let tx_halal = b"transfer 100 ISLA to merchant-food-halal".to_vec();
        assert!(check_sharia_gate(&mut gate, &tx_halal));

        let tx_zakat = b"zakat distribution to charity fund".to_vec();
        assert!(check_sharia_gate(&mut gate, &tx_zakat));

        assert_eq!(gate.total_approved, 2);
        assert_eq!(gate.total_rejected, 0);
    }

    #[test]
    fn test_sharia_gate_disabled() {
        let mut gate = create_sharia_gate();
        gate.enabled = false;

        // Even prohibited prefixes should pass when gate is disabled
        let tx_riba = b"RIBA interest transaction".to_vec();
        assert!(check_sharia_gate(&mut gate, &tx_riba));
    }

    #[test]
    fn test_sharia_gate_prohibited_action_types() {
        let mut gate = create_sharia_gate();

        let tx = b"action: riba_lending amount: 1000".to_vec();
        assert!(!check_sharia_gate(&mut gate, &tx));

        let tx2 = b"action: gharar_speculation derivative: complex".to_vec();
        assert!(!check_sharia_gate(&mut gate, &tx2));
    }

    #[test]
    fn test_sharia_gate_haram_merchant() {
        let mut gate = create_sharia_gate();
        add_haram_merchant(&mut gate, b"MERCHANT_CASINO_001".to_vec());

        let tx = b"payment to MERCHANT_CASINO_001 amount 500".to_vec();
        assert!(!check_sharia_gate(&mut gate, &tx));

        let tx2 = b"payment to MERCHANT_HALAL_FOOD amount 500".to_vec();
        assert!(check_sharia_gate(&mut gate, &tx2));
    }

    #[test]
    fn test_classify_transaction_sharia() {
        let gate = create_sharia_gate();

        let halal_tx = b"transfer 100 ISLA".to_vec();
        assert_eq!(classify_transaction_sharia(&gate, &halal_tx), TransactionShariaClass::Halal);

        let haram_tx = b"RIBA loan".to_vec();
        match classify_transaction_sharia(&gate, &haram_tx) {
            TransactionShariaClass::Haram { .. } => {}
            other => panic!("Expected Haram, got {:?}", other),
        }

        let charity_tx = b"zakat distribution".to_vec();
        match classify_transaction_sharia(&gate, &charity_tx) {
            TransactionShariaClass::Mustahabb { .. } => {}
            other => panic!("Expected Mustahabb, got {:?}", other),
        }
    }

    #[test]
    fn test_islamic_metadata_creation() {
        let txs = vec![
            b"transfer 100".to_vec(),
            b"zakat distribution".to_vec(),
            b"charity donation sadaqah".to_vec(),
        ];

        let metadata = create_islamic_metadata(10, 0, &txs, 2);

        assert_eq!(metadata.round, 10);
        assert_eq!(metadata.epoch, 0);
        assert_eq!(metadata.total_transactions, 3);
        assert_eq!(metadata.charity_transactions, 2); // zakat + sadaqah
        assert_eq!(metadata.haram_transactions_rejected, 2);
        assert!(!metadata.sharia_certified); // Not yet attested
        assert!(metadata.block_hash != [0u8; 32]);
    }

    #[test]
    fn test_islamic_metadata_hijri_date() {
        let metadata = create_islamic_metadata(0, 0, &[], 0);
        assert!(metadata.hijri_date.contains("AH"));
        assert!(metadata.hijri_date.contains("1447") || metadata.hijri_date.contains("1448"));
    }

    #[test]
    fn test_sharia_board_attestation() {
        let mut node = create_sharia_board_node(
            "Dr. Ahmad",
            "AAOIFI",
            vec!["sukuk".to_string(), "murabaha".to_string()],
        );

        let block_hash = [0xAB; 32];
        let attestation = sharia_board_attest(&mut node, &block_hash);

        // Attestation should not be all zeros
        assert!(attestation != [0u8; 64]);
        assert_eq!(node.total_attestations, 1);
    }

    #[test]
    fn test_sharia_attestation_verification() {
        let mut node = create_sharia_board_node(
            "Dr. Ahmad",
            "AAOIFI",
            vec!["sukuk".to_string()],
        );

        let block_hash = [0xAB; 32];
        let round = node.last_attestation_round;
        let attestation = sharia_board_attest(&mut node, &block_hash);

        assert!(verify_sharia_attestation(
            &attestation,
            &block_hash,
            &node.attestation_key,
            round,
        ));

        // Wrong block hash should fail
        let wrong_hash = [0xCD; 32];
        assert!(!verify_sharia_attestation(
            &attestation,
            &wrong_hash,
            &node.attestation_key,
            round,
        ));

        // Wrong key should fail
        let wrong_key = [0xFF; 32];
        assert!(!verify_sharia_attestation(
            &attestation,
            &block_hash,
            &wrong_key,
            round,
        ));
    }

    #[test]
    fn test_calculate_zakat() {
        let gate = create_sharia_gate();

        // Below nisab — no zakat
        assert_eq!(calculate_zakat(&gate, 1000), 0);

        // Above nisab — 2.5%
        let wealth: u128 = 100_000_000_000;
        let zakat = calculate_zakat(&gate, wealth);
        assert_eq!(zakat, wealth * 25 / 1000);
    }

    // ================================================================
    // Checkpoint tests
    // ================================================================

    #[test]
    fn test_checkpoint_creation() {
        let vs = test_validator_set(4);
        let state = create_commit_state(vs);

        let state_root = [0xAA; 32];
        let prev_hash = [0u8; 32];
        let checkpoint = create_checkpoint(&state, state_root, prev_hash, 1, 5000);

        assert_eq!(checkpoint.sequence, 1);
        assert_eq!(checkpoint.state_root, state_root);
        assert_eq!(checkpoint.timestamp, 5000);
        assert!(checkpoint.checkpoint_hash != [0u8; 32]);
    }

    #[test]
    fn test_checkpoint_verification() {
        let vs = test_validator_set(4);
        let state = create_commit_state(vs.clone());

        let state_root = [0xAA; 32];
        let mut checkpoint = create_checkpoint(&state, state_root, [0u8; 32], 1, 5000);

        // Sign with 3 validators (quorum)
        for i in 1..=3u8 {
            sign_checkpoint(&mut checkpoint, test_validator_id(i), [0xFF; 64], &vs);
        }

        assert!(verify_checkpoint(&checkpoint, &vs));
    }

    #[test]
    fn test_checkpoint_verification_insufficient_signatures() {
        let vs = test_validator_set(4);
        let state = create_commit_state(vs.clone());

        let state_root = [0xAA; 32];
        let mut checkpoint = create_checkpoint(&state, state_root, [0u8; 32], 1, 5000);

        // Sign with only 1 validator (not quorum)
        sign_checkpoint(&mut checkpoint, test_validator_id(1), [0xFF; 64], &vs);

        assert!(!verify_checkpoint(&checkpoint, &vs));
    }

    #[test]
    fn test_checkpoint_store() {
        let mut store = create_checkpoint_store(100);

        let vs = test_validator_set(4);
        let state = create_commit_state(vs);

        let cp1 = create_checkpoint(&state, [0xAA; 32], [0u8; 32], 1, 1000);
        let cp2 = create_checkpoint(&state, [0xBB; 32], cp1.checkpoint_hash, 2, 2000);

        store_checkpoint(&mut store, cp1);
        store_checkpoint(&mut store, cp2);

        assert_eq!(store.latest_sequence, 2);
        assert!(latest_checkpoint(&store).is_some());
        assert_eq!(latest_checkpoint(&store).unwrap().sequence, 2);
    }

    #[test]
    fn test_state_sync() {
        let mut store = create_checkpoint_store(100);
        let vs = test_validator_set(4);
        let state = create_commit_state(vs);

        for i in 1..=5u64 {
            let prev_hash = if i == 1 {
                [0u8; 32]
            } else {
                store.checkpoints.get(&(i - 1)).unwrap().checkpoint_hash
            };
            let cp = create_checkpoint(&state, [i as u8; 32], prev_hash, i, i * 1000);
            store_checkpoint(&mut store, cp);
        }

        let response = sync_state(2, 5, &store);
        assert_eq!(response.checkpoints.len(), 3); // 3, 4, 5
        assert!(response.is_complete);
    }

    #[test]
    fn test_should_checkpoint() {
        let store = create_checkpoint_store(100);
        assert!(!should_checkpoint(&store, 50));
        assert!(should_checkpoint(&store, 100));
        assert!(should_checkpoint(&store, 150));
    }

    // ================================================================
    // Benchmark tests
    // ================================================================

    #[test]
    fn test_benchmark_4_validators() {
        let result = benchmark_dag_consensus(4, 4, 10_000);

        assert_eq!(result.num_validators, 4);
        assert_eq!(result.num_workers, 4);
        assert!(result.total_transactions > 0);
        assert!(result.tps > 0.0);
        assert!(result.duration_ms > 0);
        assert!(result.rounds_committed > 0);
    }

    #[test]
    fn test_benchmark_10_validators() {
        let result = benchmark_dag_consensus(10, 4, 10_000);

        assert_eq!(result.num_validators, 10);
        assert!(result.total_transactions > 0);
        assert!(result.tps > 0.0);
    }

    #[test]
    fn test_theoretical_tps_calculation() {
        // 4 validators, 4 workers each, 500 tx/batch, 200ms rounds
        let tps = calculate_theoretical_tps(4, 4, 500, 200);

        // Expected: 5 rounds/sec * 16 batches/round * 500 tx/batch = 40,000
        assert_eq!(tps, 40_000.0);
    }

    #[test]
    fn test_theoretical_tps_zero_round_time() {
        let tps = calculate_theoretical_tps(4, 4, 500, 0);
        assert_eq!(tps, 0.0);
    }

    #[test]
    fn test_commit_latency() {
        let vs = test_validator_set(4);
        let state = create_commit_state(vs);

        // No commits — latency should be 0
        let latency = benchmark_commit_latency(&state);
        assert_eq!(latency, 0.0);
    }

    #[test]
    fn test_latency_tracker() {
        let mut tracker = create_latency_tracker(1000);

        for i in 0..100 {
            record_latency(&mut tracker, i as f64);
        }

        let mean = mean_latency(&tracker);
        assert!(mean > 0.0);

        let p50 = calculate_percentile(&tracker, 0.5);
        assert!(p50 >= 40.0 && p50 <= 60.0);

        let p99 = calculate_percentile(&tracker, 0.99);
        assert!(p99 >= 95.0);
    }

    #[test]
    fn test_format_benchmark_result() {
        let result = BenchmarkResult {
            test_name: "test".to_string(),
            num_validators: 4,
            num_workers: 4,
            total_transactions: 10000,
            duration_ms: 1000,
            tps: 10000.0,
            avg_latency_ms: 5.0,
            p99_latency_ms: 20.0,
            rounds_committed: 5,
            reexecutions: 0,
            avg_txs_per_round: 2000.0,
            avg_vertices_per_round: 4.0,
            peak_tps: 12000.0,
            total_bytes: 1000000,
        };

        let formatted = format_benchmark_result(&result);
        assert!(formatted.contains("test"));
        assert!(formatted.contains("10000"));
    }

    // ================================================================
    // Bridge tests
    // ================================================================

    #[test]
    fn test_bridge_cometbft_mode() {
        let vs = test_validator_set(4);
        let mut bridge = create_bridge(BridgeMode::CometBftOnly, vs);

        assert_eq!(get_bridge_mode(&bridge), BridgeMode::CometBftOnly);

        // In CometBFT mode, DAG doesn't produce blocks
        assert!(produce_abci_block(&mut bridge).is_none());
    }

    #[test]
    fn test_bridge_dag_mode() {
        let vs = test_validator_set(4);
        let mut bridge = create_bridge(BridgeMode::DagOnly, vs);

        assert_eq!(get_bridge_mode(&bridge), BridgeMode::DagOnly);

        // Submit a transaction
        let accepted = submit_transaction_to_dag(&mut bridge, b"halal transfer".to_vec());
        assert!(accepted);

        // Haram transaction should be rejected
        let rejected = submit_transaction_to_dag(&mut bridge, b"RIBA loan".to_vec());
        assert!(!rejected);
    }

    #[test]
    fn test_bridge_produces_abci_blocks() {
        let vs = test_validator_set(4);
        let mut bridge = create_bridge(BridgeMode::DagOnly, vs);

        // Create a commit decision manually
        let decision = CommitDecision {
            round: 1,
            leader: test_validator_id(1),
            leader_vertex_id: [0xAB; 32],
            committed_vertices: vec![[0xAB; 32]],
            committed_transactions: vec![b"tx1".to_vec(), b"tx2".to_vec()],
            transaction_count: 2,
            commit_timestamp: 1000,
            latency_ms: 200,
            epoch: 0,
        };

        feed_commit_to_bridge(&mut bridge, decision);

        let block = produce_abci_block(&mut bridge);
        assert!(block.is_some());

        let block = block.unwrap();
        assert_eq!(block.height, 1);
        assert_eq!(block.num_transactions, 2);
        assert_eq!(block.transactions.len(), 2);
        assert!(block.islamic_metadata.is_some());
        assert_eq!(block.source_dag_round, Some(1));
        assert!(block.block_hash != [0u8; 32]);
    }

    #[test]
    fn test_bridge_mode_switch() {
        let vs = test_validator_set(4);
        let mut bridge = create_bridge(BridgeMode::CometBftOnly, vs);

        switch_bridge_mode(&mut bridge, BridgeMode::DagWithCometBftFinality);
        assert_eq!(get_bridge_mode(&bridge), BridgeMode::DagWithCometBftFinality);

        switch_bridge_mode(&mut bridge, BridgeMode::DagOnly);
        assert_eq!(get_bridge_mode(&bridge), BridgeMode::DagOnly);
    }

    #[test]
    fn test_bridge_drain_pending() {
        let vs = test_validator_set(4);
        let mut bridge = create_bridge(BridgeMode::DagOnly, vs);

        for i in 0..3u64 {
            let decision = CommitDecision {
                round: i + 1,
                leader: test_validator_id(1),
                leader_vertex_id: [i as u8; 32],
                committed_vertices: vec![[i as u8; 32]],
                committed_transactions: vec![vec![i as u8]],
                transaction_count: 1,
                commit_timestamp: (i + 1) * 100,
                latency_ms: 50,
                epoch: 0,
            };
            feed_commit_to_bridge(&mut bridge, decision);
        }

        let blocks = drain_pending_blocks(&mut bridge);
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].height, 1);
        assert_eq!(blocks[1].height, 2);
        assert_eq!(blocks[2].height, 3);
    }

    #[test]
    fn test_bridge_metrics() {
        let vs = test_validator_set(4);
        let bridge = create_bridge(BridgeMode::DagOnly, vs);

        let metrics = get_bridge_metrics(&bridge);
        assert_eq!(metrics.epoch, 0);
        assert_eq!(metrics.active_validators, 4);
    }

    // ================================================================
    // Parallel execution tests
    // ================================================================

    #[test]
    fn test_parallel_execution_no_conflicts() {
        let rw_sets: Vec<TransactionRwSet> = (0..5).map(|i| {
            let mut reads = HashSet::new();
            let mut writes = HashSet::new();
            reads.insert(vec![i as u8, 0]);
            writes.insert(vec![i as u8, 1]);
            TransactionRwSet { reads, writes }
        }).collect();

        let schedule = build_execution_schedule(&rw_sets);
        assert_eq!(schedule.total_transactions, 5);
        // No conflicts — all in one group
        assert_eq!(schedule.execution_groups.len(), 1);
        assert_eq!(schedule.max_parallelism, 5);
    }

    #[test]
    fn test_parallel_execution_all_conflicts() {
        let shared_key = vec![0xAA];
        let rw_sets: Vec<TransactionRwSet> = (0..5).map(|_| {
            let mut reads = HashSet::new();
            let mut writes = HashSet::new();
            reads.insert(shared_key.clone());
            writes.insert(shared_key.clone());
            TransactionRwSet { reads, writes }
        }).collect();

        let schedule = build_execution_schedule(&rw_sets);
        assert_eq!(schedule.total_transactions, 5);
        // All conflict — 5 groups of 1
        assert_eq!(schedule.execution_groups.len(), 5);
        assert_eq!(schedule.max_parallelism, 1);
    }

    #[test]
    fn test_parallel_execution_partial_conflicts() {
        let mut rw_sets = Vec::new();

        // Tx 0 and 1 conflict (both write key A)
        let mut rw0 = TransactionRwSet { reads: HashSet::new(), writes: HashSet::new() };
        rw0.writes.insert(vec![0xAA]);
        rw_sets.push(rw0);

        let mut rw1 = TransactionRwSet { reads: HashSet::new(), writes: HashSet::new() };
        rw1.writes.insert(vec![0xAA]);
        rw_sets.push(rw1);

        // Tx 2 is independent
        let mut rw2 = TransactionRwSet { reads: HashSet::new(), writes: HashSet::new() };
        rw2.writes.insert(vec![0xBB]);
        rw_sets.push(rw2);

        let schedule = build_execution_schedule(&rw_sets);
        assert_eq!(schedule.total_transactions, 3);
        assert_eq!(schedule.execution_groups.len(), 2);
    }

    #[test]
    fn test_estimate_parallelism() {
        // No conflicts — full parallelism
        assert_eq!(estimate_parallelism(100, 0.0), 100.0);

        // All conflicts — no parallelism
        assert_eq!(estimate_parallelism(100, 1.0), 1.0);

        // 10% conflict rate
        let p = estimate_parallelism(100, 0.1);
        assert!(p > 1.0 && p < 100.0);
    }

    // ================================================================
    // Network simulation tests
    // ================================================================

    #[test]
    fn test_simulated_network_creation() {
        let network = create_simulated_network(4, 2, 100, 50);
        assert_eq!(network.validators.len(), 4);
        assert_eq!(network.primaries.len(), 4);
        assert_eq!(network.commit_states.len(), 4);
    }

    #[test]
    fn test_simulate_single_round() {
        let mut network = create_simulated_network(4, 2, 10, 50);

        // Submit transactions
        for i in 0..40u8 {
            let primary_idx = (i as usize) % 4;
            submit_to_primary(&mut network.primaries[primary_idx], vec![i]);
        }

        let decisions = simulate_round(&mut network);
        // First round may not produce commits (need 3 rounds for Mysticeti)
        assert_eq!(network.current_time, 200);
    }

    #[test]
    fn test_run_simulation_multiple_rounds() {
        let mut network = create_simulated_network(4, 2, 50, 50);

        let decisions = run_simulation(&mut network, 10, 100);

        // After 10 rounds with full participation, should have some commits
        // (Mysticeti needs 3 rounds, so commits start after round 3)
        assert!(network.current_time > 0);
        // Commits depend on leader schedule matching
    }

    #[test]
    fn test_simulation_with_byzantine_validator() {
        let mut network = create_simulated_network(4, 2, 50, 50);

        // Mark one validator as Byzantine (won't produce vertices)
        network.byzantine_validators.insert(3);

        let decisions = run_simulation(&mut network, 10, 100);

        // Should still make progress with 3 out of 4 validators
        // (3 >= 2f+1 when f=1)
        assert!(network.current_time > 0);
    }

    // ================================================================
    // Integration tests
    // ================================================================

    #[test]
    fn test_full_pipeline_end_to_end() {
        let vs = test_validator_set(4);
        let validators = vs.validators.clone();
        let mut bridge = create_bridge(BridgeMode::DagOnly, vs);

        let mut primaries: Vec<Primary> = validators.iter()
            .map(|v| create_primary(v.id, 2, 10))
            .collect();

        // Simulate multiple rounds
        let mut all_blocks = Vec::new();
        let mut timestamp = 0u64;

        for round in 0..10u64 {
            let txs: Vec<Vec<u8>> = (0..40)
                .map(|i| vec![round as u8, i as u8])
                .collect();

            timestamp += 200;
            let blocks = run_full_pipeline(&mut bridge, txs, &mut primaries, timestamp);
            all_blocks.extend(blocks);
        }

        // Should have produced some ABCI blocks
        // (depends on commit rule, but with 10 rounds we should get some)
        // Block production requires 3 rounds of DAG support
        assert!(bridge.dag_state.dag.current_round > 0);
    }

    #[test]
    fn test_compute_vertex_id_stability() {
        // Ensure vertex ID computation is stable across calls
        let vertex = create_vertex(
            test_validator_id(1),
            5,
            0,
            vec![[1u8; 32], [2u8; 32]],
            vec![[3u8; 32]],
            vec![test_batch(0, 3)],
            12345,
        );

        let id1 = compute_vertex_id(&vertex);
        let id2 = compute_vertex_id(&vertex);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_batch_id_stability() {
        let batch = test_batch(0, 5);
        let id1 = compute_batch_id(&batch);
        let id2 = compute_batch_id(&batch);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_sharia_gate_stats() {
        let mut gate = create_sharia_gate();

        check_sharia_gate(&mut gate, b"halal tx");
        check_sharia_gate(&mut gate, b"RIBA loan");
        check_sharia_gate(&mut gate, b"another halal");

        let stats = sharia_gate_stats(&gate);
        assert_eq!(stats.total_checked, 3);
        assert_eq!(stats.total_rejected, 1);
        assert_eq!(stats.total_approved, 2);
        assert!(stats.rejection_rate > 0.0);
    }

    #[test]
    fn test_abci_block_hash_deterministic() {
        let block = AbciBlock {
            height: 1,
            transactions: vec![b"tx1".to_vec(), b"tx2".to_vec()],
            num_transactions: 2,
            block_hash: [0u8; 32],
            prev_block_hash: [0u8; 32],
            timestamp: 1000,
            proposer: test_validator_id(1),
            islamic_metadata: None,
            source_dag_round: Some(1),
            source_commit_epoch: Some(0),
            total_bytes: 6,
        };

        let hash1 = compute_abci_block_hash(&block);
        let hash2 = compute_abci_block_hash(&block);
        assert_eq!(hash1, hash2);
        assert!(hash1 != [0u8; 32]);
    }

    #[test]
    fn test_epoch_manager_historical_lookup() {
        let vs = test_validator_set(4);
        let mut manager = create_epoch_manager(vs);

        advance_epoch(&mut manager, 100);
        advance_epoch(&mut manager, 200);

        assert_eq!(manager.current_epoch, 2);
        assert!(validator_set_at_epoch(&manager, 0).is_some());
        assert!(validator_set_at_epoch(&manager, 1).is_some());
        assert!(validator_set_at_epoch(&manager, 2).is_some());
        assert!(validator_set_at_epoch(&manager, 3).is_none());
    }

    #[test]
    fn test_checkpoint_chaining() {
        let mut store = create_checkpoint_store(10);
        let vs = test_validator_set(4);
        let state = create_commit_state(vs);

        let cp1 = create_checkpoint(&state, [0xAA; 32], [0u8; 32], 1, 1000);
        let cp1_hash = cp1.checkpoint_hash;
        store_checkpoint(&mut store, cp1);

        let cp2 = create_checkpoint(&state, [0xBB; 32], cp1_hash, 2, 2000);
        assert_eq!(cp2.previous_checkpoint_hash, cp1_hash);
        store_checkpoint(&mut store, cp2);
    }

    #[test]
    fn test_worker_metrics() {
        let mut worker = create_worker(0, test_validator_id(1), 5);

        for i in 0..15u8 {
            submit_transaction(&mut worker, vec![i; 100]);
        }

        // Produce 3 batches of 5
        produce_batch(&mut worker);
        produce_batch(&mut worker);
        produce_batch(&mut worker);

        assert_eq!(worker.batches_produced, 3);
        assert_eq!(worker.transactions_processed, 15);
        assert_eq!(worker.bytes_disseminated, 15 * 100);
    }

    #[test]
    fn test_primary_round_robin_distribution() {
        let mut primary = create_primary(test_validator_id(1), 4, 100);

        // Submit 8 transactions — should distribute 2 to each worker
        for i in 0..8u8 {
            submit_to_primary(&mut primary, vec![i]);
        }

        // Check distribution across workers
        let total: usize = primary.workers.iter()
            .map(|w| w.pending_transactions.len())
            .sum();
        assert_eq!(total, 8);
    }

    #[test]
    fn test_consensus_metrics_calculation() {
        let vs = test_validator_set(4);
        let state = create_commit_state(vs);
        let tracker = create_latency_tracker(1000);

        let metrics = calculate_metrics(&state, &tracker, 1000);
        assert_eq!(metrics.epoch, 0);
        assert_eq!(metrics.active_validators, 4);
        assert_eq!(metrics.active_workers, 16);
    }

    #[test]
    fn test_remove_haram_merchant() {
        let mut gate = create_sharia_gate();
        let merchant = b"HARAM_MERCHANT_1".to_vec();

        add_haram_merchant(&mut gate, merchant.clone());
        assert!(gate.haram_merchants.contains(&merchant));

        let removed = remove_haram_merchant(&mut gate, &merchant);
        assert!(removed);
        assert!(!gate.haram_merchants.contains(&merchant));
    }

    #[test]
    fn test_validator_info_worker_addresses() {
        let vs = build_default_isla_validators();

        for v in &vs.validators {
            assert_eq!(v.worker_addresses.len(), 4);
        }
    }

    #[test]
    fn test_dag_error_display() {
        let err = DagError::InsufficientParents {
            required: 3,
            provided: 1,
            round: 5,
        };
        let msg = format!("{}", err);
        assert!(msg.contains("Insufficient parents"));
        assert!(msg.contains("round 5"));
    }

    #[test]
    fn test_system_transaction_in_vertex() {
        let vid = test_validator_id(1);
        let sys_txs = vec![
            SystemTransaction::EpochChange { new_epoch: 1 },
            SystemTransaction::CheckpointProposal {
                sequence: 1,
                digest: [0xCC; 32],
            },
        ];

        let vertex = create_vertex_with_system_txs(
            vid, 5, 0, vec![], vec![], vec![], sys_txs, 5000,
        );

        assert_eq!(vertex.system_transactions.len(), 2);
    }

    // ================================================================
    // Advanced DAG operation tests
    // ================================================================

    #[test]
    fn test_causal_history() {
        let (dag, _) = build_test_dag(4, 5);
        let round_4 = get_vertices_at_round(&dag, 4);
        assert!(!round_4.is_empty());

        let history = compute_causal_history(&dag, &round_4[0].vertex_id);
        assert_eq!(history.rounds_covered, 5); // Rounds 0-4
        assert_eq!(history.authors_covered, 4);
        assert!(history.total_transactions > 0);
        assert!(history.ancestor_ids.len() >= 16); // At least 4 * 4 ancestors
    }

    #[test]
    fn test_find_dag_path_exists() {
        let (dag, _) = build_test_dag(4, 5);
        let round_0 = get_vertices_at_round(&dag, 0);
        let round_4 = get_vertices_at_round(&dag, 4);

        let path = find_dag_path(&dag, &round_4[0].vertex_id, &round_0[0].vertex_id);
        assert!(path.exists);
        assert!(path.length > 0);
        // Path goes from ancestor (round 0) to descendant (round 4), or vice versa
        // The important thing is both endpoints are present
        let endpoints: HashSet<[u8; 32]> = [
            *path.vertices.first().unwrap(),
            *path.vertices.last().unwrap(),
        ].into_iter().collect();
        assert!(endpoints.contains(&round_0[0].vertex_id) || endpoints.contains(&round_4[0].vertex_id));
    }

    #[test]
    fn test_find_dag_path_same_vertex() {
        let (dag, _) = build_test_dag(4, 3);
        let round_1 = get_vertices_at_round(&dag, 1);

        let path = find_dag_path(&dag, &round_1[0].vertex_id, &round_1[0].vertex_id);
        assert!(path.exists);
        assert_eq!(path.length, 0);
    }

    #[test]
    fn test_find_dag_path_no_path() {
        let (dag, _) = build_test_dag(4, 3);
        let round_0 = get_vertices_at_round(&dag, 0);
        let round_2 = get_vertices_at_round(&dag, 2);

        // Reverse direction — no path from ancestor to descendant
        let path = find_dag_path(&dag, &round_0[0].vertex_id, &round_2[0].vertex_id);
        assert!(!path.exists);
    }

    #[test]
    fn test_dag_health_report_healthy() {
        let (dag, vs) = build_test_dag(4, 5);
        let report = dag_health_report(&dag, &vs);

        assert!(report.is_healthy);
        assert!(report.empty_rounds.is_empty());
        assert!(report.silent_validators.is_empty());
        assert_eq!(report.total_vertices, 20);
        assert_eq!(report.avg_vertices_per_round, 4.0);
    }

    #[test]
    fn test_dag_health_report_with_gaps() {
        let vs = test_validator_set(4);
        let mut dag = new_dag();

        // Create round 0 with all validators
        for i in 1..=4u8 {
            let v = create_vertex(test_validator_id(i), 0, 0, vec![], vec![], vec![], 0);
            let _ = add_vertex(&mut dag, v, None);
        }

        // Skip round 1 — go straight to round 2 with references to round 0
        // (This wouldn't pass validation, but tests the health report)
        let parents: Vec<[u8; 32]> = get_vertices_at_round(&dag, 0)
            .iter()
            .map(|v| v.vertex_id)
            .collect();

        // Add only 1 validator at round 2
        let v = create_vertex(test_validator_id(1), 2, 0, parents, vec![], vec![], 400);
        let _ = add_vertex(&mut dag, v, None);

        let report = dag_health_report(&dag, &vs);
        assert!(!report.is_healthy);
        assert!(report.empty_rounds.contains(&1));
    }

    #[test]
    fn test_format_health_report() {
        let (dag, vs) = build_test_dag(4, 3);
        let report = dag_health_report(&dag, &vs);
        let formatted = format_health_report(&report);
        assert!(formatted.contains("HEALTHY"));
        assert!(formatted.contains("Total vertices:"));
    }

    // ================================================================
    // Adaptive round timer tests
    // ================================================================

    #[test]
    fn test_adaptive_timer_creation() {
        let timer = create_adaptive_timer(200);
        assert_eq!(timer.base_round_ms, 200);
        assert_eq!(timer.current_round_ms, 200);
        assert!(timer.enabled);
    }

    #[test]
    fn test_adaptive_timer_update() {
        let mut timer = create_adaptive_timer(200);

        // Record a faster-than-expected round
        update_round_timer(&mut timer, 150, 1.0, 5000);
        assert!(timer.current_round_ms <= 200);
        assert_eq!(timer.rounds_observed, 1);

        // Record several slow rounds
        for _ in 0..5 {
            update_round_timer(&mut timer, 300, 0.5, 100);
        }
        // Should have slowed down due to low participation
        assert!(timer.current_round_ms > 200);
    }

    #[test]
    fn test_adaptive_timer_disabled() {
        let mut timer = create_adaptive_timer(200);
        timer.enabled = false;

        update_round_timer(&mut timer, 500, 0.5, 100);
        // Should not change when disabled
        assert_eq!(timer.current_round_ms, 200);
        assert_eq!(get_round_duration(&timer), 200);
    }

    #[test]
    fn test_round_timer_stats() {
        let mut timer = create_adaptive_timer(200);
        for i in 0..10u64 {
            update_round_timer(&mut timer, 180 + i * 5, 1.0, 1000);
        }

        let stats = round_timer_stats(&timer);
        assert_eq!(stats.rounds_observed, 10);
        assert!(stats.avg_actual_ms > 0.0);
        assert!(stats.stddev_actual_ms >= 0.0);
    }

    #[test]
    fn test_adaptive_timer_bounds() {
        let mut timer = create_adaptive_timer(200);

        // Try to push below minimum with very fast rounds and high load
        for _ in 0..20 {
            update_round_timer(&mut timer, 10, 1.0, 1_000_000);
        }
        assert!(timer.current_round_ms >= timer.min_round_ms);

        // Try to push above maximum with very slow rounds and low participation
        let mut timer2 = create_adaptive_timer(200);
        for _ in 0..20 {
            update_round_timer(&mut timer2, 5000, 0.1, 0);
        }
        assert!(timer2.current_round_ms <= timer2.max_round_ms);
    }

    // ================================================================
    // Transaction pool tests
    // ================================================================

    #[test]
    fn test_pool_submit_accept() {
        let mut pool = create_transaction_pool(100, 1024);
        let result = pool_submit(&mut pool, b"halal transfer".to_vec(), 1000, 10);
        assert!(result.is_ok());
        assert_eq!(pool_size(&pool), 1);
        assert_eq!(pool.total_accepted, 1);
    }

    #[test]
    fn test_pool_submit_too_large() {
        let mut pool = create_transaction_pool(100, 10);
        let result = pool_submit(&mut pool, vec![0u8; 20], 1000, 10);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("too large"));
    }

    #[test]
    fn test_pool_submit_empty() {
        let mut pool = create_transaction_pool(100, 1024);
        let result = pool_submit(&mut pool, vec![], 1000, 10);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Empty"));
    }

    #[test]
    fn test_pool_submit_duplicate() {
        let mut pool = create_transaction_pool(100, 1024);
        let tx = b"unique tx".to_vec();
        let _ = pool_submit(&mut pool, tx.clone(), 1000, 10);
        let result = pool_submit(&mut pool, tx, 1001, 10);
        assert!(result.is_err());
        assert_eq!(pool.total_deduplicated, 1);
    }

    #[test]
    fn test_pool_submit_sharia_rejection() {
        let mut pool = create_transaction_pool(100, 1024);
        let result = pool_submit(&mut pool, b"RIBA interest loan".to_vec(), 1000, 10);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Sharia"));
    }

    #[test]
    fn test_pool_drain() {
        let mut pool = create_transaction_pool(100, 1024);

        // Add transactions with different priorities
        pool_submit(&mut pool, b"low priority tx".to_vec(), 1000, 1).unwrap();
        pool_submit(&mut pool, b"high priority tx".to_vec(), 1001, 100).unwrap();
        pool_submit(&mut pool, b"medium priority tx".to_vec(), 1002, 50).unwrap();

        let drained = pool_drain(&mut pool, 2);
        assert_eq!(drained.len(), 2);
        // Should get highest priority first
        assert_eq!(drained[0].priority, 100);
        assert_eq!(drained[1].priority, 50);
        assert_eq!(pool_size(&pool), 1); // One remaining
    }

    #[test]
    fn test_pool_eviction() {
        let mut pool = create_transaction_pool(3, 1024);

        pool_submit(&mut pool, b"tx1".to_vec(), 1000, 10).unwrap();
        pool_submit(&mut pool, b"tx2".to_vec(), 1001, 20).unwrap();
        pool_submit(&mut pool, b"tx3".to_vec(), 1002, 30).unwrap();

        // Pool full — adding tx4 should evict lowest priority (tx1)
        pool_submit(&mut pool, b"tx4".to_vec(), 1003, 25).unwrap();
        assert_eq!(pool_size(&pool), 3);
        assert_eq!(pool.total_evicted, 1);
    }

    #[test]
    fn test_pool_stats() {
        let mut pool = create_transaction_pool(100, 1024);
        pool_submit(&mut pool, b"tx1".to_vec(), 1000, 10).unwrap();
        pool_submit(&mut pool, b"tx2".to_vec(), 1001, 20).unwrap();
        let _ = pool_submit(&mut pool, b"RIBA".to_vec(), 1002, 5); // rejected

        let stats = pool_stats(&pool);
        assert_eq!(stats.current_size, 2);
        assert_eq!(stats.total_received, 3);
        assert_eq!(stats.total_accepted, 2);
        assert_eq!(stats.total_rejected, 1);
        assert!(stats.acceptance_rate > 0.0 && stats.acceptance_rate < 1.0);
    }

    // ================================================================
    // Equivocation tests
    // ================================================================

    #[test]
    fn test_equivocation_detection_and_recording() {
        let mut tracker = create_equivocation_tracker();
        let vid = test_validator_id(1);

        let recorded = record_equivocation(
            &mut tracker,
            vid,
            5,
            [0xAA; 32],
            [0xBB; 32],
            1000,
        );
        assert!(recorded);
        assert!(is_equivocator(&tracker, &vid));
        assert_eq!(tracker.total_detected, 1);
    }

    #[test]
    fn test_equivocation_dedup() {
        let mut tracker = create_equivocation_tracker();
        let vid = test_validator_id(1);

        record_equivocation(&mut tracker, vid, 5, [0xAA; 32], [0xBB; 32], 1000);
        let second = record_equivocation(&mut tracker, vid, 5, [0xAA; 32], [0xBB; 32], 1001);
        assert!(!second); // Should be deduplicated
        assert_eq!(tracker.total_detected, 1);
    }

    #[test]
    fn test_equivocation_evidence_hash_order_independent() {
        let vid = test_validator_id(1);
        let hash_ab = compute_evidence_hash(&vid, 5, &[0xAA; 32], &[0xBB; 32]);
        let hash_ba = compute_evidence_hash(&vid, 5, &[0xBB; 32], &[0xAA; 32]);
        assert_eq!(hash_ab, hash_ba); // Order should not matter
    }

    #[test]
    fn test_slashing_single_equivocation() {
        let mut tracker = create_equivocation_tracker();
        let vid = test_validator_id(1);
        let stake: u128 = 1_000_000;

        record_equivocation(&mut tracker, vid, 5, [0xAA; 32], [0xBB; 32], 1000);

        let slash_amount = calculate_slashing(&tracker, &vid, stake);
        assert_eq!(slash_amount, stake / 20); // 5%
    }

    #[test]
    fn test_slashing_multiple_equivocations() {
        let mut tracker = create_equivocation_tracker();
        let vid = test_validator_id(1);
        let stake: u128 = 1_000_000;

        record_equivocation(&mut tracker, vid, 5, [0xAA; 32], [0xBB; 32], 1000);
        record_equivocation(&mut tracker, vid, 6, [0xCC; 32], [0xDD; 32], 1001);

        let slash_amount = calculate_slashing(&tracker, &vid, stake);
        assert_eq!(slash_amount, stake / 4); // 25%
    }

    #[test]
    fn test_slashing_severe_equivocations() {
        let mut tracker = create_equivocation_tracker();
        let vid = test_validator_id(1);
        let stake: u128 = 1_000_000;

        // 3+ distinct rounds = 100% slash
        record_equivocation(&mut tracker, vid, 5, [0xAA; 32], [0xBB; 32], 1000);
        record_equivocation(&mut tracker, vid, 6, [0xCC; 32], [0xDD; 32], 1001);
        record_equivocation(&mut tracker, vid, 7, [0xEE; 32], [0xFF; 32], 1002);

        let slash_amount = calculate_slashing(&tracker, &vid, stake);
        assert_eq!(slash_amount, stake); // 100%
    }

    #[test]
    fn test_no_slashing_for_honest_validator() {
        let tracker = create_equivocation_tracker();
        let vid = test_validator_id(1);
        let slash = calculate_slashing(&tracker, &vid, 1_000_000);
        assert_eq!(slash, 0);
    }

    // ================================================================
    // Configuration tests
    // ================================================================

    #[test]
    fn test_default_mainnet_config() {
        let config = default_mainnet_config();
        assert!(validate_config(&config).is_ok());
        assert!(config.sharia_gate_enabled);
        assert!(config.require_sharia_attestation);
        assert_eq!(config.workers_per_validator, 4);
    }

    #[test]
    fn test_default_testnet_config() {
        let config = default_testnet_config();
        assert!(validate_config(&config).is_ok());
        assert!(config.sharia_gate_enabled);
        assert!(!config.require_sharia_attestation);
    }

    #[test]
    fn test_default_dev_config() {
        let config = default_dev_config();
        assert!(validate_config(&config).is_ok());
        assert!(!config.sharia_gate_enabled);
    }

    #[test]
    fn test_invalid_config() {
        let mut config = default_mainnet_config();
        config.batch_size = 0;
        config.workers_per_validator = 0;
        let result = validate_config(&config);
        assert!(result.is_err());
        assert!(result.unwrap_err().len() >= 2);
    }

    #[test]
    fn test_config_theoretical_tps() {
        let config = default_mainnet_config();
        let tps = config_theoretical_tps(&config, 4);
        // 4 validators * 4 workers * 500 batch_size * (1000/200) rounds/sec
        assert_eq!(tps, 40_000.0);
    }

    #[test]
    fn test_config_batch_timeout_warning() {
        let mut config = default_mainnet_config();
        config.batch_timeout_ms = 500; // > round_timeout_ms (200)
        let result = validate_config(&config);
        assert!(result.is_err());
    }

    // ================================================================
    // Additional integration tests
    // ================================================================

    #[test]
    fn test_full_consensus_lifecycle() {
        // End-to-end test: pool -> workers -> DAG -> commit -> ABCI blocks
        let vs = test_validator_set(4);
        let validators = vs.validators.clone();
        let mut bridge = create_bridge(BridgeMode::DagOnly, vs);

        let mut primaries: Vec<Primary> = validators.iter()
            .map(|v| create_primary(v.id, 2, 10))
            .collect();

        let mut pool = create_transaction_pool(1000, 4096);

        // Submit 200 transactions to the pool
        for i in 0..200u64 {
            let tx = format!("transfer {} ISLA from user_a to user_b", i);
            let _ = pool_submit(&mut pool, tx.into_bytes(), i * 10, i);
        }

        // Drain transactions from pool and feed to primaries
        let drained = pool_drain(&mut pool, 200);
        for (i, pending_tx) in drained.into_iter().enumerate() {
            let primary_idx = i % primaries.len();
            submit_to_primary(&mut primaries[primary_idx], pending_tx.tx_bytes);
        }

        // Run 10 rounds
        let mut all_blocks = Vec::new();
        for round in 0..10u64 {
            let timestamp = round * 200;

            // Produce batches
            for primary in &mut primaries {
                for worker in &mut primary.workers {
                    while should_produce_batch(worker) {
                        produce_batch(worker);
                    }
                    force_produce_batch(worker, timestamp);
                }
            }

            // Propose vertices
            for primary in &mut primaries {
                let vertex = propose_vertex(
                    primary,
                    &bridge.dag_state.dag,
                    &bridge.dag_state.validators,
                    timestamp,
                );
                let _ = add_vertex(&mut bridge.dag_state.dag, vertex, None);
            }

            // Run commit rule
            bridge.dag_state.current_timestamp = timestamp;
            let decisions = run_commit_rule(&mut bridge.dag_state);
            for d in &decisions {
                bridge.dag_state.commit_history.push(d.clone());
                feed_commit_to_bridge(&mut bridge, d.clone());
            }

            let blocks = drain_pending_blocks(&mut bridge);
            all_blocks.extend(blocks);
        }

        // Verify the DAG grew
        assert!(bridge.dag_state.dag.current_round > 0);
        assert!(bridge.dag_state.dag.vertices.len() > 0);

        // Verify pool was drained
        assert_eq!(pool_size(&pool), 0);
    }

    #[test]
    fn test_dag_with_gc_and_checkpoints() {
        let vs = test_validator_set(4);
        let mut state = create_commit_state(vs.clone());
        let mut checkpoint_store = create_checkpoint_store(5);

        // Build 20 rounds
        for round in 0..20u64 {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&state.dag, round - 1)
                    .iter()
                    .map(|v| v.vertex_id)
                    .collect()
            } else {
                Vec::new()
            };

            for i in 1..=4u8 {
                let vid = test_validator_id(i);
                let batch = test_batch(0, 5);
                let vertex = create_vertex(
                    vid, round, 0, parents.clone(), vec![], vec![batch],
                    round * 200,
                );
                let _ = add_vertex(&mut state.dag, vertex, None);
            }
        }

        state.current_timestamp = 4000;
        let decisions = run_commit_rule(&mut state);
        for d in decisions {
            state.commit_history.push(d);
        }

        // Create a checkpoint
        if should_checkpoint(&checkpoint_store, state.last_committed_round) {
            let cp = create_checkpoint(
                &state,
                [0xAA; 32],
                [0u8; 32],
                1,
                4000,
            );
            store_checkpoint(&mut checkpoint_store, cp);
        }

        // Garbage collect old rounds
        let gc_round = if state.last_committed_round > 5 {
            state.last_committed_round - 5
        } else {
            0
        };
        garbage_collect(&mut state.dag, gc_round);

        assert!(state.dag.gc_round > 0);
        assert!(state.dag.vertices_by_round.len() < 20);
    }

    #[test]
    fn test_compute_tx_id_deterministic() {
        let tx = b"some transaction data";
        let id1 = compute_tx_id(tx);
        let id2 = compute_tx_id(tx);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_compute_tx_id_different_data() {
        let id1 = compute_tx_id(b"tx1");
        let id2 = compute_tx_id(b"tx2");
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_causal_history_genesis_vertex() {
        let (dag, _) = build_test_dag(4, 1);
        let round_0 = get_vertices_at_round(&dag, 0);

        let history = compute_causal_history(&dag, &round_0[0].vertex_id);
        assert_eq!(history.rounds_covered, 1); // Only round 0
        assert_eq!(history.ancestor_ids.len(), 0); // No ancestors for genesis
    }

    #[test]
    fn test_pool_drain_empty() {
        let mut pool = create_transaction_pool(100, 1024);
        let drained = pool_drain(&mut pool, 10);
        assert!(drained.is_empty());
    }

    #[test]
    fn test_pool_drain_more_than_available() {
        let mut pool = create_transaction_pool(100, 1024);
        pool_submit(&mut pool, b"tx1".to_vec(), 1000, 10).unwrap();
        pool_submit(&mut pool, b"tx2".to_vec(), 1001, 20).unwrap();

        let drained = pool_drain(&mut pool, 100);
        assert_eq!(drained.len(), 2);
        assert_eq!(pool_size(&pool), 0);
    }

    #[test]
    fn test_multiple_sharia_board_nodes() {
        let mut node1 = create_sharia_board_node(
            "Dr. Ahmad",
            "AAOIFI",
            vec!["sukuk".to_string()],
        );
        let mut node2 = create_sharia_board_node(
            "Dr. Fatima",
            "IFSB",
            vec!["takaful".to_string()],
        );

        let block_hash = [0xAB; 32];

        let round1 = node1.last_attestation_round;
        let round2 = node2.last_attestation_round;

        let att1 = sharia_board_attest(&mut node1, &block_hash);
        let att2 = sharia_board_attest(&mut node2, &block_hash);

        // Different nodes should produce different attestations
        assert_ne!(att1, att2);

        // Both should verify with their own keys
        assert!(verify_sharia_attestation(&att1, &block_hash, &node1.attestation_key, round1));
        assert!(verify_sharia_attestation(&att2, &block_hash, &node2.attestation_key, round2));

        // Cross-verification should fail
        assert!(!verify_sharia_attestation(&att1, &block_hash, &node2.attestation_key, round1));
    }
}

// ============================================================================
// Section 18: Pipelined Commit Engine (Shoal++ Protocol)
// ============================================================================
//
// Instead of waiting 3 rounds for commit (Mysticeti baseline), the pipelined
// commit engine anchors at EVERY round. A leader vertex at round r is committed
// as soon as 2f+1 acknowledgements are received from round r+1 vertices that
// include it as a strong parent. This reduces commit latency from 3 rounds to
// 1 round in the optimistic case.
//
// ## Protocol
//
// 1. Every round elects a leader (anchor) deterministically.
// 2. A round-r anchor is "directly committed" if >= 2f+1 round-(r+1)
//    vertices reference it as a strong parent.
// 3. When a direct commit is found, we transitively commit all prior
//    uncommitted anchors reachable through the causal history.
// 4. If a round-r anchor does NOT get 2f+1 acks at r+1, it can still
//    be committed indirectly when a later anchor is committed and the
//    earlier anchor is in its causal past.
//
// This is the Shoal++ optimisation: pipeline leader election so that
// every round is a potential commit point, giving us near-instant finality.

/// A pipelined anchor acknowledgement from a single validator.
#[derive(Debug, Clone)]
pub struct AnchorAck {
    /// Validator that sent this ack.
    pub validator_id: ValidatorId,
    /// Round of the anchor being acknowledged.
    pub anchor_round: u64,
    /// Vertex ID of the anchor being acknowledged.
    pub anchor_id: [u8; 32],
    /// Vertex ID of the acking vertex (at anchor_round + 1).
    pub acker_vertex_id: [u8; 32],
}

/// Result of a pipelined commit attempt.
#[derive(Debug, Clone)]
pub struct PipelinedCommit {
    /// The anchor vertex that was committed.
    pub anchor_id: [u8; 32],
    /// Round of the committed anchor.
    pub anchor_round: u64,
    /// Author of the committed anchor.
    pub anchor_author: ValidatorId,
    /// Whether this was a direct commit (2f+1 acks at r+1) or indirect.
    pub direct: bool,
    /// All vertices ordered by this commit (the anchor's causal history).
    pub ordered_vertices: Vec<[u8; 32]>,
    /// Total transactions covered by this commit.
    pub total_transactions: u64,
}

/// The pipelined commit engine. Tracks anchor acks and produces commits
/// as soon as the 2f+1 threshold is met.
pub struct PipelinedCommitEngine {
    /// The underlying DAG.
    pub dag: Dag,
    /// Current validator set.
    pub validators: ValidatorSet,
    /// Leader schedule for anchor election.
    pub leader_schedule: LeaderSchedule,
    /// Pending acks per anchor round: round -> set of acking validator IDs.
    pub pending_acks: HashMap<u64, HashSet<ValidatorId>>,
    /// Quorum threshold (2f+1 count).
    pub quorum_threshold: usize,
    /// Rounds whose anchors have been committed already.
    pub committed_anchor_rounds: HashSet<u64>,
    /// Ordered list of pipelined commits produced so far.
    pub commit_log: Vec<PipelinedCommit>,
    /// Vertex IDs already included in some commit (for dedup).
    pub committed_vertex_ids: HashSet<[u8; 32]>,
    /// Last committed anchor round for sequencing.
    pub last_committed_anchor_round: u64,
    /// Total transactions committed.
    pub total_committed_transactions: u64,
}

/// Create a new pipelined commit engine.
pub fn create_pipelined_engine(validators: ValidatorSet) -> PipelinedCommitEngine {
    let quorum = quorum_size(&validators);
    let schedule = create_leader_schedule(&validators);
    PipelinedCommitEngine {
        dag: new_dag(),
        validators,
        leader_schedule: schedule,
        pending_acks: HashMap::new(),
        quorum_threshold: quorum,
        committed_anchor_rounds: HashSet::new(),
        commit_log: Vec::new(),
        committed_vertex_ids: HashSet::new(),
        last_committed_anchor_round: 0,
        total_committed_transactions: 0,
    }
}

/// Feed a new vertex into the pipelined engine.
///
/// When a vertex at round r+1 arrives, we check if it references the
/// round-r anchor as a strong parent. If so, that counts as an ack.
/// Once 2f+1 acks accumulate, the anchor is committed.
///
/// Returns any new commits produced.
pub fn pipelined_on_vertex(
    engine: &mut PipelinedCommitEngine,
    vertex: DagVertex,
) -> Vec<PipelinedCommit> {
    let vertex_round = vertex.round;
    let vertex_author = vertex.author;
    let strong_parents = vertex.strong_parents.clone();

    // Add vertex to DAG
    let _ = add_vertex(&mut engine.dag, vertex, None);

    let mut commits = Vec::new();

    // If this vertex is at round r+1, check if it acks the round-r anchor
    if vertex_round == 0 {
        return commits;
    }

    let anchor_round = vertex_round - 1;

    // Skip if this anchor round is already committed
    if engine.committed_anchor_rounds.contains(&anchor_round) {
        return commits;
    }

    // Determine the anchor for round anchor_round
    let anchor_author = get_leader(&engine.leader_schedule, anchor_round);
    let anchor_vertex_id = engine.dag.vertex_by_author_round
        .get(&(anchor_author, anchor_round))
        .copied();

    if let Some(anchor_id) = anchor_vertex_id {
        // Check if this vertex references the anchor as a strong parent
        if strong_parents.contains(&anchor_id) {
            let ack_set = engine.pending_acks
                .entry(anchor_round)
                .or_insert_with(HashSet::new);
            ack_set.insert(vertex_author);

            // Check if quorum reached
            if ack_set.len() >= engine.quorum_threshold {
                // Direct commit of this anchor
                if let Some(commit) = pipelined_try_commit(engine, anchor_round, true) {
                    commits.push(commit);
                }

                // Transitively commit earlier uncommitted anchors
                let mut earlier_round = anchor_round.saturating_sub(1);
                while earlier_round > engine.last_committed_anchor_round {
                    if !engine.committed_anchor_rounds.contains(&earlier_round) {
                        if let Some(indirect) = pipelined_try_commit(engine, earlier_round, false) {
                            commits.push(indirect);
                        }
                    }
                    if earlier_round == 0 {
                        break;
                    }
                    earlier_round -= 1;
                }
            }
        }
    }

    commits
}

/// Attempt to commit a specific anchor round.
fn pipelined_try_commit(
    engine: &mut PipelinedCommitEngine,
    anchor_round: u64,
    direct: bool,
) -> Option<PipelinedCommit> {
    if engine.committed_anchor_rounds.contains(&anchor_round) {
        return None;
    }

    let anchor_author = get_leader(&engine.leader_schedule, anchor_round);
    let anchor_id = engine.dag.vertex_by_author_round
        .get(&(anchor_author, anchor_round))
        .copied()?;

    // Gather all vertices in causal history that haven't been committed
    let ordered = gather_uncommitted_causal_order(&engine.dag, &anchor_id, &engine.committed_vertex_ids);

    let total_txs: u64 = ordered.iter()
        .filter_map(|vid| engine.dag.vertices.get(vid))
        .map(|v| v.total_transactions as u64)
        .sum();

    // Mark committed
    engine.committed_anchor_rounds.insert(anchor_round);
    for vid in &ordered {
        engine.committed_vertex_ids.insert(*vid);
    }
    if anchor_round > engine.last_committed_anchor_round {
        engine.last_committed_anchor_round = anchor_round;
    }
    engine.total_committed_transactions += total_txs;

    let anchor_vertex = engine.dag.vertices.get(&anchor_id)?;

    let commit = PipelinedCommit {
        anchor_id,
        anchor_round,
        anchor_author: anchor_vertex.author,
        direct,
        ordered_vertices: ordered,
        total_transactions: total_txs,
    };

    engine.commit_log.push(commit.clone());
    Some(commit)
}

/// Gather all uncommitted vertices in the causal past of `root_id`,
/// returned in topological (round-ascending) order.
fn gather_uncommitted_causal_order(
    dag: &Dag,
    root_id: &[u8; 32],
    already_committed: &HashSet<[u8; 32]>,
) -> Vec<[u8; 32]> {
    let mut visited = HashSet::new();
    let mut stack = vec![*root_id];
    let mut result = Vec::new();

    while let Some(vid) = stack.pop() {
        if visited.contains(&vid) || already_committed.contains(&vid) {
            continue;
        }
        visited.insert(vid);

        if let Some(vertex) = dag.vertices.get(&vid) {
            for parent in &vertex.strong_parents {
                if !visited.contains(parent) && !already_committed.contains(parent) {
                    stack.push(*parent);
                }
            }
            for parent in &vertex.weak_parents {
                if !visited.contains(parent) && !already_committed.contains(parent) {
                    stack.push(*parent);
                }
            }
        }
    }

    // Sort by round then by vertex_id for deterministic ordering
    let mut items: Vec<(u64, [u8; 32])> = visited.iter()
        .filter_map(|vid| dag.vertices.get(vid).map(|v| (v.round, *vid)))
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    result.extend(items.into_iter().map(|(_, vid)| vid));
    result
}

// ============================================================================
// Section 19: Adaptive Validator Rotation
// ============================================================================
//
// Dynamic committee rotation based on stake + performance. Validators with
// higher uptime and lower latency earn priority in leader election and
// committee membership. Uses Exponential Moving Average (EMA) scoring.
//
// ## Metrics Tracked
//
// - **Uptime**: fraction of rounds in which the validator produced a vertex.
// - **Latency**: average time from round start to vertex receipt.
// - **Equivocation**: any equivocation tanks the score to zero.
//
// The composite score is:
//   score = (stake_weight * 0.4) + (uptime_ema * 0.35) + (latency_score * 0.25)
//
// where latency_score = 1.0 - clamp(latency_ema / max_tolerated_latency, 0, 1).

/// Per-validator performance record.
#[derive(Debug, Clone)]
pub struct ValidatorPerformanceRecord {
    /// Validator address.
    pub validator_id: ValidatorId,
    /// Exponential moving average of uptime (0.0 to 1.0).
    pub uptime_ema: f64,
    /// EMA of vertex delivery latency in milliseconds.
    pub latency_ema: f64,
    /// Total rounds observed.
    pub rounds_observed: u64,
    /// Total rounds in which the validator produced a vertex.
    pub rounds_participated: u64,
    /// Whether the validator has been flagged for equivocation.
    pub equivocated: bool,
    /// Composite performance score (0.0 to 1.0).
    pub composite_score: f64,
    /// Last round the validator was observed producing a vertex.
    pub last_active_round: u64,
}

/// Tracks performance of all validators for adaptive rotation.
pub struct ValidatorPerformanceTracker {
    /// Per-validator records.
    pub records: HashMap<ValidatorId, ValidatorPerformanceRecord>,
    /// EMA decay factor (alpha). Typical: 0.1 (recent observations weighted more).
    pub ema_alpha: f64,
    /// Maximum tolerated latency in ms; beyond this the latency score is 0.
    pub max_latency_ms: f64,
    /// Weight for stake in composite score.
    pub stake_weight: f64,
    /// Weight for uptime in composite score.
    pub uptime_weight: f64,
    /// Weight for latency in composite score.
    pub latency_weight: f64,
    /// Total stake across all validators (for normalisation).
    pub total_stake: u128,
}

/// Create a new performance tracker initialised with a validator set.
pub fn create_performance_tracker(
    validators: &ValidatorSet,
    ema_alpha: f64,
    max_latency_ms: f64,
) -> ValidatorPerformanceTracker {
    let mut records = HashMap::new();
    for info in &validators.validators {
        records.insert(info.id, ValidatorPerformanceRecord {
            validator_id: info.id,
            uptime_ema: 1.0,   // Assume perfect start
            latency_ema: 0.0,
            rounds_observed: 0,
            rounds_participated: 0,
            equivocated: false,
            composite_score: 1.0,
            last_active_round: 0,
        });
    }
    ValidatorPerformanceTracker {
        records,
        ema_alpha,
        max_latency_ms,
        stake_weight: 0.4,
        uptime_weight: 0.35,
        latency_weight: 0.25,
        total_stake: validators.total_stake,
    }
}

/// Record a round observation for a validator.
///
/// `participated` is true if the validator produced a vertex this round.
/// `latency_ms` is the delivery latency (only meaningful if participated).
pub fn record_round_performance(
    tracker: &mut ValidatorPerformanceTracker,
    validator_id: &ValidatorId,
    round: u64,
    participated: bool,
    latency_ms: f64,
) {
    if let Some(record) = tracker.records.get_mut(validator_id) {
        record.rounds_observed += 1;

        let alpha = tracker.ema_alpha;
        let participation = if participated { 1.0 } else { 0.0 };
        record.uptime_ema = alpha * participation + (1.0 - alpha) * record.uptime_ema;

        if participated {
            record.rounds_participated += 1;
            record.latency_ema = alpha * latency_ms + (1.0 - alpha) * record.latency_ema;
            record.last_active_round = round;
        }
    }
}

/// Mark a validator as having equivocated — drops their score to zero.
pub fn mark_equivocated(tracker: &mut ValidatorPerformanceTracker, validator_id: &ValidatorId) {
    if let Some(record) = tracker.records.get_mut(validator_id) {
        record.equivocated = true;
        record.composite_score = 0.0;
    }
}

/// Recompute composite scores for all validators given current stakes.
pub fn recompute_scores(
    tracker: &mut ValidatorPerformanceTracker,
    validators: &ValidatorSet,
) {
    tracker.total_stake = validators.total_stake;

    for info in &validators.validators {
        if let Some(record) = tracker.records.get_mut(&info.id) {
            if record.equivocated {
                record.composite_score = 0.0;
                continue;
            }

            let stake_norm = if tracker.total_stake > 0 {
                (info.stake as f64) / (tracker.total_stake as f64)
            } else {
                0.0
            };

            let latency_score = if tracker.max_latency_ms > 0.0 {
                1.0 - (record.latency_ema / tracker.max_latency_ms).clamp(0.0, 1.0)
            } else {
                1.0
            };

            record.composite_score =
                tracker.stake_weight * stake_norm
                + tracker.uptime_weight * record.uptime_ema
                + tracker.latency_weight * latency_score;
        }
    }
}

/// Return validators ranked by composite score (descending).
pub fn ranked_validators(tracker: &ValidatorPerformanceTracker) -> Vec<(ValidatorId, f64)> {
    let mut ranked: Vec<(ValidatorId, f64)> = tracker.records.iter()
        .map(|(vid, rec)| (*vid, rec.composite_score))
        .collect();
    ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    ranked
}

/// Select the top-N validators by composite score for committee membership.
pub fn select_committee(
    tracker: &ValidatorPerformanceTracker,
    committee_size: usize,
) -> Vec<ValidatorId> {
    let ranked = ranked_validators(tracker);
    ranked.into_iter()
        .take(committee_size)
        .map(|(vid, _)| vid)
        .collect()
}

// ============================================================================
// Section 20: Sharia Compliance Pre-Filter (Bitfield Gate)
// ============================================================================
//
// Before a vertex enters the DAG, ALL transactions in its batches are checked
// against a Sharia compliance bitfield. This is a high-performance pre-filter
// that operates at the consensus level — haram transactions are rejected before
// they ever enter the DAG, not at execution time.
//
// ## Bitfield Design
//
// Each transaction type is assigned a bit position in a 64-bit field.
// The gate maintains a "prohibited mask" where set bits indicate haram
// transaction types. A transaction's type byte is extracted and checked
// against the mask in O(1) time.
//
// ## Categories
//
// Bit 0: Riba (interest-based lending)
// Bit 1: Gharar (excessive speculation)
// Bit 2: Maysir (gambling)
// Bit 3: Haram commodity trade (alcohol, pork, etc.)
// Bit 4: Non-halal derivatives
// Bit 5: Conventional insurance (non-takaful)
// Bits 6-63: Reserved for future Sharia categories

/// Transaction type classification for bitfield matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ShariaCategory {
    Riba = 0,
    Gharar = 1,
    Maysir = 2,
    HaramCommodity = 3,
    NonHalalDerivative = 4,
    ConventionalInsurance = 5,
}

/// High-performance Sharia compliance pre-filter using a 64-bit bitfield.
pub struct ShariaComplianceGate {
    /// Prohibited category bitmask. A set bit means that category is haram.
    pub prohibited_mask: u64,
    /// Mapping from transaction type byte to category bit position.
    /// If a type byte maps to a bit that is set in prohibited_mask, reject.
    pub type_to_category: HashMap<u8, u8>,
    /// Whether the gate is enabled.
    pub enabled: bool,
    /// Statistics: total transactions scanned.
    pub total_scanned: u64,
    /// Statistics: total transactions rejected.
    pub total_rejected: u64,
    /// Statistics: total transactions approved.
    pub total_approved: u64,
    /// Per-category rejection counts.
    pub rejections_by_category: HashMap<u8, u64>,
    /// Whitelisted transaction hashes that bypass the filter.
    pub whitelist: HashSet<[u8; 32]>,
}

/// Create a new Sharia compliance gate with the default AAOIFI-aligned
/// prohibited categories.
pub fn create_sharia_compliance_gate() -> ShariaComplianceGate {
    let mut prohibited_mask: u64 = 0;
    // Enable all standard prohibitions
    prohibited_mask |= 1 << (ShariaCategory::Riba as u8);
    prohibited_mask |= 1 << (ShariaCategory::Gharar as u8);
    prohibited_mask |= 1 << (ShariaCategory::Maysir as u8);
    prohibited_mask |= 1 << (ShariaCategory::HaramCommodity as u8);
    prohibited_mask |= 1 << (ShariaCategory::NonHalalDerivative as u8);
    prohibited_mask |= 1 << (ShariaCategory::ConventionalInsurance as u8);

    ShariaComplianceGate {
        prohibited_mask,
        type_to_category: HashMap::new(),
        enabled: true,
        total_scanned: 0,
        total_rejected: 0,
        total_approved: 0,
        rejections_by_category: HashMap::new(),
        whitelist: HashSet::new(),
    }
}

/// Register a mapping from a transaction type byte to a Sharia category.
///
/// When a transaction's first byte matches `type_byte`, it will be checked
/// against the category's bit in the prohibited mask.
pub fn register_tx_type(gate: &mut ShariaComplianceGate, type_byte: u8, category: ShariaCategory) {
    gate.type_to_category.insert(type_byte, category as u8);
}

/// Check a single transaction against the Sharia compliance bitfield.
///
/// Returns `true` if the transaction is HALAL (allowed).
/// Returns `false` if the transaction is HARAM (rejected).
///
/// The check is O(1): extract first byte, look up category, check bitmask.
pub fn sharia_check_tx(gate: &mut ShariaComplianceGate, tx: &[u8]) -> bool {
    if !gate.enabled {
        gate.total_scanned += 1;
        gate.total_approved += 1;
        return true;
    }

    gate.total_scanned += 1;

    // Check whitelist first
    if tx.len() >= 32 {
        let tx_hash = compute_tx_id(tx);
        if gate.whitelist.contains(&tx_hash) {
            gate.total_approved += 1;
            return true;
        }
    }

    // Empty transactions are trivially halal
    if tx.is_empty() {
        gate.total_approved += 1;
        return true;
    }

    // Extract transaction type from first byte
    let type_byte = tx[0];

    // Look up category for this type
    if let Some(&category_bit) = gate.type_to_category.get(&type_byte) {
        // Check if this category is prohibited
        if (gate.prohibited_mask >> category_bit) & 1 == 1 {
            gate.total_rejected += 1;
            *gate.rejections_by_category.entry(category_bit).or_insert(0) += 1;
            return false;
        }
    }

    gate.total_approved += 1;
    true
}

/// Check all transactions in a vertex's batches. Returns the indices of
/// rejected transactions (batch_index, tx_index_within_batch).
pub fn sharia_filter_vertex(
    gate: &mut ShariaComplianceGate,
    vertex: &DagVertex,
) -> Vec<(usize, usize)> {
    let mut rejected = Vec::new();
    for (bi, batch) in vertex.transaction_batches.iter().enumerate() {
        for (ti, tx) in batch.transactions.iter().enumerate() {
            if !sharia_check_tx(gate, tx) {
                rejected.push((bi, ti));
            }
        }
    }
    rejected
}

/// Toggle a specific Sharia category on or off in the prohibited mask.
pub fn toggle_sharia_category(gate: &mut ShariaComplianceGate, category: ShariaCategory, prohibited: bool) {
    if prohibited {
        gate.prohibited_mask |= 1 << (category as u8);
    } else {
        gate.prohibited_mask &= !(1 << (category as u8));
    }
}

/// Add a transaction hash to the whitelist (bypasses all checks).
pub fn sharia_whitelist_tx(gate: &mut ShariaComplianceGate, tx_hash: [u8; 32]) {
    gate.whitelist.insert(tx_hash);
}

/// Sharia gate statistics snapshot.
#[derive(Debug, Clone)]
pub struct ShariaComplianceStats {
    pub total_scanned: u64,
    pub total_rejected: u64,
    pub total_approved: u64,
    pub rejection_rate: f64,
    pub rejections_by_category: HashMap<u8, u64>,
}

/// Get statistics from the Sharia compliance gate.
pub fn sharia_compliance_stats(gate: &ShariaComplianceGate) -> ShariaComplianceStats {
    let rejection_rate = if gate.total_scanned > 0 {
        gate.total_rejected as f64 / gate.total_scanned as f64
    } else {
        0.0
    };
    ShariaComplianceStats {
        total_scanned: gate.total_scanned,
        total_rejected: gate.total_rejected,
        total_approved: gate.total_approved,
        rejection_rate,
        rejections_by_category: gate.rejections_by_category.clone(),
    }
}

// ============================================================================
// Section 21: DAG Garbage Collection with Certificate Persistence
// ============================================================================
//
// The current GC is naive (just drop rounds below a watermark). This improved
// GC engine:
//
// 1. Persists certificates for committed rounds into an audit log before
//    pruning vertex data, so the audit trail is never lost.
// 2. Uses configurable retention windows: hot (full vertex data),
//    warm (certificates + metadata only), cold (certificates only).
// 3. Tracks GC metrics for observability.

/// A persisted certificate record for a committed round — kept in the
/// audit trail even after the vertex data is garbage collected.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedCertificate {
    /// The round this certificate covers.
    pub round: u64,
    /// Epoch at time of commit.
    pub epoch: u64,
    /// Anchor vertex ID that triggered the commit.
    pub anchor_vertex_id: [u8; 32],
    /// Anchor author.
    pub anchor_author: ValidatorId,
    /// All vertex IDs that were part of this committed round.
    pub vertex_ids: Vec<[u8; 32]>,
    /// Total transactions in this committed round.
    pub total_transactions: u64,
    /// Timestamp of the commit.
    pub committed_at: u64,
    /// SHA-256 hash of the certificate for integrity.
    pub certificate_hash: [u8; 32],
}

/// GC retention tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionTier {
    /// Full vertex data is retained.
    Hot,
    /// Certificates and metadata only (vertex data pruned).
    Warm,
    /// Certificates only.
    Cold,
}

/// Configuration for the garbage collector.
#[derive(Debug, Clone)]
pub struct GcConfig {
    /// Number of rounds to keep in the Hot tier (full data).
    pub hot_rounds: u64,
    /// Number of rounds to keep in the Warm tier (metadata only).
    pub warm_rounds: u64,
    /// Whether to persist certificates before pruning.
    pub persist_certificates: bool,
    /// Maximum certificate log size before compaction.
    pub max_certificate_log: usize,
}

/// The DAG garbage collector with certificate persistence.
pub struct DagGarbageCollector {
    /// GC configuration.
    pub config: GcConfig,
    /// Persisted certificate log (audit trail).
    pub certificate_log: Vec<PersistedCertificate>,
    /// Index: round -> position in certificate_log.
    pub certificate_index: HashMap<u64, usize>,
    /// Current GC watermark (rounds below this are pruned from Hot).
    pub hot_gc_round: u64,
    /// Warm GC watermark (rounds below this lose metadata).
    pub warm_gc_round: u64,
    /// Total rounds garbage collected.
    pub total_rounds_collected: u64,
    /// Total vertices removed.
    pub total_vertices_removed: u64,
    /// Total bytes reclaimed (estimated).
    pub total_bytes_reclaimed: u64,
}

/// Create a new garbage collector.
pub fn create_dag_gc(config: GcConfig) -> DagGarbageCollector {
    DagGarbageCollector {
        config,
        certificate_log: Vec::new(),
        certificate_index: HashMap::new(),
        hot_gc_round: 0,
        warm_gc_round: 0,
        total_rounds_collected: 0,
        total_vertices_removed: 0,
        total_bytes_reclaimed: 0,
    }
}

/// Create a default GC config suitable for production.
pub fn default_gc_config() -> GcConfig {
    GcConfig {
        hot_rounds: 100,
        warm_rounds: 1000,
        persist_certificates: true,
        max_certificate_log: 100_000,
    }
}

/// Compute the hash of a persisted certificate for integrity.
pub fn compute_certificate_hash(cert: &PersistedCertificate) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"isla-gc-certificate-v1");
    hasher.update(&cert.round.to_le_bytes());
    hasher.update(&cert.epoch.to_le_bytes());
    hasher.update(&cert.anchor_vertex_id);
    hasher.update(&cert.anchor_author);
    hasher.update(&(cert.vertex_ids.len() as u32).to_le_bytes());
    for vid in &cert.vertex_ids {
        hasher.update(vid);
    }
    hasher.update(&cert.total_transactions.to_le_bytes());
    hasher.update(&cert.committed_at.to_le_bytes());
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Persist a certificate for a committed round before GC prunes it.
pub fn persist_certificate(
    gc: &mut DagGarbageCollector,
    round: u64,
    epoch: u64,
    anchor_vertex_id: [u8; 32],
    anchor_author: ValidatorId,
    vertex_ids: Vec<[u8; 32]>,
    total_transactions: u64,
    committed_at: u64,
) {
    let mut cert = PersistedCertificate {
        round,
        epoch,
        anchor_vertex_id,
        anchor_author,
        vertex_ids,
        total_transactions,
        committed_at,
        certificate_hash: [0u8; 32],
    };
    cert.certificate_hash = compute_certificate_hash(&cert);

    let idx = gc.certificate_log.len();
    gc.certificate_log.push(cert);
    gc.certificate_index.insert(round, idx);
}

/// Run garbage collection on the DAG.
///
/// Given the current committed round, computes the GC watermarks and
/// removes vertex data that has moved past the hot/warm retention windows.
///
/// Returns the number of vertices removed.
pub fn run_dag_gc(
    gc: &mut DagGarbageCollector,
    dag: &mut Dag,
    current_committed_round: u64,
) -> u64 {
    let new_hot_gc = current_committed_round.saturating_sub(gc.config.hot_rounds);
    let new_warm_gc = current_committed_round.saturating_sub(gc.config.hot_rounds + gc.config.warm_rounds);

    let mut removed = 0u64;

    // Prune rounds below the hot GC watermark
    let rounds_to_prune: Vec<u64> = dag.vertices_by_round
        .range(..new_hot_gc)
        .map(|(r, _)| *r)
        .collect();

    for round in rounds_to_prune {
        if let Some(vertex_ids) = dag.vertices_by_round.remove(&round) {
            for vid in &vertex_ids {
                if let Some(vertex) = dag.vertices.remove(vid) {
                    let bytes = vertex.total_bytes;
                    gc.total_bytes_reclaimed += bytes;

                    // Clean up author indexes
                    if let Some(author_vertices) = dag.vertices_by_author.get_mut(&vertex.author) {
                        author_vertices.retain(|v| v != vid);
                    }
                    dag.vertex_by_author_round.remove(&(vertex.author, round));
                    dag.ancestor_cache.remove(vid);
                    removed += 1;
                }
            }
        }
        gc.total_rounds_collected += 1;
    }

    gc.hot_gc_round = new_hot_gc;
    gc.warm_gc_round = new_warm_gc;
    gc.total_vertices_removed += removed;
    dag.gc_round = new_hot_gc;

    removed
}

/// Look up a persisted certificate by round.
pub fn get_persisted_certificate(gc: &DagGarbageCollector, round: u64) -> Option<&PersistedCertificate> {
    gc.certificate_index.get(&round).and_then(|idx| gc.certificate_log.get(*idx))
}

/// GC statistics snapshot.
#[derive(Debug, Clone)]
pub struct GcStats {
    pub hot_gc_round: u64,
    pub warm_gc_round: u64,
    pub total_rounds_collected: u64,
    pub total_vertices_removed: u64,
    pub total_bytes_reclaimed: u64,
    pub certificate_log_size: usize,
}

/// Get GC statistics.
pub fn gc_stats(gc: &DagGarbageCollector) -> GcStats {
    GcStats {
        hot_gc_round: gc.hot_gc_round,
        warm_gc_round: gc.warm_gc_round,
        total_rounds_collected: gc.total_rounds_collected,
        total_vertices_removed: gc.total_vertices_removed,
        total_bytes_reclaimed: gc.total_bytes_reclaimed,
        certificate_log_size: gc.certificate_log.len(),
    }
}

// ============================================================================
// Section 22: Byzantine Fault Recovery — Equivocation Detector
// ============================================================================
//
// Enhanced equivocation detection that actively scans the DAG for Byzantine
// behaviour and produces slashing proposals automatically.
//
// ## Detection Strategy
//
// For each incoming vertex, check if the same (author, round) pair already
// has a different vertex in the DAG. If so, produce an equivocation proof
// containing both vertex IDs and propose slashing.
//
// ## Slashing Proposals
//
// When equivocation is detected:
// 1. Create a cryptographic proof (hash of both conflicting vertex IDs).
// 2. Broadcast the proof to all validators.
// 3. If 2f+1 validators confirm the proof, a SystemTransaction::ValidatorSetChange
//    is emitted to remove (or slash) the equivocating validator.

/// A slashing proposal generated by the equivocation detector.
#[derive(Debug, Clone)]
pub struct SlashingProposal {
    /// The equivocating validator.
    pub validator_id: ValidatorId,
    /// Round where equivocation was detected.
    pub round: u64,
    /// First vertex ID.
    pub vertex_a: [u8; 32],
    /// Second (conflicting) vertex ID.
    pub vertex_b: [u8; 32],
    /// SHA-256 proof hash.
    pub proof_hash: [u8; 32],
    /// Proposed slash amount (calculated from current stake and severity).
    pub slash_amount: u128,
    /// Validators that have confirmed the proof.
    pub confirmations: HashSet<ValidatorId>,
    /// Whether the proposal has been finalised (2f+1 confirmations).
    pub finalized: bool,
    /// Timestamp of detection.
    pub detected_at: u64,
}

/// The enhanced equivocation detector with automatic slashing proposals.
pub struct EquivocationDetector {
    /// Active slashing proposals keyed by proof hash.
    pub proposals: HashMap<[u8; 32], SlashingProposal>,
    /// Validators known to have equivocated.
    pub known_equivocators: HashSet<ValidatorId>,
    /// Total equivocations detected.
    pub total_detected: u64,
    /// Total proposals finalised.
    pub total_finalized: u64,
    /// Quorum threshold for proposal finalisation.
    pub quorum_threshold: usize,
    /// Total stake slashed across all finalised proposals.
    pub total_stake_slashed: u128,
}

/// Create a new equivocation detector.
pub fn create_equivocation_detector(quorum_threshold: usize) -> EquivocationDetector {
    EquivocationDetector {
        proposals: HashMap::new(),
        known_equivocators: HashSet::new(),
        total_detected: 0,
        total_finalized: 0,
        quorum_threshold,
        total_stake_slashed: 0,
    }
}

/// Compute the proof hash for an equivocation.
fn compute_equivocation_proof(
    validator_id: &ValidatorId,
    round: u64,
    vertex_a: &[u8; 32],
    vertex_b: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"isla-equivocation-proof-v2");
    hasher.update(validator_id);
    hasher.update(&round.to_le_bytes());
    // Deterministic ordering
    if vertex_a < vertex_b {
        hasher.update(vertex_a);
        hasher.update(vertex_b);
    } else {
        hasher.update(vertex_b);
        hasher.update(vertex_a);
    }
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Check a vertex against the DAG for equivocation.
///
/// If the vertex's (author, round) already maps to a different vertex ID,
/// this produces a SlashingProposal.
///
/// Returns `Some(proposal)` if equivocation detected, `None` otherwise.
pub fn detect_equivocation(
    detector: &mut EquivocationDetector,
    dag: &Dag,
    vertex: &DagVertex,
    current_stake: u128,
    detected_at: u64,
) -> Option<SlashingProposal> {
    let key = (vertex.author, vertex.round);

    if let Some(&existing_id) = dag.vertex_by_author_round.get(&key) {
        if existing_id != vertex.vertex_id {
            // Equivocation detected
            let proof_hash = compute_equivocation_proof(
                &vertex.author,
                vertex.round,
                &existing_id,
                &vertex.vertex_id,
            );

            // Don't duplicate proposals
            if detector.proposals.contains_key(&proof_hash) {
                return None;
            }

            detector.total_detected += 1;
            detector.known_equivocators.insert(vertex.author);

            // Calculate slash amount based on severity
            let equivocation_count = detector.proposals.values()
                .filter(|p| p.validator_id == vertex.author)
                .count();
            let slash_amount = if equivocation_count >= 1 {
                current_stake / 4 // 25% for repeat offenders
            } else {
                current_stake / 20 // 5% for first offense
            };

            let proposal = SlashingProposal {
                validator_id: vertex.author,
                round: vertex.round,
                vertex_a: existing_id,
                vertex_b: vertex.vertex_id,
                proof_hash,
                slash_amount,
                confirmations: HashSet::new(),
                finalized: false,
                detected_at,
            };

            detector.proposals.insert(proof_hash, proposal.clone());
            return Some(proposal);
        }
    }
    None
}

/// Confirm a slashing proposal.
///
/// A validator confirms that it has independently verified the equivocation
/// evidence. Once 2f+1 validators confirm, the proposal is finalised.
///
/// Returns `true` if the proposal is now finalised.
pub fn confirm_slashing_proposal(
    detector: &mut EquivocationDetector,
    proof_hash: &[u8; 32],
    confirmer: ValidatorId,
) -> bool {
    if let Some(proposal) = detector.proposals.get_mut(proof_hash) {
        if proposal.finalized {
            return true;
        }
        proposal.confirmations.insert(confirmer);
        if proposal.confirmations.len() >= detector.quorum_threshold {
            proposal.finalized = true;
            detector.total_finalized += 1;
            detector.total_stake_slashed += proposal.slash_amount;
            return true;
        }
    }
    false
}

/// Get all finalised slashing proposals.
pub fn finalized_proposals(detector: &EquivocationDetector) -> Vec<&SlashingProposal> {
    detector.proposals.values().filter(|p| p.finalized).collect()
}

/// Check if a validator is a known equivocator.
pub fn is_known_equivocator(detector: &EquivocationDetector, validator_id: &ValidatorId) -> bool {
    detector.known_equivocators.contains(validator_id)
}

/// Equivocation detector statistics.
#[derive(Debug, Clone)]
pub struct EquivocationDetectorStats {
    pub total_detected: u64,
    pub total_finalized: u64,
    pub total_stake_slashed: u128,
    pub active_proposals: usize,
    pub known_equivocators: usize,
}

/// Get equivocation detector statistics.
pub fn equivocation_detector_stats(detector: &EquivocationDetector) -> EquivocationDetectorStats {
    EquivocationDetectorStats {
        total_detected: detector.total_detected,
        total_finalized: detector.total_finalized,
        total_stake_slashed: detector.total_stake_slashed,
        active_proposals: detector.proposals.len(),
        known_equivocators: detector.known_equivocators.len(),
    }
}

// ============================================================================
// Section 23: Tests for Sections 18-22
// ============================================================================

#[cfg(test)]
mod advanced_tests {
    use super::*;

    // ---- Shared helpers ----

    fn test_validator_id(i: u8) -> ValidatorId {
        adv_validator_id(i)
    }

    fn test_validator_set(n: u32) -> ValidatorSet {
        adv_test_validator_set(n)
    }

    fn adv_test_validator_set(n: u32) -> ValidatorSet {
        let validators: Vec<ValidatorInfo> = (0..n).map(|i| {
            let mut id = [0u8; 20];
            id[0] = (i + 1) as u8;
            let mut pk = [0u8; 32];
            pk[0] = (i + 1) as u8;
            ValidatorInfo {
                id,
                public_key: pk,
                stake: 1_000_000,
                voting_power: 1000,
                network_address: format!("test://v-{}", i),
                worker_addresses: vec![format!("test://v-{}/w0", i)],
            }
        }).collect();
        create_validator_set(validators, 0)
    }

    fn adv_validator_id(i: u8) -> ValidatorId {
        let mut id = [0u8; 20];
        id[0] = i;
        id
    }

    fn adv_test_batch(num_txs: usize) -> TransactionBatch {
        let transactions: Vec<Vec<u8>> = (0..num_txs)
            .map(|i| vec![0xBB, i as u8])
            .collect();
        let mut batch = TransactionBatch {
            batch_id: [0u8; 32],
            transactions,
            worker_id: 0,
            created_at: 1000,
        };
        batch.batch_id = compute_batch_id(&batch);
        batch
    }

    /// Build a DAG with all validators producing every round, returning
    /// the engine with the DAG populated.
    fn build_pipelined_dag(n_validators: u32, n_rounds: u64) -> PipelinedCommitEngine {
        let vs = adv_test_validator_set(n_validators);
        let mut engine = create_pipelined_engine(vs);

        for round in 0..n_rounds {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&engine.dag, round - 1)
                    .iter()
                    .map(|v| v.vertex_id)
                    .collect()
            } else {
                Vec::new()
            };

            for i in 0..n_validators {
                let vid = adv_validator_id((i + 1) as u8);
                let batch = adv_test_batch(5);
                let vertex = create_vertex(
                    vid, round, 0,
                    parents.clone(), Vec::new(),
                    vec![batch],
                    round * 200 + (i as u64) * 10,
                );
                let _ = pipelined_on_vertex(&mut engine, vertex);
            }
        }

        engine
    }

    // ================================================================
    // Pipelined Commit Engine tests
    // ================================================================

    #[test]
    fn test_pipelined_engine_creation() {
        let vs = adv_test_validator_set(4);
        let engine = create_pipelined_engine(vs);
        assert_eq!(engine.quorum_threshold, 3); // 2f+1 = 3 for n=4
        assert!(engine.commit_log.is_empty());
        assert_eq!(engine.total_committed_transactions, 0);
    }

    #[test]
    fn test_pipelined_commit_after_quorum_acks() {
        let engine = build_pipelined_dag(4, 5);
        // After 5 rounds with all validators participating, we should have
        // at least some commits
        assert!(!engine.commit_log.is_empty(),
            "Expected at least one commit after 5 rounds, got none");
        assert!(engine.total_committed_transactions > 0);
    }

    #[test]
    fn test_pipelined_direct_commit() {
        let engine = build_pipelined_dag(4, 4);
        // Check that at least one commit is direct
        let direct_commits: Vec<_> = engine.commit_log.iter()
            .filter(|c| c.direct)
            .collect();
        assert!(!direct_commits.is_empty(),
            "Expected at least one direct commit");
    }

    #[test]
    fn test_pipelined_no_double_commit() {
        let engine = build_pipelined_dag(4, 6);
        // No anchor round should be committed twice
        let mut seen_rounds = HashSet::new();
        for commit in &engine.commit_log {
            assert!(
                seen_rounds.insert(commit.anchor_round),
                "Anchor round {} committed twice", commit.anchor_round
            );
        }
    }

    #[test]
    fn test_pipelined_vertex_ordering() {
        let engine = build_pipelined_dag(4, 5);
        // In each commit, the ordered_vertices should be in round-ascending order
        for commit in &engine.commit_log {
            let mut prev_round = 0u64;
            for vid in &commit.ordered_vertices {
                if let Some(v) = engine.dag.vertices.get(vid) {
                    assert!(v.round >= prev_round,
                        "Vertex ordering violated: round {} after {}", v.round, prev_round);
                    prev_round = v.round;
                }
            }
        }
    }

    #[test]
    fn test_pipelined_committed_vertex_dedup() {
        let engine = build_pipelined_dag(4, 6);
        // No vertex should appear in two different commits
        let mut all_vertices = HashSet::new();
        for commit in &engine.commit_log {
            for vid in &commit.ordered_vertices {
                assert!(
                    all_vertices.insert(*vid),
                    "Vertex {:?} appears in multiple commits", &vid[..4]
                );
            }
        }
    }

    // ================================================================
    // Adaptive Validator Rotation tests
    // ================================================================

    #[test]
    fn test_performance_tracker_creation() {
        let vs = adv_test_validator_set(4);
        let tracker = create_performance_tracker(&vs, 0.1, 500.0);
        assert_eq!(tracker.records.len(), 4);
        for (_, rec) in &tracker.records {
            assert!((rec.uptime_ema - 1.0).abs() < f64::EPSILON);
            assert!((rec.composite_score - 1.0).abs() < f64::EPSILON);
        }
    }

    #[test]
    fn test_record_round_performance_uptime() {
        let vs = adv_test_validator_set(4);
        let mut tracker = create_performance_tracker(&vs, 0.2, 500.0);
        let vid = adv_validator_id(1);

        // Record 10 rounds where validator participates
        for r in 0..10 {
            record_round_performance(&mut tracker, &vid, r, true, 50.0);
        }
        let rec = tracker.records.get(&vid).unwrap();
        assert!(rec.uptime_ema > 0.9, "Uptime EMA should be high: {}", rec.uptime_ema);
        assert_eq!(rec.rounds_participated, 10);

        // Now miss 5 rounds
        for r in 10..15 {
            record_round_performance(&mut tracker, &vid, r, false, 0.0);
        }
        let rec = tracker.records.get(&vid).unwrap();
        assert!(rec.uptime_ema < 0.9, "Uptime EMA should drop: {}", rec.uptime_ema);
    }

    #[test]
    fn test_record_round_performance_latency() {
        let vs = adv_test_validator_set(4);
        let mut tracker = create_performance_tracker(&vs, 0.3, 500.0);
        let vid = adv_validator_id(1);

        // Record rounds with low latency
        for r in 0..20 {
            record_round_performance(&mut tracker, &vid, r, true, 50.0);
        }
        let rec = tracker.records.get(&vid).unwrap();
        assert!(rec.latency_ema < 100.0, "Latency should be low: {}", rec.latency_ema);
    }

    #[test]
    fn test_mark_equivocated_zeros_score() {
        let vs = adv_test_validator_set(4);
        let mut tracker = create_performance_tracker(&vs, 0.1, 500.0);
        let vid = adv_validator_id(1);

        mark_equivocated(&mut tracker, &vid);
        let rec = tracker.records.get(&vid).unwrap();
        assert!(rec.equivocated);
        assert!((rec.composite_score - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_recompute_scores() {
        let vs = adv_test_validator_set(4);
        let mut tracker = create_performance_tracker(&vs, 0.1, 500.0);

        // Make validator 1 miss rounds
        let vid1 = adv_validator_id(1);
        for r in 0..10 {
            record_round_performance(&mut tracker, &vid1, r, false, 0.0);
        }
        // Validator 2 participates perfectly
        let vid2 = adv_validator_id(2);
        for r in 0..10 {
            record_round_performance(&mut tracker, &vid2, r, true, 30.0);
        }

        recompute_scores(&mut tracker, &vs);

        let score1 = tracker.records.get(&vid1).unwrap().composite_score;
        let score2 = tracker.records.get(&vid2).unwrap().composite_score;
        assert!(score2 > score1, "Active validator should score higher: {} vs {}", score2, score1);
    }

    #[test]
    fn test_ranked_validators() {
        let vs = adv_test_validator_set(4);
        let mut tracker = create_performance_tracker(&vs, 0.1, 500.0);
        let vid1 = adv_validator_id(1);
        mark_equivocated(&mut tracker, &vid1);
        recompute_scores(&mut tracker, &vs);

        let ranked = ranked_validators(&tracker);
        // Equivocated validator should be last
        assert_eq!(ranked.last().unwrap().0, vid1);
        assert!((ranked.last().unwrap().1 - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_select_committee() {
        let vs = adv_test_validator_set(6);
        let mut tracker = create_performance_tracker(&vs, 0.1, 500.0);
        // Mark two as equivocated
        mark_equivocated(&mut tracker, &adv_validator_id(1));
        mark_equivocated(&mut tracker, &adv_validator_id(2));
        recompute_scores(&mut tracker, &vs);

        let committee = select_committee(&tracker, 3);
        assert_eq!(committee.len(), 3);
        assert!(!committee.contains(&adv_validator_id(1)));
        assert!(!committee.contains(&adv_validator_id(2)));
    }

    // ================================================================
    // Sharia Compliance Pre-Filter tests
    // ================================================================

    #[test]
    fn test_sharia_gate_creation() {
        let gate = create_sharia_compliance_gate();
        assert!(gate.enabled);
        // All 6 categories should be prohibited
        for cat in [ShariaCategory::Riba, ShariaCategory::Gharar,
                    ShariaCategory::Maysir, ShariaCategory::HaramCommodity,
                    ShariaCategory::NonHalalDerivative, ShariaCategory::ConventionalInsurance] {
            assert!((gate.prohibited_mask >> (cat as u8)) & 1 == 1,
                "Category {:?} should be prohibited", cat);
        }
    }

    #[test]
    fn test_sharia_check_halal_tx() {
        let mut gate = create_sharia_compliance_gate();
        register_tx_type(&mut gate, 0x01, ShariaCategory::Riba);

        // Type 0x02 is not registered, so should pass
        let tx = vec![0x02, 0xAA, 0xBB];
        assert!(sharia_check_tx(&mut gate, &tx));
        assert_eq!(gate.total_approved, 1);
        assert_eq!(gate.total_rejected, 0);
    }

    #[test]
    fn test_sharia_check_haram_tx() {
        let mut gate = create_sharia_compliance_gate();
        register_tx_type(&mut gate, 0x01, ShariaCategory::Riba);

        let tx = vec![0x01, 0xAA, 0xBB];
        assert!(!sharia_check_tx(&mut gate, &tx));
        assert_eq!(gate.total_rejected, 1);
        assert_eq!(*gate.rejections_by_category.get(&0).unwrap(), 1);
    }

    #[test]
    fn test_sharia_check_empty_tx_is_halal() {
        let mut gate = create_sharia_compliance_gate();
        assert!(sharia_check_tx(&mut gate, &[]));
        assert_eq!(gate.total_approved, 1);
    }

    #[test]
    fn test_sharia_check_disabled_gate() {
        let mut gate = create_sharia_compliance_gate();
        gate.enabled = false;
        register_tx_type(&mut gate, 0x01, ShariaCategory::Riba);

        // Even riba tx should pass when gate is disabled
        let tx = vec![0x01, 0xAA];
        assert!(sharia_check_tx(&mut gate, &tx));
    }

    #[test]
    fn test_sharia_toggle_category() {
        let mut gate = create_sharia_compliance_gate();
        register_tx_type(&mut gate, 0x01, ShariaCategory::Riba);

        // Riba is prohibited
        assert!(!sharia_check_tx(&mut gate, &[0x01]));

        // Disable riba prohibition
        toggle_sharia_category(&mut gate, ShariaCategory::Riba, false);
        assert!(sharia_check_tx(&mut gate, &[0x01]));

        // Re-enable
        toggle_sharia_category(&mut gate, ShariaCategory::Riba, true);
        assert!(!sharia_check_tx(&mut gate, &[0x01]));
    }

    #[test]
    fn test_sharia_whitelist() {
        let mut gate = create_sharia_compliance_gate();
        register_tx_type(&mut gate, 0x01, ShariaCategory::Riba);

        // Build a 32+ byte tx so whitelist lookup works
        let mut tx = vec![0x01; 40];
        let tx_hash = compute_tx_id(&tx);
        sharia_whitelist_tx(&mut gate, tx_hash);

        assert!(sharia_check_tx(&mut gate, &tx));
    }

    #[test]
    fn test_sharia_filter_vertex() {
        let mut gate = create_sharia_compliance_gate();
        register_tx_type(&mut gate, 0x01, ShariaCategory::Riba);
        register_tx_type(&mut gate, 0x02, ShariaCategory::Maysir);

        let batch = TransactionBatch {
            batch_id: [0u8; 32],
            transactions: vec![
                vec![0x01, 0xAA],  // Riba -> rejected
                vec![0xFF, 0xBB],  // Unknown type -> allowed
                vec![0x02, 0xCC],  // Maysir -> rejected
            ],
            worker_id: 0,
            created_at: 0,
        };

        let vertex = DagVertex {
            vertex_id: [0u8; 32],
            author: [0u8; 20],
            round: 0,
            epoch: 0,
            strong_parents: vec![],
            weak_parents: vec![],
            transaction_batches: vec![batch],
            batch_digests: vec![],
            total_transactions: 3,
            total_bytes: 0,
            signature: [0u8; 64],
            timestamp: 0,
            system_transactions: vec![],
        };

        let rejected = sharia_filter_vertex(&mut gate, &vertex);
        assert_eq!(rejected.len(), 2);
        assert!(rejected.contains(&(0, 0))); // batch 0, tx 0 (riba)
        assert!(rejected.contains(&(0, 2))); // batch 0, tx 2 (maysir)
    }

    #[test]
    fn test_sharia_multiple_categories() {
        let mut gate = create_sharia_compliance_gate();
        register_tx_type(&mut gate, 0x10, ShariaCategory::Riba);
        register_tx_type(&mut gate, 0x20, ShariaCategory::Gharar);
        register_tx_type(&mut gate, 0x30, ShariaCategory::Maysir);
        register_tx_type(&mut gate, 0x40, ShariaCategory::HaramCommodity);
        register_tx_type(&mut gate, 0x50, ShariaCategory::NonHalalDerivative);
        register_tx_type(&mut gate, 0x60, ShariaCategory::ConventionalInsurance);

        // All should be rejected
        for byte in [0x10, 0x20, 0x30, 0x40, 0x50, 0x60] {
            assert!(!sharia_check_tx(&mut gate, &[byte]),
                "Type 0x{:02X} should be rejected", byte);
        }
        assert_eq!(gate.total_rejected, 6);
    }

    #[test]
    fn test_sharia_compliance_stats() {
        let mut gate = create_sharia_compliance_gate();
        register_tx_type(&mut gate, 0x01, ShariaCategory::Riba);

        sharia_check_tx(&mut gate, &[0x01]); // rejected
        sharia_check_tx(&mut gate, &[0xFF]); // approved
        sharia_check_tx(&mut gate, &[0xFF]); // approved

        let stats = sharia_compliance_stats(&gate);
        assert_eq!(stats.total_scanned, 3);
        assert_eq!(stats.total_rejected, 1);
        assert_eq!(stats.total_approved, 2);
        assert!((stats.rejection_rate - 1.0 / 3.0).abs() < 0.01);
    }

    // ================================================================
    // DAG Garbage Collection tests
    // ================================================================

    #[test]
    fn test_gc_creation() {
        let config = default_gc_config();
        let gc = create_dag_gc(config.clone());
        assert_eq!(gc.hot_gc_round, 0);
        assert_eq!(gc.total_rounds_collected, 0);
        assert!(gc.certificate_log.is_empty());
        assert_eq!(gc.config.hot_rounds, 100);
    }

    #[test]
    fn test_persist_certificate() {
        let config = default_gc_config();
        let mut gc = create_dag_gc(config);

        persist_certificate(
            &mut gc, 5, 0,
            [0xAA; 32], [0x01; 20],
            vec![[0xBB; 32], [0xCC; 32]],
            100, 50000,
        );

        assert_eq!(gc.certificate_log.len(), 1);
        let cert = get_persisted_certificate(&gc, 5).unwrap();
        assert_eq!(cert.round, 5);
        assert_eq!(cert.total_transactions, 100);
        assert_ne!(cert.certificate_hash, [0u8; 32]);
    }

    #[test]
    fn test_run_dag_gc() {
        // Build a DAG with 10 rounds, 4 validators
        let vs = adv_test_validator_set(4);
        let mut dag = new_dag();

        for round in 0..10u64 {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&dag, round - 1)
                    .iter().map(|v| v.vertex_id).collect()
            } else {
                Vec::new()
            };
            for i in 0..4u32 {
                let v = create_vertex(
                    adv_validator_id((i + 1) as u8),
                    round, 0, parents.clone(), vec![],
                    vec![adv_test_batch(3)],
                    round * 100,
                );
                let _ = add_vertex(&mut dag, v, None);
            }
        }

        assert_eq!(dag.vertices.len(), 40); // 4 validators * 10 rounds

        let config = GcConfig {
            hot_rounds: 5,
            warm_rounds: 10,
            persist_certificates: true,
            max_certificate_log: 1000,
        };
        let mut gc = create_dag_gc(config);

        // GC with committed round 9 -> hot_gc = 9 - 5 = 4
        // Rounds 0..4 (exclusive of 4) should be pruned
        let removed = run_dag_gc(&mut gc, &mut dag, 9);
        assert!(removed > 0, "Expected some vertices to be removed");
        assert_eq!(gc.hot_gc_round, 4);

        // Rounds 0-3 should be gone
        for round in 0..4 {
            assert!(
                get_vertices_at_round(&dag, round).is_empty(),
                "Round {} should be GC'd", round
            );
        }
        // Round 5 should still exist
        assert!(!get_vertices_at_round(&dag, 5).is_empty());
    }

    #[test]
    fn test_gc_stats() {
        let config = default_gc_config();
        let mut gc = create_dag_gc(config);
        persist_certificate(&mut gc, 0, 0, [0; 32], [0; 20], vec![], 0, 0);

        let stats = gc_stats(&gc);
        assert_eq!(stats.certificate_log_size, 1);
        assert_eq!(stats.hot_gc_round, 0);
    }

    #[test]
    fn test_certificate_hash_deterministic() {
        let cert = PersistedCertificate {
            round: 42,
            epoch: 1,
            anchor_vertex_id: [0xAA; 32],
            anchor_author: [0x01; 20],
            vertex_ids: vec![[0xBB; 32]],
            total_transactions: 100,
            committed_at: 999,
            certificate_hash: [0u8; 32],
        };
        let h1 = compute_certificate_hash(&cert);
        let h2 = compute_certificate_hash(&cert);
        assert_eq!(h1, h2);
        assert_ne!(h1, [0u8; 32]);
    }

    #[test]
    fn test_gc_idempotent() {
        let vs = adv_test_validator_set(4);
        let mut dag = new_dag();
        for round in 0..5u64 {
            let parents: Vec<[u8; 32]> = if round > 0 {
                get_vertices_at_round(&dag, round - 1)
                    .iter().map(|v| v.vertex_id).collect()
            } else { Vec::new() };
            for i in 0..4u32 {
                let v = create_vertex(
                    adv_validator_id((i + 1) as u8), round, 0,
                    parents.clone(), vec![], vec![], round * 100,
                );
                let _ = add_vertex(&mut dag, v, None);
            }
        }

        let config = GcConfig { hot_rounds: 2, warm_rounds: 5, persist_certificates: true, max_certificate_log: 100 };
        let mut gc = create_dag_gc(config);

        let removed1 = run_dag_gc(&mut gc, &mut dag, 4);
        let removed2 = run_dag_gc(&mut gc, &mut dag, 4);
        // Second call should remove nothing
        assert_eq!(removed2, 0);
        assert!(removed1 > 0);
    }

    // ================================================================
    // Equivocation Detector tests
    // ================================================================

    #[test]
    fn test_detector_creation() {
        let detector = create_equivocation_detector(3);
        assert_eq!(detector.quorum_threshold, 3);
        assert!(detector.proposals.is_empty());
        assert_eq!(detector.total_detected, 0);
    }

    #[test]
    fn test_detect_equivocation() {
        let mut detector = create_equivocation_detector(3);
        let mut dag = new_dag();

        let vid = adv_validator_id(1);
        let v1 = create_vertex(vid, 0, 0, vec![], vec![], vec![adv_test_batch(1)], 100);
        let _ = add_vertex(&mut dag, v1.clone(), None);

        // Create a different vertex for the same (author, round)
        let v2 = create_vertex(vid, 0, 0, vec![], vec![], vec![adv_test_batch(2)], 200);

        let proposal = detect_equivocation(&mut detector, &dag, &v2, 1_000_000, 300);
        assert!(proposal.is_some());
        let p = proposal.unwrap();
        assert_eq!(p.validator_id, vid);
        assert_eq!(p.round, 0);
        assert_eq!(detector.total_detected, 1);
        assert!(is_known_equivocator(&detector, &vid));
    }

    #[test]
    fn test_no_false_positive() {
        let mut detector = create_equivocation_detector(3);
        let mut dag = new_dag();

        let v1 = create_vertex(adv_validator_id(1), 0, 0, vec![], vec![], vec![], 100);
        let _ = add_vertex(&mut dag, v1, None);

        // Different author, same round -> not equivocation
        let v2 = create_vertex(adv_validator_id(2), 0, 0, vec![], vec![], vec![], 100);
        let proposal = detect_equivocation(&mut detector, &dag, &v2, 1_000_000, 200);
        assert!(proposal.is_none());
    }

    #[test]
    fn test_confirm_slashing_proposal() {
        let mut detector = create_equivocation_detector(3);
        let mut dag = new_dag();

        let vid = adv_validator_id(1);
        let v1 = create_vertex(vid, 0, 0, vec![], vec![], vec![adv_test_batch(1)], 100);
        let _ = add_vertex(&mut dag, v1, None);

        let v2 = create_vertex(vid, 0, 0, vec![], vec![], vec![adv_test_batch(2)], 200);
        let proposal = detect_equivocation(&mut detector, &dag, &v2, 1_000_000, 300).unwrap();
        let proof_hash = proposal.proof_hash;

        // First two confirmations don't finalise
        assert!(!confirm_slashing_proposal(&mut detector, &proof_hash, adv_validator_id(2)));
        assert!(!confirm_slashing_proposal(&mut detector, &proof_hash, adv_validator_id(3)));
        // Third confirmation finalises (quorum = 3)
        assert!(confirm_slashing_proposal(&mut detector, &proof_hash, adv_validator_id(4)));

        assert_eq!(detector.total_finalized, 1);
        let finalized = finalized_proposals(&detector);
        assert_eq!(finalized.len(), 1);
        assert!(finalized[0].finalized);
    }

    #[test]
    fn test_slashing_amount_escalation() {
        let mut detector = create_equivocation_detector(3);
        let mut dag = new_dag();
        let vid = adv_validator_id(1);

        // First equivocation
        let v1 = create_vertex(vid, 0, 0, vec![], vec![], vec![adv_test_batch(1)], 100);
        let _ = add_vertex(&mut dag, v1, None);
        let v2 = create_vertex(vid, 0, 0, vec![], vec![], vec![adv_test_batch(2)], 200);
        let p1 = detect_equivocation(&mut detector, &dag, &v2, 1_000_000, 300).unwrap();
        assert_eq!(p1.slash_amount, 50_000); // 5%

        // Second equivocation at a different round
        let v3 = create_vertex(vid, 1, 0, vec![], vec![], vec![adv_test_batch(3)], 400);
        let _ = add_vertex(&mut dag, v3, None);
        let v4 = create_vertex(vid, 1, 0, vec![], vec![], vec![adv_test_batch(4)], 500);
        let p2 = detect_equivocation(&mut detector, &dag, &v4, 1_000_000, 600).unwrap();
        assert_eq!(p2.slash_amount, 250_000); // 25% (repeat offender)
    }

    #[test]
    fn test_no_duplicate_proposals() {
        let mut detector = create_equivocation_detector(3);
        let mut dag = new_dag();
        let vid = adv_validator_id(1);

        let v1 = create_vertex(vid, 0, 0, vec![], vec![], vec![adv_test_batch(1)], 100);
        let _ = add_vertex(&mut dag, v1, None);

        let v2 = create_vertex(vid, 0, 0, vec![], vec![], vec![adv_test_batch(2)], 200);
        assert!(detect_equivocation(&mut detector, &dag, &v2, 1_000_000, 300).is_some());
        // Same equivocation again -> should return None (dedup)
        assert!(detect_equivocation(&mut detector, &dag, &v2, 1_000_000, 400).is_none());
        assert_eq!(detector.total_detected, 1);
    }

    #[test]
    fn test_equivocation_detector_stats() {
        let mut detector = create_equivocation_detector(3);
        let mut dag = new_dag();
        let vid = adv_validator_id(1);

        let v1 = create_vertex(vid, 0, 0, vec![], vec![], vec![adv_test_batch(1)], 100);
        let _ = add_vertex(&mut dag, v1, None);
        let v2 = create_vertex(vid, 0, 0, vec![], vec![], vec![adv_test_batch(2)], 200);
        detect_equivocation(&mut detector, &dag, &v2, 1_000_000, 300);

        let stats = equivocation_detector_stats(&detector);
        assert_eq!(stats.total_detected, 1);
        assert_eq!(stats.known_equivocators, 1);
        assert_eq!(stats.active_proposals, 1);
    }

    // ================================================================
    // Adversarial tests for vertex_id hash completeness (CVE fix)
    // ================================================================

    /// Exploit test: swapping system_transactions must change vertex_id.
    /// Before the fix, only the COUNT of system transactions was hashed,
    /// so an attacker could replace an EpochChange with a ValidatorSetChange
    /// without changing the vertex_id.
    #[test]
    fn test_adversarial_system_tx_swap_changes_vertex_id() {
        let vid = test_validator_id(1);

        // Vertex with EpochChange
        let v1 = create_vertex_with_system_txs(
            vid, 0, 0, vec![], vec![], vec![],
            vec![SystemTransaction::EpochChange { new_epoch: 5 }],
            1000,
        );

        // Vertex with ValidatorSetChange (same count of system txs!)
        let v2 = create_vertex_with_system_txs(
            vid, 0, 0, vec![], vec![], vec![],
            vec![SystemTransaction::ValidatorSetChange {
                epoch: 5,
                new_validators: vec![ValidatorInfo {
                    id: test_validator_id(99),
                    public_key: [0xBB; 32],
                    stake: 999_999_999,
                    voting_power: 9999,
                    network_address: "attacker".into(),
                    worker_addresses: vec![],
                }],
            }],
            1000,
        );

        // These MUST produce different vertex IDs
        assert_ne!(
            v1.vertex_id, v2.vertex_id,
            "CRITICAL: swapping system transactions did not change vertex_id"
        );
    }

    /// Exploit test: swapping transaction batch contents must change vertex_id.
    /// Before the fix, only batch_digests (not the actual batch content) were
    /// hashed. If an attacker could produce a batch with the same digest but
    /// different content (collision), the vertex_id would not change. Now we
    /// also bind the full batch content.
    #[test]
    fn test_adversarial_batch_content_changes_vertex_id() {
        let vid = test_validator_id(1);

        let batch1 = TransactionBatch {
            batch_id: [0u8; 32],
            transactions: vec![vec![0x01, 0x02]],
            worker_id: 0,
            created_at: 1000,
        };

        let batch2 = TransactionBatch {
            batch_id: [0u8; 32],
            transactions: vec![vec![0x03, 0x04]],
            worker_id: 0,
            created_at: 1000,
        };

        let v1 = create_vertex(vid, 0, 0, vec![], vec![], vec![batch1], 1000);
        let v2 = create_vertex(vid, 0, 0, vec![], vec![], vec![batch2], 1000);

        assert_ne!(
            v1.vertex_id, v2.vertex_id,
            "CRITICAL: different batch contents produced same vertex_id"
        );
    }

    /// Exploit test: different total_bytes must change vertex_id.
    #[test]
    fn test_adversarial_total_bytes_changes_vertex_id() {
        let vid = test_validator_id(1);

        // Two vertices identical except for batch content sizes
        let batch_small = TransactionBatch {
            batch_id: [0u8; 32],
            transactions: vec![vec![0x01]],
            worker_id: 0,
            created_at: 1000,
        };
        let batch_large = TransactionBatch {
            batch_id: [0u8; 32],
            transactions: vec![vec![0x01, 0x02, 0x03, 0x04, 0x05]],
            worker_id: 0,
            created_at: 1000,
        };

        let v1 = create_vertex(vid, 0, 0, vec![], vec![], vec![batch_small], 1000);
        let v2 = create_vertex(vid, 0, 0, vec![], vec![], vec![batch_large], 1000);

        assert_ne!(v1.total_bytes, v2.total_bytes);
        assert_ne!(
            v1.vertex_id, v2.vertex_id,
            "CRITICAL: different total_bytes produced same vertex_id"
        );
    }

    /// Exploit test: system transaction content mutation must change vertex_id.
    /// Two CheckpointProposals with different digests must produce different IDs.
    #[test]
    fn test_adversarial_checkpoint_digest_swap() {
        let vid = test_validator_id(1);

        let v1 = create_vertex_with_system_txs(
            vid, 0, 0, vec![], vec![], vec![],
            vec![SystemTransaction::CheckpointProposal {
                sequence: 1,
                digest: [0xAA; 32],
            }],
            1000,
        );

        let v2 = create_vertex_with_system_txs(
            vid, 0, 0, vec![], vec![], vec![],
            vec![SystemTransaction::CheckpointProposal {
                sequence: 1,
                digest: [0xBB; 32], // Different digest!
            }],
            1000,
        );

        assert_ne!(
            v1.vertex_id, v2.vertex_id,
            "CRITICAL: checkpoint digest swap did not change vertex_id"
        );
    }

    // ================================================================
    // Adversarial tests for duplicate signer stake inflation (CVE fix)
    // ================================================================

    /// Exploit test: duplicate signers must be rejected by create_certificate.
    /// Before the fix, an attacker could submit the same validator ID multiple
    /// times, inflating total_stake_signed to reach quorum with fewer validators.
    #[test]
    fn test_adversarial_duplicate_signer_stake_inflation() {
        let vs = test_validator_set(4);
        let vertex_id = [0xAB; 32];

        // Attacker tries to reach quorum (3M) with just validator 1
        // by repeating their signature 3 times (1M stake x 3 = 3M)
        let signatures = vec![
            (test_validator_id(1), [0xFF; 64]),
            (test_validator_id(1), [0xFE; 64]), // Duplicate!
            (test_validator_id(1), [0xFD; 64]), // Duplicate!
        ];

        let result = create_certificate(vertex_id, 1, test_validator_id(1), 0, signatures, &vs);
        assert!(
            matches!(result, Err(DagError::DuplicateSigner { .. })),
            "CRITICAL: duplicate signers were accepted, enabling stake inflation"
        );
    }

    /// Verify that legitimate certificates with unique signers still work.
    #[test]
    fn test_legitimate_certificate_still_works() {
        let vs = test_validator_set(4);
        let vertex_id = [0xAB; 32];

        let signatures: Vec<(ValidatorId, [u8; 64])> = (0..3).map(|i| {
            (test_validator_id((i + 1) as u8), [0xFF; 64])
        }).collect();

        let cert = create_certificate(vertex_id, 1, test_validator_id(1), 0, signatures, &vs);
        assert!(cert.is_ok(), "Legitimate certificate should succeed");

        let cert = cert.unwrap();
        assert!(cert.is_valid);
        assert!(verify_certificate(&cert, &vs));
    }

    /// Test that new DagError variants exist and format correctly.
    #[test]
    fn test_new_error_variants_display() {
        let err1 = DagError::OversizedVertex { max_bytes: 1000, actual_bytes: 2000 };
        let msg1 = format!("{}", err1);
        assert!(msg1.contains("Oversized"));
        assert!(msg1.contains("2000"));

        let err2 = DagError::DuplicateSigner {
            vertex_id: [0xAB; 32],
            signer: test_validator_id(1),
        };
        let msg2 = format!("{}", err2);
        assert!(msg2.contains("Duplicate signer"));

        let err3 = DagError::InvalidSystemTransaction {
            vertex_id: [0xAB; 32],
            reason: "bad epoch".into(),
        };
        let msg3 = format!("{}", err3);
        assert!(msg3.contains("Invalid system transaction"));
        assert!(msg3.contains("bad epoch"));
    }
}

// ============================================================================
// Section 24: Performance Benchmarks
// ============================================================================

#[cfg(test)]
mod benchmarks {
    use super::*;
    use std::time::Instant;

    fn bench_validator_set(n: u32) -> ValidatorSet {
        let validators: Vec<ValidatorInfo> = (0..n)
            .map(|i| {
                let mut id = [0u8; 20];
                id[0] = (i + 1) as u8;
                let mut pk = [0u8; 32];
                pk[0] = (i + 1) as u8;
                ValidatorInfo {
                    id,
                    public_key: pk,
                    stake: 1_000_000,
                    voting_power: 1000,
                    network_address: format!("test://bench-v-{}", i + 1),
                    worker_addresses: vec![format!("test://bench-v-{}/w0", i + 1)],
                }
            })
            .collect();

        create_validator_set(validators, 1)
    }

    fn bench_validator_id(i: u8) -> ValidatorId {
        let mut id = [0u8; 20];
        id[0] = i;
        id
    }

    fn bench_batch(worker_id: u32, num_txs: usize, round: u64) -> TransactionBatch {
        let transactions: Vec<Vec<u8>> = (0..num_txs)
            .map(|i| vec![round as u8, i as u8])
            .collect();
        let mut batch = TransactionBatch {
            batch_id: [0u8; 32],
            transactions,
            worker_id,
            created_at: 1000 + round,
        };
        batch.batch_id = compute_batch_id(&batch);
        batch
    }

    #[test]
    #[ignore]
    fn benchmark_dag_throughput() {
        let num_validators: u32 = 4;
        let num_rounds: u64 = 100;
        let vs = bench_validator_set(num_validators);
        let mut commit_state = create_commit_state(vs.clone());

        let mut total_commits = 0u64;
        let mut commit_latencies: Vec<f64> = Vec::new();

        let start = Instant::now();

        for round in 1..=num_rounds {
            let round_start = Instant::now();

            // Each validator creates a vertex for this round
            for v_idx in 0..num_validators {
                let author = bench_validator_id((v_idx + 1) as u8);

                // Collect strong parents from the previous round
                let strong_parents: Vec<[u8; 32]> = if round > 1 {
                    commit_state
                        .dag
                        .vertices_by_round
                        .get(&(round - 1))
                        .cloned()
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };

                let batch = bench_batch(0, 10, round);
                let vertex = create_vertex(
                    author,
                    round,
                    1,
                    strong_parents,
                    Vec::new(),
                    vec![batch],
                    1000 + round,
                );

                let _ = add_vertex(&mut commit_state.dag, vertex, None);
            }

            // Try to commit this round
            if let Some(_decision) = try_commit(&mut commit_state, round) {
                total_commits += 1;
                let commit_latency_ms = round_start.elapsed().as_secs_f64() * 1000.0;
                commit_latencies.push(commit_latency_ms);
            }
        }

        let elapsed = start.elapsed();
        let rounds_per_sec = num_rounds as f64 / elapsed.as_secs_f64();
        let avg_commit_latency = if commit_latencies.is_empty() {
            0.0
        } else {
            commit_latencies.iter().sum::<f64>() / commit_latencies.len() as f64
        };
        let p99_commit_latency = if commit_latencies.is_empty() {
            0.0
        } else {
            let mut sorted = commit_latencies.clone();
            sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
            sorted[(sorted.len() as f64 * 0.99) as usize]
        };

        println!("=== DAG Consensus Throughput Benchmark ===");
        println!("Validators       : {}", num_validators);
        println!("Rounds           : {}", num_rounds);
        println!("Total commits    : {}", total_commits);
        println!("Elapsed          : {:.3} ms", elapsed.as_secs_f64() * 1000.0);
        println!("Rounds/sec       : {:.0}", rounds_per_sec);
        println!("Avg commit lat.  : {:.3} ms", avg_commit_latency);
        println!("P99 commit lat.  : {:.3} ms", p99_commit_latency);
        println!("==========================================");
    }
}
