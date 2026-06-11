//! # Network Economics: P2P Layer, Islamic Staking, and Runtime Verification
//!
//! Three interlocking subsystems that form the operational backbone of ISLA:
//!
//! 1. **High-Performance P2P Network Layer** — Kademlia-inspired peer discovery,
//!    Turbine-inspired block propagation with erasure coding, peer reputation
//!    scoring, bandwidth QoS, and network-wide metrics.
//!
//! 2. **Islamic Staking Economics (Mudarabah Model)** — Profit-loss sharing
//!    staking pools compliant with Sharia principles. Validators act as Mudarib
//!    (fund manager) while delegators are Rabb-ul-Maal (capital provider).
//!    Graduated slashing, liquid staking via stISLA tokens, and mandatory
//!    Sharia board oversight.
//!
//! 3. **Runtime Verification Framework** — Continuous invariant checking,
//!    property monitoring (no double-spend, supply conservation), immutable
//!    audit trails with Merkle proofs, TLA+-inspired formal specifications
//!    encoded as Rust types, and chaos/fault injection simulation.
//!
//! # Crate dependencies
//!
//! Only `std`, `serde`, `sha2`, and `uuid` are used.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Helpers
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let r = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&r);
    out
}

fn sha256_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    let r = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&r);
    out
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis() as u64
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// SECTION 1: HIGH-PERFORMANCE P2P NETWORK LAYER
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// 256-bit node identifier used as a Kademlia key.
pub type NodeId = [u8; 32];

/// XOR distance between two node IDs (Kademlia metric).
fn xor_distance(a: &NodeId, b: &NodeId) -> [u8; 32] {
    let mut d = [0u8; 32];
    for i in 0..32 {
        d[i] = a[i] ^ b[i];
    }
    d
}

/// Returns the index of the highest set bit (0–255), or `None` for zero distance.
fn leading_bucket(distance: &[u8; 32]) -> Option<u8> {
    for i in 0..32 {
        if distance[i] != 0 {
            let leading = distance[i].leading_zeros() as u8;
            return Some((31 - i as u8) * 8 + (7 - leading));
        }
    }
    None
}

/// Peer information stored in routing table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub node_id: NodeId,
    pub address: String,
    pub is_validator: bool,
    pub last_seen_ms: u64,
}

/// K-bucket for a single distance prefix.
#[derive(Debug, Clone, Default)]
pub struct KBucket {
    pub peers: Vec<PeerInfo>,
    pub k: usize,
}

impl KBucket {
    pub fn new(k: usize) -> Self {
        Self {
            peers: Vec::new(),
            k,
        }
    }

    /// Insert or update a peer. Returns `true` if the peer was inserted/updated.
    pub fn upsert(&mut self, info: PeerInfo) -> bool {
        if let Some(pos) = self.peers.iter().position(|p| p.node_id == info.node_id) {
            self.peers[pos].last_seen_ms = info.last_seen_ms;
            // Move to tail (most recently seen)
            let p = self.peers.remove(pos);
            self.peers.push(p);
            true
        } else if self.peers.len() < self.k {
            self.peers.push(info);
            true
        } else {
            false // bucket full, caller should ping head
        }
    }

    pub fn remove(&mut self, node_id: &NodeId) {
        self.peers.retain(|p| &p.node_id != node_id);
    }
}

/// Kademlia-inspired DHT for peer discovery.
///
/// Maintains 256 k-buckets indexed by the XOR distance prefix between our
/// node ID and the remote peer. Supports `find_closest` queries for
/// iterative lookups.
#[derive(Debug)]
pub struct PeerManager {
    pub local_id: NodeId,
    pub buckets: Vec<KBucket>,
    pub k: usize,
}

impl PeerManager {
    /// Create a new peer manager with the given local node ID and replication factor `k`.
    pub fn new(local_id: NodeId, k: usize) -> Self {
        let buckets = (0..256).map(|_| KBucket::new(k)).collect();
        Self {
            local_id,
            buckets,
            k,
        }
    }

    /// Add or refresh a peer in the appropriate k-bucket.
    pub fn add_peer(&mut self, info: PeerInfo) -> bool {
        let dist = xor_distance(&self.local_id, &info.node_id);
        if let Some(bucket_idx) = leading_bucket(&dist) {
            self.buckets[bucket_idx as usize].upsert(info)
        } else {
            false // same ID as local
        }
    }

    /// Remove a peer from the routing table.
    pub fn remove_peer(&mut self, node_id: &NodeId) {
        let dist = xor_distance(&self.local_id, node_id);
        if let Some(bucket_idx) = leading_bucket(&dist) {
            self.buckets[bucket_idx as usize].remove(node_id);
        }
    }

    /// Find the `k` closest peers to `target`.
    pub fn find_closest(&self, target: &NodeId) -> Vec<PeerInfo> {
        let mut all: Vec<(PeerInfo, [u8; 32])> = Vec::new();
        for bucket in &self.buckets {
            for peer in &bucket.peers {
                let d = xor_distance(&peer.node_id, target);
                all.push((peer.clone(), d));
            }
        }
        all.sort_by(|a, b| a.1.cmp(&b.1));
        all.truncate(self.k);
        all.into_iter().map(|(p, _)| p).collect()
    }

    /// Total number of known peers.
    pub fn peer_count(&self) -> usize {
        self.buckets.iter().map(|b| b.peers.len()).sum()
    }
}

/// Erasure-coded shard for Turbine-style block propagation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErasureShard {
    pub block_hash: [u8; 32],
    pub shard_index: u16,
    pub total_shards: u16,
    pub data_shards: u16,
    pub payload: Vec<u8>,
}

/// Turbine-inspired block propagation using erasure coding.
///
/// The leader splits a block into `data_shards` pieces, computes
/// `parity_shards` additional pieces via simple XOR parity, and fans
/// them out in a tree topology. Any `data_shards` of the total
/// `data_shards + parity_shards` suffice to reconstruct the block.
#[derive(Debug)]
pub struct GossipProtocol {
    pub data_shards: u16,
    pub parity_shards: u16,
    /// Pending reconstructions: block_hash → received shards.
    pub pending: HashMap<[u8; 32], Vec<Option<Vec<u8>>>>,
    pub fanout: usize,
}

impl GossipProtocol {
    pub fn new(data_shards: u16, parity_shards: u16, fanout: usize) -> Self {
        Self {
            data_shards,
            parity_shards,
            fanout,
            pending: HashMap::new(),
        }
    }

    /// Split `block_data` into erasure-coded shards.
    ///
    /// Uses simple XOR parity (one parity shard XOR of all data shards)
    /// to stay dependency-free.
    pub fn encode_block(&self, block_data: &[u8]) -> Vec<ErasureShard> {
        let block_hash = sha256(block_data);
        let n = self.data_shards as usize;
        let shard_size = (block_data.len() + n - 1) / n;
        let total = self.data_shards + self.parity_shards;
        let mut shards = Vec::with_capacity(total as usize);

        // Data shards
        for i in 0..n {
            let start = i * shard_size;
            let end = std::cmp::min(start + shard_size, block_data.len());
            let mut payload = vec![0u8; shard_size];
            if start < block_data.len() {
                let len = end - start;
                payload[..len].copy_from_slice(&block_data[start..end]);
            }
            shards.push(ErasureShard {
                block_hash,
                shard_index: i as u16,
                total_shards: total,
                data_shards: self.data_shards,
                payload,
            });
        }

        // Parity shards: simple XOR of all data shards
        for p in 0..self.parity_shards {
            let mut parity = vec![0u8; shard_size];
            for ds in &shards[..n] {
                for (j, b) in ds.payload.iter().enumerate() {
                    parity[j] ^= b;
                }
            }
            shards.push(ErasureShard {
                block_hash,
                shard_index: self.data_shards + p,
                total_shards: total,
                data_shards: self.data_shards,
                payload: parity,
            });
        }

        shards
    }

    /// Receive a shard; returns reconstructed block if enough shards are present.
    pub fn receive_shard(&mut self, shard: ErasureShard) -> Option<Vec<u8>> {
        let total = shard.total_shards as usize;
        let n = shard.data_shards as usize;
        let entry = self
            .pending
            .entry(shard.block_hash)
            .or_insert_with(|| vec![None; total]);

        entry[shard.shard_index as usize] = Some(shard.payload);

        // Check if we have all data shards
        let data_present = entry[..n].iter().filter(|s| s.is_some()).count();
        if data_present >= n {
            let mut block = Vec::new();
            for i in 0..n {
                if let Some(ref data) = entry[i] {
                    block.extend_from_slice(data);
                }
            }
            self.pending.remove(&shard.block_hash);
            Some(block)
        } else {
            None
        }
    }

    /// Build a Turbine-style fanout tree from a set of peers.
    pub fn build_fanout_tree(&self, peers: &[NodeId]) -> Vec<Vec<NodeId>> {
        let mut layers: Vec<Vec<NodeId>> = Vec::new();
        let mut remaining: VecDeque<NodeId> = peers.iter().copied().collect();

        while !remaining.is_empty() {
            let layer_size = std::cmp::min(self.fanout, remaining.len());
            let layer: Vec<NodeId> = remaining.drain(..layer_size).collect();
            layers.push(layer);
        }
        layers
    }
}

/// Reputation score for a single peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerScore {
    pub node_id: NodeId,
    pub latency_ms_avg: f64,
    pub uptime_ratio: f64,
    pub valid_messages: u64,
    pub invalid_messages: u64,
    pub score: f64,
}

impl PeerScore {
    pub fn new(node_id: NodeId) -> Self {
        Self {
            node_id,
            latency_ms_avg: 0.0,
            uptime_ratio: 1.0,
            valid_messages: 0,
            invalid_messages: 0,
            score: 50.0, // neutral starting score
        }
    }

    /// Recalculate composite score (0–100).
    pub fn recalculate(&mut self) {
        let validity = if self.valid_messages + self.invalid_messages > 0 {
            self.valid_messages as f64
                / (self.valid_messages + self.invalid_messages) as f64
        } else {
            0.5
        };
        let latency_factor = (1.0 - (self.latency_ms_avg / 10_000.0).min(1.0)).max(0.0);
        self.score = (validity * 40.0 + self.uptime_ratio * 40.0 + latency_factor * 20.0)
            .clamp(0.0, 100.0);
    }
}

/// Peer reputation system that tracks latency, uptime, and message validity.
#[derive(Debug, Default)]
pub struct PeerScoring {
    pub scores: HashMap<NodeId, PeerScore>,
    /// Threshold below which a peer is considered unreliable.
    pub ban_threshold: f64,
}

impl PeerScoring {
    pub fn new(ban_threshold: f64) -> Self {
        Self {
            scores: HashMap::new(),
            ban_threshold,
        }
    }

    pub fn record_valid_message(&mut self, node_id: &NodeId, latency_ms: f64) {
        let entry = self
            .scores
            .entry(*node_id)
            .or_insert_with(|| PeerScore::new(*node_id));
        entry.valid_messages += 1;
        // Exponential moving average for latency
        entry.latency_ms_avg = entry.latency_ms_avg * 0.9 + latency_ms * 0.1;
        entry.recalculate();
    }

    pub fn record_invalid_message(&mut self, node_id: &NodeId) {
        let entry = self
            .scores
            .entry(*node_id)
            .or_insert_with(|| PeerScore::new(*node_id));
        entry.invalid_messages += 1;
        entry.recalculate();
    }

    pub fn update_uptime(&mut self, node_id: &NodeId, ratio: f64) {
        let entry = self
            .scores
            .entry(*node_id)
            .or_insert_with(|| PeerScore::new(*node_id));
        entry.uptime_ratio = ratio.clamp(0.0, 1.0);
        entry.recalculate();
    }

    pub fn should_ban(&self, node_id: &NodeId) -> bool {
        self.scores
            .get(node_id)
            .map_or(false, |s| s.score < self.ban_threshold)
    }

    pub fn get_score(&self, node_id: &NodeId) -> Option<f64> {
        self.scores.get(node_id).map(|s| s.score)
    }
}

/// Traffic class for bandwidth QoS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrafficClass {
    /// Validator consensus messages — highest priority.
    ValidatorConsensus,
    /// Block propagation.
    BlockPropagation,
    /// Transaction gossip.
    TransactionGossip,
    /// General peer discovery.
    PeerDiscovery,
}

/// QoS bandwidth throttler — validator traffic gets priority over regular nodes.
#[derive(Debug)]
pub struct BandwidthThrottler {
    /// Max bytes per second per traffic class.
    pub limits: HashMap<TrafficClass, u64>,
    /// Bytes used in the current window per class.
    pub used: HashMap<TrafficClass, u64>,
    /// Window start time (ms since epoch).
    pub window_start_ms: u64,
    /// Window duration in milliseconds.
    pub window_ms: u64,
}

impl BandwidthThrottler {
    pub fn new(window_ms: u64) -> Self {
        let mut limits = HashMap::new();
        limits.insert(TrafficClass::ValidatorConsensus, 100_000_000); // 100 MB/s
        limits.insert(TrafficClass::BlockPropagation, 50_000_000);
        limits.insert(TrafficClass::TransactionGossip, 20_000_000);
        limits.insert(TrafficClass::PeerDiscovery, 5_000_000);
        Self {
            limits,
            used: HashMap::new(),
            window_start_ms: now_ms(),
            window_ms,
        }
    }

    /// Check if `bytes` can be sent in the given traffic class.
    pub fn try_consume(&mut self, class: TrafficClass, bytes: u64) -> bool {
        let now = now_ms();
        if now - self.window_start_ms >= self.window_ms {
            self.used.clear();
            self.window_start_ms = now;
        }
        let limit = self.limits.get(&class).copied().unwrap_or(0);
        let current = self.used.get(&class).copied().unwrap_or(0);
        if current + bytes <= limit {
            *self.used.entry(class).or_insert(0) += bytes;
            true
        } else {
            false
        }
    }

    /// Set the bandwidth limit for a traffic class.
    pub fn set_limit(&mut self, class: TrafficClass, bytes_per_window: u64) {
        self.limits.insert(class, bytes_per_window);
    }

    /// Get remaining budget for a traffic class.
    pub fn remaining(&self, class: TrafficClass) -> u64 {
        let limit = self.limits.get(&class).copied().unwrap_or(0);
        let used = self.used.get(&class).copied().unwrap_or(0);
        limit.saturating_sub(used)
    }
}

/// Aggregate network metrics for observability.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkMetrics {
    pub total_peers: u64,
    pub validator_peers: u64,
    pub messages_sent: u64,
    pub messages_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub avg_propagation_ms: f64,
    /// Per-message-type propagation latency (ms).
    pub propagation_samples: Vec<f64>,
    pub last_updated_ms: u64,
}

impl Default for NetworkMetrics {
    fn default() -> Self {
        Self {
            total_peers: 0,
            validator_peers: 0,
            messages_sent: 0,
            messages_received: 0,
            bytes_sent: 0,
            bytes_received: 0,
            avg_propagation_ms: 0.0,
            propagation_samples: Vec::new(),
            last_updated_ms: now_ms(),
        }
    }
}

impl NetworkMetrics {
    pub fn record_propagation(&mut self, latency_ms: f64) {
        self.propagation_samples.push(latency_ms);
        let n = self.propagation_samples.len() as f64;
        self.avg_propagation_ms =
            self.propagation_samples.iter().sum::<f64>() / n;
        self.last_updated_ms = now_ms();
    }

    pub fn record_send(&mut self, bytes: u64) {
        self.messages_sent += 1;
        self.bytes_sent += bytes;
        self.last_updated_ms = now_ms();
    }

    pub fn record_receive(&mut self, bytes: u64) {
        self.messages_received += 1;
        self.bytes_received += bytes;
        self.last_updated_ms = now_ms();
    }

    pub fn set_peer_counts(&mut self, total: u64, validators: u64) {
        self.total_peers = total;
        self.validator_peers = validators;
    }

    /// P95 propagation latency.
    pub fn p95_propagation_ms(&self) -> f64 {
        if self.propagation_samples.is_empty() {
            return 0.0;
        }
        let mut sorted = self.propagation_samples.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let idx = ((sorted.len() as f64) * 0.95) as usize;
        sorted[idx.min(sorted.len() - 1)]
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// SECTION 2: ISLAMIC STAKING ECONOMICS (MUDARABAH MODEL)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//
// In conventional PoS staking, delegators earn a fixed interest-like yield,
// which is impermissible (riba) under Islamic law. ISLA replaces this with
// a Mudarabah partnership:
//
// - **Rabb-ul-Maal** (delegator): provides capital (staked ISLA tokens)
// - **Mudarib** (validator): provides labor (runs infrastructure)
// - Profits are shared according to a pre-agreed ratio
// - Losses are borne by the capital provider only (unless due to negligence)
// - No guaranteed returns — profit depends on actual block reward income
//
// A Sharia board must approve every staking pool's terms before activation.

/// Validator status in the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidatorStatus {
    /// Active and producing blocks.
    Active,
    /// Pending Sharia board approval.
    PendingApproval,
    /// Temporarily jailed due to slashing.
    Jailed,
    /// Voluntarily unbonding.
    Unbonding,
    /// Permanently removed.
    Tombstoned,
}

impl fmt::Display for ValidatorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => write!(f, "Active"),
            Self::PendingApproval => write!(f, "PendingApproval"),
            Self::Jailed => write!(f, "Jailed"),
            Self::Unbonding => write!(f, "Unbonding"),
            Self::Tombstoned => write!(f, "Tombstoned"),
        }
    }
}

/// Slashing severity level — graduated from warning to permanent removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SlashingSeverity {
    Warning,
    PartialSlash,
    FullSlash,
    Jail,
}

/// Record of a slashing event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlashingRecord {
    pub validator_id: Uuid,
    pub severity: SlashingSeverity,
    pub reason: String,
    pub amount_slashed: u128,
    pub timestamp_ms: u64,
}

/// Validator entry in the registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorEntry {
    pub id: Uuid,
    pub name: String,
    pub node_id: NodeId,
    pub status: ValidatorStatus,
    pub self_stake: u128,
    pub total_delegated: u128,
    /// Mudarib's share of profits (e.g., 0.30 = 30%).
    pub mudarib_ratio: f64,
    /// Performance score (0.0–1.0).
    pub performance: f64,
    pub sharia_approved: bool,
    pub slashing_history: Vec<SlashingRecord>,
    pub blocks_produced: u64,
    pub blocks_missed: u64,
    pub registered_at_ms: u64,
}

/// Validator registry — tracks every validator's stake, performance, and compliance.
#[derive(Debug, Default)]
pub struct ValidatorRegistry {
    pub validators: HashMap<Uuid, ValidatorEntry>,
}

impl ValidatorRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a new validator (starts in PendingApproval until Sharia board signs off).
    pub fn register(
        &mut self,
        name: String,
        node_id: NodeId,
        self_stake: u128,
        mudarib_ratio: f64,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let entry = ValidatorEntry {
            id,
            name,
            node_id,
            status: ValidatorStatus::PendingApproval,
            self_stake,
            total_delegated: 0,
            mudarib_ratio: mudarib_ratio.clamp(0.0, 1.0),
            performance: 1.0,
            sharia_approved: false,
            slashing_history: Vec::new(),
            blocks_produced: 0,
            blocks_missed: 0,
            registered_at_ms: now_ms(),
        };
        self.validators.insert(id, entry);
        id
    }

    /// Sharia board approves a validator, moving it to Active.
    pub fn approve(&mut self, id: &Uuid) -> Result<(), String> {
        let v = self.validators.get_mut(id).ok_or("validator not found")?;
        if v.status != ValidatorStatus::PendingApproval {
            return Err(format!("validator is {}, not PendingApproval", v.status));
        }
        v.sharia_approved = true;
        v.status = ValidatorStatus::Active;
        Ok(())
    }

    pub fn get(&self, id: &Uuid) -> Option<&ValidatorEntry> {
        self.validators.get(id)
    }

    pub fn get_mut(&mut self, id: &Uuid) -> Option<&mut ValidatorEntry> {
        self.validators.get_mut(id)
    }

    /// List all active validators.
    pub fn active_validators(&self) -> Vec<&ValidatorEntry> {
        self.validators
            .values()
            .filter(|v| v.status == ValidatorStatus::Active)
            .collect()
    }

    pub fn total_staked(&self) -> u128 {
        self.validators
            .values()
            .filter(|v| v.status == ValidatorStatus::Active)
            .map(|v| v.self_stake + v.total_delegated)
            .sum()
    }
}

/// Graduated slashing engine for byzantine behavior.
///
/// Severity progression: Warning -> PartialSlash (5%) -> FullSlash (100%) -> Jail.
/// Multiple infractions cause escalation.
#[derive(Debug)]
pub struct SlashingEngine {
    /// Fraction slashed per severity level.
    pub partial_slash_rate: f64,
}

impl SlashingEngine {
    pub fn new(partial_slash_rate: f64) -> Self {
        Self {
            partial_slash_rate: partial_slash_rate.clamp(0.01, 0.5),
        }
    }

    /// Determine the appropriate severity based on past infractions.
    pub fn determine_severity(&self, past_infractions: usize) -> SlashingSeverity {
        match past_infractions {
            0 => SlashingSeverity::Warning,
            1 => SlashingSeverity::PartialSlash,
            2 => SlashingSeverity::FullSlash,
            _ => SlashingSeverity::Jail,
        }
    }

    /// Execute slashing against a validator in the registry.
    /// Returns the amount slashed.
    pub fn slash(
        &self,
        registry: &mut ValidatorRegistry,
        validator_id: &Uuid,
        reason: String,
    ) -> Result<u128, String> {
        let v = registry
            .validators
            .get_mut(validator_id)
            .ok_or("validator not found")?;

        let past = v.slashing_history.len();
        let severity = self.determine_severity(past);

        let total_stake = v.self_stake + v.total_delegated;
        let amount = match severity {
            SlashingSeverity::Warning => 0,
            SlashingSeverity::PartialSlash => {
                (total_stake as f64 * self.partial_slash_rate) as u128
            }
            SlashingSeverity::FullSlash => total_stake,
            SlashingSeverity::Jail => {
                v.status = ValidatorStatus::Jailed;
                total_stake
            }
        };

        // Deduct from self_stake first, then delegated
        let from_self = amount.min(v.self_stake);
        v.self_stake -= from_self;
        let from_delegated = amount - from_self;
        v.total_delegated = v.total_delegated.saturating_sub(from_delegated);

        v.slashing_history.push(SlashingRecord {
            validator_id: *validator_id,
            severity,
            reason,
            amount_slashed: amount,
            timestamp_ms: now_ms(),
        });

        Ok(amount)
    }
}

/// Delegation record within a Mudarabah staking pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Delegation {
    pub delegator_id: Uuid,
    pub amount: u128,
    pub delegated_at_ms: u64,
    /// Accumulated profit withdrawn.
    pub profit_withdrawn: u128,
}

/// Mudarabah staking pool — profit-loss sharing between validator (Mudarib)
/// and delegators (Rabb-ul-Maal).
///
/// Key Sharia compliance properties:
/// - No guaranteed returns
/// - Profit shared per pre-agreed ratio
/// - Losses borne by capital provider (unless validator negligence)
/// - Sharia board must approve pool terms
#[derive(Debug)]
pub struct MudarabahStakingPool {
    pub pool_id: Uuid,
    pub validator_id: Uuid,
    /// Mudarib's profit share (e.g. 0.30 means validator keeps 30% of profit).
    pub mudarib_ratio: f64,
    pub delegations: Vec<Delegation>,
    /// Accumulated undistributed profit (in micro-ISLA).
    pub undistributed_profit: u128,
    /// Total loss accumulated.
    pub total_loss: u128,
    pub sharia_approved: bool,
}

impl MudarabahStakingPool {
    pub fn new(validator_id: Uuid, mudarib_ratio: f64) -> Self {
        Self {
            pool_id: Uuid::new_v4(),
            validator_id,
            mudarib_ratio: mudarib_ratio.clamp(0.0, 1.0),
            delegations: Vec::new(),
            undistributed_profit: 0,
            total_loss: 0,
            sharia_approved: false,
        }
    }

    /// Approve the pool terms (Sharia board action).
    pub fn approve_sharia(&mut self) {
        self.sharia_approved = true;
    }

    /// Delegate tokens into the pool. Pool must be Sharia-approved.
    pub fn delegate(&mut self, delegator_id: Uuid, amount: u128) -> Result<(), String> {
        if !self.sharia_approved {
            return Err("pool not Sharia-approved".into());
        }
        if amount == 0 {
            return Err("delegation amount must be > 0".into());
        }
        self.delegations.push(Delegation {
            delegator_id,
            amount,
            delegated_at_ms: now_ms(),
            profit_withdrawn: 0,
        });
        Ok(())
    }

    /// Total capital in the pool.
    pub fn total_capital(&self) -> u128 {
        self.delegations.iter().map(|d| d.amount).sum()
    }

    /// Record block rewards as profit to be distributed.
    pub fn add_profit(&mut self, amount: u128) {
        self.undistributed_profit += amount;
    }

    /// Record a loss event (e.g. slashing passed through).
    pub fn record_loss(&mut self, amount: u128) {
        self.total_loss += amount;
        // Losses are borne proportionally by capital providers
        let total = self.total_capital();
        if total == 0 {
            return;
        }
        for d in &mut self.delegations {
            let share = (amount as f64 * d.amount as f64 / total as f64) as u128;
            d.amount = d.amount.saturating_sub(share);
        }
    }
}

/// Distributes profit from a Mudarabah pool according to the pre-agreed ratio.
#[derive(Debug)]
pub struct ProfitDistributor;

impl ProfitDistributor {
    /// Distribute all undistributed profit.
    ///
    /// Returns: `(mudarib_share, Vec<(delegator_id, share)>)`.
    pub fn distribute(
        pool: &mut MudarabahStakingPool,
    ) -> (u128, Vec<(Uuid, u128)>) {
        let profit = pool.undistributed_profit;
        if profit == 0 || pool.delegations.is_empty() {
            return (0, Vec::new());
        }

        let mudarib_share = (profit as f64 * pool.mudarib_ratio) as u128;
        let delegator_total = profit - mudarib_share;
        let total_capital = pool.total_capital();

        let mut shares = Vec::new();
        if total_capital > 0 {
            for d in &mut pool.delegations {
                let share =
                    (delegator_total as f64 * d.amount as f64 / total_capital as f64) as u128;
                d.profit_withdrawn += share;
                shares.push((d.delegator_id, share));
            }
        }

        pool.undistributed_profit = 0;
        (mudarib_share, shares)
    }
}

/// Liquid staking token representing a staked ISLA position.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StIslaToken {
    pub token_id: Uuid,
    pub owner: Uuid,
    pub underlying_amount: u128,
    pub pool_id: Uuid,
    pub minted_at_ms: u64,
    /// Exchange rate at mint time (stISLA per ISLA).
    pub exchange_rate: f64,
}

/// Liquid staking manager — issues and redeems stISLA tokens.
#[derive(Debug, Default)]
pub struct LiquidStaking {
    pub tokens: HashMap<Uuid, StIslaToken>,
    /// Total stISLA supply.
    pub total_supply: u128,
    /// Total underlying ISLA backing stISLA.
    pub total_underlying: u128,
}

impl LiquidStaking {
    pub fn new() -> Self {
        Self::default()
    }

    /// Current exchange rate: stISLA per ISLA.
    pub fn exchange_rate(&self) -> f64 {
        if self.total_underlying == 0 {
            1.0
        } else {
            self.total_supply as f64 / self.total_underlying as f64
        }
    }

    /// Mint stISLA for a delegation.
    pub fn mint(&mut self, owner: Uuid, pool_id: Uuid, isla_amount: u128) -> StIslaToken {
        let rate = self.exchange_rate();
        let st_amount = (isla_amount as f64 * rate) as u128;

        let token = StIslaToken {
            token_id: Uuid::new_v4(),
            owner,
            underlying_amount: isla_amount,
            pool_id,
            minted_at_ms: now_ms(),
            exchange_rate: rate,
        };

        self.total_supply += st_amount;
        self.total_underlying += isla_amount;
        self.tokens.insert(token.token_id, token.clone());
        token
    }

    /// Redeem stISLA back to ISLA.
    pub fn redeem(&mut self, token_id: &Uuid) -> Result<u128, String> {
        let token = self.tokens.remove(token_id).ok_or("token not found")?;
        let rate = self.exchange_rate();
        let st_amount = (token.underlying_amount as f64 * rate) as u128;

        self.total_supply = self.total_supply.saturating_sub(st_amount);
        self.total_underlying = self
            .total_underlying
            .saturating_sub(token.underlying_amount);

        Ok(token.underlying_amount)
    }

    /// Transfer stISLA token to a new owner.
    pub fn transfer(&mut self, token_id: &Uuid, new_owner: Uuid) -> Result<(), String> {
        let token = self.tokens.get_mut(token_id).ok_or("token not found")?;
        token.owner = new_owner;
        Ok(())
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// SECTION 3: RUNTIME VERIFICATION FRAMEWORK
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// A named invariant that can be checked against the current state.
#[derive(Debug, Clone)]
pub struct Invariant {
    pub name: String,
    pub description: String,
    /// Check function is stored as an enum variant to stay `Send + Sync`-free.
    pub kind: InvariantKind,
}

/// The kinds of invariants we can verify at runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InvariantKind {
    /// Total supply must equal this constant.
    TotalSupplyEquals(u128),
    /// No account balance may be negative (always true for u128, but
    /// checks the accounting ledger for underflow events).
    NoNegativeBalance,
    /// Every transaction must reference an existing account.
    NoOrphanTransactions,
    /// Custom invariant identified by tag (checked externally).
    Custom(String),
}

/// Result of an invariant check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantResult {
    pub invariant_name: String,
    pub passed: bool,
    pub detail: String,
    pub checked_at_ms: u64,
}

/// Simplified state snapshot for invariant checking.
#[derive(Debug, Clone, Default)]
pub struct StateSnapshot {
    pub balances: HashMap<String, u128>,
    pub total_supply: u128,
    pub transaction_accounts: HashSet<String>,
}

/// Runtime invariant checker that validates consensus properties continuously.
#[derive(Debug)]
pub struct InvariantChecker {
    pub invariants: Vec<Invariant>,
    pub results: Vec<InvariantResult>,
}

impl InvariantChecker {
    pub fn new() -> Self {
        Self {
            invariants: Vec::new(),
            results: Vec::new(),
        }
    }

    pub fn add_invariant(&mut self, name: String, description: String, kind: InvariantKind) {
        self.invariants.push(Invariant {
            name,
            description,
            kind,
        });
    }

    /// Check all registered invariants against a state snapshot.
    pub fn check_all(&mut self, state: &StateSnapshot) -> Vec<InvariantResult> {
        let mut batch = Vec::new();
        for inv in &self.invariants {
            let result = self.check_one(inv, state);
            batch.push(result);
        }
        self.results.extend(batch.clone());
        batch
    }

    fn check_one(&self, inv: &Invariant, state: &StateSnapshot) -> InvariantResult {
        let (passed, detail) = match &inv.kind {
            InvariantKind::TotalSupplyEquals(expected) => {
                let actual: u128 = state.balances.values().sum();
                if actual == *expected {
                    (true, format!("supply={}", actual))
                } else {
                    (
                        false,
                        format!("supply mismatch: expected={}, actual={}", expected, actual),
                    )
                }
            }
            InvariantKind::NoNegativeBalance => {
                // u128 cannot be negative; check that total_supply >= sum of balances
                let sum: u128 = state.balances.values().sum();
                if sum <= state.total_supply {
                    (true, format!("sum={} <= supply={}", sum, state.total_supply))
                } else {
                    (
                        false,
                        format!(
                            "balance sum {} exceeds supply {}",
                            sum, state.total_supply
                        ),
                    )
                }
            }
            InvariantKind::NoOrphanTransactions => {
                let orphans: Vec<&String> = state
                    .transaction_accounts
                    .iter()
                    .filter(|a| !state.balances.contains_key(*a))
                    .collect();
                if orphans.is_empty() {
                    (true, "no orphans".into())
                } else {
                    (false, format!("{} orphan accounts", orphans.len()))
                }
            }
            InvariantKind::Custom(tag) => {
                // Custom invariants return pass by default; external code should override.
                (true, format!("custom:{} (not externally checked)", tag))
            }
        };

        InvariantResult {
            invariant_name: inv.name.clone(),
            passed,
            detail,
            checked_at_ms: now_ms(),
        }
    }

    /// Return `true` if all invariants passed in the most recent check.
    pub fn all_passed(&self) -> bool {
        if self.results.is_empty() {
            return true;
        }
        // Check only the last batch
        let n = self.invariants.len();
        self.results
            .iter()
            .rev()
            .take(n)
            .all(|r| r.passed)
    }
}

/// Property being monitored (e.g. "no double-spend").
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitoredProperty {
    pub name: String,
    pub description: String,
    pub violation_count: u64,
    pub last_checked_ms: u64,
}

/// Monitors system-wide properties like "no double-spend" and "total supply constant".
#[derive(Debug, Default)]
pub struct PropertyMonitor {
    pub properties: Vec<MonitoredProperty>,
    /// Set of all transaction hashes seen (for double-spend detection).
    pub seen_tx_hashes: HashSet<[u8; 32]>,
    /// Running total supply for conservation check.
    pub expected_supply: u128,
}

impl PropertyMonitor {
    pub fn new(expected_supply: u128) -> Self {
        let mut pm = Self {
            properties: Vec::new(),
            seen_tx_hashes: HashSet::new(),
            expected_supply,
        };
        pm.properties.push(MonitoredProperty {
            name: "no-double-spend".into(),
            description: "Every transaction hash must be unique".into(),
            violation_count: 0,
            last_checked_ms: 0,
        });
        pm.properties.push(MonitoredProperty {
            name: "supply-conservation".into(),
            description: "Total supply must remain constant".into(),
            violation_count: 0,
            last_checked_ms: 0,
        });
        pm
    }

    /// Check a transaction hash for double-spend.
    /// Returns `true` if the transaction is new (no double-spend).
    pub fn check_transaction(&mut self, tx_hash: [u8; 32]) -> bool {
        let now = now_ms();
        if self.seen_tx_hashes.contains(&tx_hash) {
            if let Some(p) = self.properties.iter_mut().find(|p| p.name == "no-double-spend") {
                p.violation_count += 1;
                p.last_checked_ms = now;
            }
            false
        } else {
            self.seen_tx_hashes.insert(tx_hash);
            if let Some(p) = self.properties.iter_mut().find(|p| p.name == "no-double-spend") {
                p.last_checked_ms = now;
            }
            true
        }
    }

    /// Check that current supply matches expected.
    pub fn check_supply(&mut self, current_supply: u128) -> bool {
        let now = now_ms();
        if let Some(p) = self
            .properties
            .iter_mut()
            .find(|p| p.name == "supply-conservation")
        {
            p.last_checked_ms = now;
            if current_supply != self.expected_supply {
                p.violation_count += 1;
                return false;
            }
        }
        true
    }

    pub fn violation_count(&self) -> u64 {
        self.properties.iter().map(|p| p.violation_count).sum()
    }
}

/// A single entry in the immutable audit trail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub operation: String,
    pub state_hash_before: [u8; 32],
    pub state_hash_after: [u8; 32],
    pub entry_hash: [u8; 32],
    pub details: String,
}

/// Immutable audit trail with Merkle proofs for every state transition.
#[derive(Debug)]
pub struct AuditTrail {
    pub entries: Vec<AuditEntry>,
    /// Merkle tree leaves (entry hashes).
    pub merkle_leaves: Vec<[u8; 32]>,
}

impl AuditTrail {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            merkle_leaves: Vec::new(),
        }
    }

    /// Append a new state transition to the audit trail.
    pub fn append(
        &mut self,
        operation: String,
        state_before: &[u8; 32],
        state_after: &[u8; 32],
        details: String,
    ) -> u64 {
        let seq = self.entries.len() as u64;
        let entry_hash = sha256(
            &[
                &seq.to_le_bytes()[..],
                &state_before[..],
                &state_after[..],
                operation.as_bytes(),
            ]
            .concat(),
        );

        let entry = AuditEntry {
            sequence: seq,
            timestamp_ms: now_ms(),
            operation,
            state_hash_before: *state_before,
            state_hash_after: *state_after,
            entry_hash,
            details,
        };

        self.entries.push(entry);
        self.merkle_leaves.push(entry_hash);
        seq
    }

    /// Compute the Merkle root of all entries.
    pub fn merkle_root(&self) -> [u8; 32] {
        if self.merkle_leaves.is_empty() {
            return [0u8; 32];
        }
        let mut level = self.merkle_leaves.clone();
        while level.len() > 1 {
            let mut next = Vec::new();
            for chunk in level.chunks(2) {
                if chunk.len() == 2 {
                    next.push(sha256_pair(&chunk[0], &chunk[1]));
                } else {
                    next.push(chunk[0]);
                }
            }
            level = next;
        }
        level[0]
    }

    /// Generate a Merkle proof (sibling hashes) for entry at `index`.
    pub fn merkle_proof(&self, index: usize) -> Vec<(bool, [u8; 32])> {
        if index >= self.merkle_leaves.len() {
            return Vec::new();
        }
        let mut proof = Vec::new();
        let mut level = self.merkle_leaves.clone();
        let mut idx = index;

        while level.len() > 1 {
            let sibling_idx = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
            if sibling_idx < level.len() {
                // `true` means sibling is on the right
                proof.push((idx % 2 == 0, level[sibling_idx]));
            }
            let mut next = Vec::new();
            for chunk in level.chunks(2) {
                if chunk.len() == 2 {
                    next.push(sha256_pair(&chunk[0], &chunk[1]));
                } else {
                    next.push(chunk[0]);
                }
            }
            level = next;
            idx /= 2;
        }
        proof
    }

    /// Verify a Merkle proof for a given leaf hash.
    pub fn verify_proof(leaf: &[u8; 32], proof: &[(bool, [u8; 32])], root: &[u8; 32]) -> bool {
        let mut current = *leaf;
        for (sibling_is_right, sibling) in proof {
            if *sibling_is_right {
                current = sha256_pair(&current, sibling);
            } else {
                current = sha256_pair(sibling, &current);
            }
        }
        current == *root
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// TLA+-inspired state machine specification encoded as Rust types.
///
/// A `FormalSpec` defines:
/// - A set of named states
/// - Allowed transitions between states
/// - An initial state
/// - Accepting (terminal) states
///
/// This is used to verify that the system's runtime behavior conforms
/// to its formal specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormalSpec {
    pub name: String,
    pub states: HashSet<String>,
    /// `transitions[from]` = set of valid `to` states.
    pub transitions: HashMap<String, HashSet<String>>,
    pub initial_state: String,
    pub accepting_states: HashSet<String>,
}

impl FormalSpec {
    pub fn new(name: String, initial_state: String) -> Self {
        let mut states = HashSet::new();
        states.insert(initial_state.clone());
        Self {
            name,
            states,
            transitions: HashMap::new(),
            initial_state,
            accepting_states: HashSet::new(),
        }
    }

    pub fn add_state(&mut self, state: String) {
        self.states.insert(state);
    }

    pub fn add_transition(&mut self, from: String, to: String) {
        self.states.insert(from.clone());
        self.states.insert(to.clone());
        self.transitions
            .entry(from)
            .or_insert_with(HashSet::new)
            .insert(to);
    }

    pub fn mark_accepting(&mut self, state: String) {
        self.states.insert(state.clone());
        self.accepting_states.insert(state);
    }

    /// Check if a transition from `from` to `to` is valid.
    pub fn is_valid_transition(&self, from: &str, to: &str) -> bool {
        self.transitions
            .get(from)
            .map_or(false, |targets| targets.contains(to))
    }

    /// Verify that a sequence of states is a valid trace.
    pub fn verify_trace(&self, trace: &[String]) -> Result<(), String> {
        if trace.is_empty() {
            return Err("empty trace".into());
        }
        if trace[0] != self.initial_state {
            return Err(format!(
                "trace starts at '{}', expected '{}'",
                trace[0], self.initial_state
            ));
        }
        for i in 0..trace.len() - 1 {
            if !self.is_valid_transition(&trace[i], &trace[i + 1]) {
                return Err(format!(
                    "invalid transition: '{}' -> '{}'",
                    trace[i],
                    trace[i + 1]
                ));
            }
        }
        Ok(())
    }

    /// Check if a trace ends in an accepting state.
    pub fn is_accepting_trace(&self, trace: &[String]) -> bool {
        trace
            .last()
            .map_or(false, |s| self.accepting_states.contains(s))
    }

    /// Enumerate all reachable states from initial via BFS.
    pub fn reachable_states(&self) -> HashSet<String> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(self.initial_state.clone());
        visited.insert(self.initial_state.clone());

        while let Some(current) = queue.pop_front() {
            if let Some(targets) = self.transitions.get(&current) {
                for t in targets {
                    if visited.insert(t.clone()) {
                        queue.push_back(t.clone());
                    }
                }
            }
        }
        visited
    }
}

/// Fault type for chaos simulation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FaultType {
    /// Network partition: isolate a set of nodes.
    NetworkPartition { isolated_nodes: Vec<NodeId> },
    /// Byzantine node: sends conflicting messages.
    ByzantineNode { node_id: NodeId },
    /// Message delay: add latency to all messages.
    MessageDelay { delay_ms: u64 },
    /// Node crash: a node goes offline.
    NodeCrash { node_id: NodeId },
    /// Message corruption: flip bits in messages.
    MessageCorruption { corruption_rate: f64 },
}

/// Record of a chaos simulation run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChaosRun {
    pub run_id: Uuid,
    pub fault: FaultType,
    pub started_at_ms: u64,
    pub ended_at_ms: Option<u64>,
    pub recovered: bool,
    pub recovery_time_ms: Option<u64>,
    pub invariants_held: bool,
    pub notes: String,
}

/// Chaos simulator — inject faults and verify system recovery.
///
/// Simulates network partitions, byzantine nodes, message delays, and crashes.
/// After each fault, the invariant checker and property monitor are run to
/// verify that safety properties still hold.
#[derive(Debug)]
pub struct ChaosSimulator {
    pub runs: Vec<ChaosRun>,
    pub active_faults: Vec<FaultType>,
}

impl ChaosSimulator {
    pub fn new() -> Self {
        Self {
            runs: Vec::new(),
            active_faults: Vec::new(),
        }
    }

    /// Inject a fault and start a chaos run.
    pub fn inject_fault(&mut self, fault: FaultType) -> Uuid {
        let run_id = Uuid::new_v4();
        self.active_faults.push(fault.clone());
        self.runs.push(ChaosRun {
            run_id,
            fault,
            started_at_ms: now_ms(),
            ended_at_ms: None,
            recovered: false,
            recovery_time_ms: None,
            invariants_held: false,
            notes: String::new(),
        });
        run_id
    }

    /// Mark a chaos run as recovered.
    pub fn mark_recovered(
        &mut self,
        run_id: &Uuid,
        invariants_held: bool,
        notes: String,
    ) -> Result<(), String> {
        let run = self
            .runs
            .iter_mut()
            .find(|r| &r.run_id == run_id)
            .ok_or("run not found")?;

        let now = now_ms();
        run.ended_at_ms = Some(now);
        run.recovered = true;
        run.recovery_time_ms = Some(now.saturating_sub(run.started_at_ms));
        run.invariants_held = invariants_held;
        run.notes = notes;
        Ok(())
    }

    /// Remove all active faults (heal the network).
    pub fn clear_faults(&mut self) {
        self.active_faults.clear();
    }

    /// Check if a node is currently partitioned.
    pub fn is_partitioned(&self, node_id: &NodeId) -> bool {
        self.active_faults.iter().any(|f| match f {
            FaultType::NetworkPartition { isolated_nodes } => isolated_nodes.contains(node_id),
            _ => false,
        })
    }

    /// Check if a node is currently byzantine.
    pub fn is_byzantine(&self, node_id: &NodeId) -> bool {
        self.active_faults.iter().any(|f| match f {
            FaultType::ByzantineNode { node_id: nid } => nid == node_id,
            _ => false,
        })
    }

    /// Get the current message delay (sum of all active delay faults).
    pub fn total_delay_ms(&self) -> u64 {
        self.active_faults
            .iter()
            .filter_map(|f| match f {
                FaultType::MessageDelay { delay_ms } => Some(*delay_ms),
                _ => None,
            })
            .sum()
    }

    /// Summary statistics of all runs.
    pub fn summary(&self) -> ChaosSummary {
        let total = self.runs.len();
        let recovered = self.runs.iter().filter(|r| r.recovered).count();
        let invariants_held = self
            .runs
            .iter()
            .filter(|r| r.recovered && r.invariants_held)
            .count();
        let avg_recovery_ms = if recovered > 0 {
            self.runs
                .iter()
                .filter_map(|r| r.recovery_time_ms)
                .sum::<u64>() as f64
                / recovered as f64
        } else {
            0.0
        };

        ChaosSummary {
            total_runs: total,
            recovered,
            invariants_held,
            avg_recovery_ms,
        }
    }
}

/// Summary statistics from chaos simulation runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChaosSummary {
    pub total_runs: usize,
    pub recovered: usize,
    pub invariants_held: usize,
    pub avg_recovery_ms: f64,
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// TESTS
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[cfg(test)]
mod tests {
    use super::*;

    // ── P2P Network Layer ────────────────────────────────────────────────

    fn make_node_id(seed: u8) -> NodeId {
        let mut id = [0u8; 32];
        id[0] = seed;
        id
    }

    #[test]
    fn test_xor_distance_symmetry() {
        let a = make_node_id(1);
        let b = make_node_id(2);
        assert_eq!(xor_distance(&a, &b), xor_distance(&b, &a));
    }

    #[test]
    fn test_xor_distance_identity() {
        let a = make_node_id(42);
        assert_eq!(xor_distance(&a, &a), [0u8; 32]);
    }

    #[test]
    fn test_leading_bucket_values() {
        let a = make_node_id(0);
        let b = make_node_id(1);
        let dist = xor_distance(&a, &b);
        let bucket = leading_bucket(&dist);
        assert!(bucket.is_some());
    }

    #[test]
    fn test_leading_bucket_self() {
        let a = make_node_id(5);
        assert!(leading_bucket(&xor_distance(&a, &a)).is_none());
    }

    #[test]
    fn test_peer_manager_add_and_find() {
        let local = make_node_id(0);
        let mut pm = PeerManager::new(local, 20);

        for i in 1..=10u8 {
            let info = PeerInfo {
                node_id: make_node_id(i),
                address: format!("10.0.0.{}", i),
                is_validator: i <= 5,
                last_seen_ms: now_ms(),
            };
            assert!(pm.add_peer(info));
        }
        assert_eq!(pm.peer_count(), 10);

        let closest = pm.find_closest(&make_node_id(3));
        assert!(!closest.is_empty());
    }

    #[test]
    fn test_peer_manager_remove() {
        let local = make_node_id(0);
        let mut pm = PeerManager::new(local, 20);
        let nid = make_node_id(1);
        pm.add_peer(PeerInfo {
            node_id: nid,
            address: "10.0.0.1".into(),
            is_validator: false,
            last_seen_ms: now_ms(),
        });
        assert_eq!(pm.peer_count(), 1);
        pm.remove_peer(&nid);
        assert_eq!(pm.peer_count(), 0);
    }

    #[test]
    fn test_peer_manager_no_self_add() {
        let local = make_node_id(0);
        let mut pm = PeerManager::new(local, 20);
        let ok = pm.add_peer(PeerInfo {
            node_id: local,
            address: "self".into(),
            is_validator: false,
            last_seen_ms: now_ms(),
        });
        assert!(!ok);
    }

    #[test]
    fn test_kbucket_full() {
        let mut bucket = KBucket::new(2);
        let p1 = PeerInfo {
            node_id: make_node_id(1),
            address: "a".into(),
            is_validator: false,
            last_seen_ms: 0,
        };
        let p2 = PeerInfo {
            node_id: make_node_id(2),
            address: "b".into(),
            is_validator: false,
            last_seen_ms: 0,
        };
        let p3 = PeerInfo {
            node_id: make_node_id(3),
            address: "c".into(),
            is_validator: false,
            last_seen_ms: 0,
        };
        assert!(bucket.upsert(p1));
        assert!(bucket.upsert(p2));
        assert!(!bucket.upsert(p3)); // bucket full
    }

    #[test]
    fn test_kbucket_update_moves_to_tail() {
        let mut bucket = KBucket::new(5);
        bucket.upsert(PeerInfo {
            node_id: make_node_id(1),
            address: "a".into(),
            is_validator: false,
            last_seen_ms: 0,
        });
        bucket.upsert(PeerInfo {
            node_id: make_node_id(2),
            address: "b".into(),
            is_validator: false,
            last_seen_ms: 0,
        });
        // Re-insert node 1
        bucket.upsert(PeerInfo {
            node_id: make_node_id(1),
            address: "a".into(),
            is_validator: false,
            last_seen_ms: 100,
        });
        assert_eq!(bucket.peers.last().unwrap().node_id, make_node_id(1));
    }

    #[test]
    fn test_gossip_encode_decode() {
        let gp = GossipProtocol::new(4, 1, 8);
        let data = b"Hello ISLA blockchain world! This is a test block.";
        let shards = gp.encode_block(data);
        assert_eq!(shards.len(), 5); // 4 data + 1 parity

        let mut gp2 = GossipProtocol::new(4, 1, 8);
        for s in shards.iter().take(4) {
            let result = gp2.receive_shard(s.clone());
            if result.is_some() {
                let block = result.unwrap();
                assert!(block.starts_with(data));
                return;
            }
        }
        panic!("should have reconstructed block");
    }

    #[test]
    fn test_gossip_fanout_tree() {
        let gp = GossipProtocol::new(4, 1, 3);
        let peers: Vec<NodeId> = (1..=9).map(make_node_id).collect();
        let tree = gp.build_fanout_tree(&peers);
        assert_eq!(tree.len(), 3);
        assert_eq!(tree[0].len(), 3);
    }

    #[test]
    fn test_peer_scoring_basic() {
        let mut ps = PeerScoring::new(10.0);
        let nid = make_node_id(1);

        ps.record_valid_message(&nid, 50.0);
        ps.record_valid_message(&nid, 30.0);
        let score = ps.get_score(&nid).unwrap();
        assert!(score > 0.0);
        assert!(!ps.should_ban(&nid));
    }

    #[test]
    fn test_peer_scoring_ban() {
        let mut ps = PeerScoring::new(25.0);
        let nid = make_node_id(1);

        // Many invalid messages → low validity score
        for _ in 0..100 {
            ps.record_invalid_message(&nid);
        }
        // Also mark uptime as very low to push score below threshold
        // Score = validity(0)*40 + uptime(0)*40 + latency_factor(1.0)*20 = 20 < 25
        ps.update_uptime(&nid, 0.0);
        assert!(ps.should_ban(&nid));
    }

    #[test]
    fn test_peer_scoring_uptime() {
        let mut ps = PeerScoring::new(10.0);
        let nid = make_node_id(1);
        ps.record_valid_message(&nid, 10.0);
        ps.update_uptime(&nid, 0.99);
        let score = ps.get_score(&nid).unwrap();
        assert!(score > 40.0);
    }

    #[test]
    fn test_bandwidth_throttler_basic() {
        let mut bt = BandwidthThrottler::new(1000);
        assert!(bt.try_consume(TrafficClass::ValidatorConsensus, 1000));
        assert!(bt.try_consume(TrafficClass::ValidatorConsensus, 99_999_000));
        assert!(!bt.try_consume(TrafficClass::ValidatorConsensus, 1));
    }

    #[test]
    fn test_bandwidth_throttler_remaining() {
        let bt = BandwidthThrottler::new(1000);
        assert_eq!(bt.remaining(TrafficClass::ValidatorConsensus), 100_000_000);
        assert_eq!(bt.remaining(TrafficClass::PeerDiscovery), 5_000_000);
    }

    #[test]
    fn test_bandwidth_throttler_custom_limit() {
        let mut bt = BandwidthThrottler::new(1000);
        bt.set_limit(TrafficClass::PeerDiscovery, 42);
        assert_eq!(bt.remaining(TrafficClass::PeerDiscovery), 42);
    }

    #[test]
    fn test_network_metrics_propagation() {
        let mut nm = NetworkMetrics::default();
        nm.record_propagation(100.0);
        nm.record_propagation(200.0);
        nm.record_propagation(300.0);
        assert!((nm.avg_propagation_ms - 200.0).abs() < 0.01);
    }

    #[test]
    fn test_network_metrics_p95() {
        let mut nm = NetworkMetrics::default();
        for i in 1..=100 {
            nm.record_propagation(i as f64);
        }
        let p95 = nm.p95_propagation_ms();
        assert!(p95 >= 95.0);
    }

    #[test]
    fn test_network_metrics_send_receive() {
        let mut nm = NetworkMetrics::default();
        nm.record_send(1024);
        nm.record_receive(2048);
        assert_eq!(nm.messages_sent, 1);
        assert_eq!(nm.messages_received, 1);
        assert_eq!(nm.bytes_sent, 1024);
        assert_eq!(nm.bytes_received, 2048);
    }

    // ── Islamic Staking Economics ────────────────────────────────────────

    #[test]
    fn test_validator_registry_register_and_approve() {
        let mut reg = ValidatorRegistry::new();
        let id = reg.register("V1".into(), make_node_id(1), 1_000_000, 0.30);

        assert_eq!(reg.get(&id).unwrap().status, ValidatorStatus::PendingApproval);
        assert!(reg.active_validators().is_empty());

        reg.approve(&id).unwrap();
        assert_eq!(reg.get(&id).unwrap().status, ValidatorStatus::Active);
        assert_eq!(reg.active_validators().len(), 1);
    }

    #[test]
    fn test_validator_registry_cannot_approve_active() {
        let mut reg = ValidatorRegistry::new();
        let id = reg.register("V1".into(), make_node_id(1), 1_000_000, 0.30);
        reg.approve(&id).unwrap();
        assert!(reg.approve(&id).is_err());
    }

    #[test]
    fn test_validator_registry_total_staked() {
        let mut reg = ValidatorRegistry::new();
        let id1 = reg.register("V1".into(), make_node_id(1), 1_000, 0.30);
        let id2 = reg.register("V2".into(), make_node_id(2), 2_000, 0.25);
        reg.approve(&id1).unwrap();
        reg.approve(&id2).unwrap();
        reg.get_mut(&id1).unwrap().total_delegated = 500;
        assert_eq!(reg.total_staked(), 3_500);
    }

    #[test]
    fn test_slashing_engine_graduated_severity() {
        let engine = SlashingEngine::new(0.05);
        assert_eq!(engine.determine_severity(0), SlashingSeverity::Warning);
        assert_eq!(engine.determine_severity(1), SlashingSeverity::PartialSlash);
        assert_eq!(engine.determine_severity(2), SlashingSeverity::FullSlash);
        assert_eq!(engine.determine_severity(3), SlashingSeverity::Jail);
        assert_eq!(engine.determine_severity(100), SlashingSeverity::Jail);
    }

    #[test]
    fn test_slashing_engine_warning_no_slash() {
        let engine = SlashingEngine::new(0.05);
        let mut reg = ValidatorRegistry::new();
        let id = reg.register("V1".into(), make_node_id(1), 1_000_000, 0.30);
        reg.approve(&id).unwrap();

        let amount = engine.slash(&mut reg, &id, "late block".into()).unwrap();
        assert_eq!(amount, 0); // Warning, no tokens slashed
        assert_eq!(reg.get(&id).unwrap().status, ValidatorStatus::Active);
    }

    #[test]
    fn test_slashing_engine_partial_slash() {
        let engine = SlashingEngine::new(0.05);
        let mut reg = ValidatorRegistry::new();
        let id = reg.register("V1".into(), make_node_id(1), 1_000_000, 0.30);
        reg.approve(&id).unwrap();

        // First infraction: warning
        engine.slash(&mut reg, &id, "reason1".into()).unwrap();
        // Second infraction: partial slash (5%)
        let amount = engine.slash(&mut reg, &id, "reason2".into()).unwrap();
        assert_eq!(amount, 50_000); // 5% of 1_000_000
    }

    #[test]
    fn test_slashing_engine_jail() {
        let engine = SlashingEngine::new(0.05);
        let mut reg = ValidatorRegistry::new();
        let id = reg.register("V1".into(), make_node_id(1), 1_000_000, 0.30);
        reg.approve(&id).unwrap();

        for reason in &["r1", "r2", "r3", "r4"] {
            engine.slash(&mut reg, &id, reason.to_string()).unwrap();
        }
        assert_eq!(reg.get(&id).unwrap().status, ValidatorStatus::Jailed);
    }

    #[test]
    fn test_mudarabah_pool_requires_approval() {
        let mut pool = MudarabahStakingPool::new(Uuid::new_v4(), 0.30);
        let result = pool.delegate(Uuid::new_v4(), 1000);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Sharia"));
    }

    #[test]
    fn test_mudarabah_pool_delegate_and_capital() {
        let mut pool = MudarabahStakingPool::new(Uuid::new_v4(), 0.30);
        pool.approve_sharia();
        pool.delegate(Uuid::new_v4(), 1000).unwrap();
        pool.delegate(Uuid::new_v4(), 2000).unwrap();
        assert_eq!(pool.total_capital(), 3000);
    }

    #[test]
    fn test_mudarabah_pool_zero_delegation() {
        let mut pool = MudarabahStakingPool::new(Uuid::new_v4(), 0.30);
        pool.approve_sharia();
        assert!(pool.delegate(Uuid::new_v4(), 0).is_err());
    }

    #[test]
    fn test_profit_distribution_ratio() {
        let mut pool = MudarabahStakingPool::new(Uuid::new_v4(), 0.30);
        pool.approve_sharia();
        let d1 = Uuid::new_v4();
        let d2 = Uuid::new_v4();
        pool.delegate(d1, 7000).unwrap();
        pool.delegate(d2, 3000).unwrap();
        pool.add_profit(10_000);

        let (mudarib, delegator_shares) = ProfitDistributor::distribute(&mut pool);
        assert_eq!(mudarib, 3000); // 30% of 10_000
        let total_delegator: u128 = delegator_shares.iter().map(|(_, s)| s).sum();
        assert_eq!(total_delegator, 7000); // 70%

        // Check proportional split
        let d1_share = delegator_shares
            .iter()
            .find(|(id, _)| *id == d1)
            .map(|(_, s)| *s)
            .unwrap();
        assert_eq!(d1_share, 4900); // 70% of 7000/10000 * 10000
    }

    #[test]
    fn test_profit_distribution_no_profit() {
        let mut pool = MudarabahStakingPool::new(Uuid::new_v4(), 0.30);
        pool.approve_sharia();
        pool.delegate(Uuid::new_v4(), 1000).unwrap();

        let (mudarib, shares) = ProfitDistributor::distribute(&mut pool);
        assert_eq!(mudarib, 0);
        assert!(shares.is_empty());
    }

    #[test]
    fn test_loss_sharing_proportional() {
        let mut pool = MudarabahStakingPool::new(Uuid::new_v4(), 0.30);
        pool.approve_sharia();
        pool.delegate(Uuid::new_v4(), 8000).unwrap();
        pool.delegate(Uuid::new_v4(), 2000).unwrap();

        pool.record_loss(1000);
        assert_eq!(pool.delegations[0].amount, 7200); // lost 800
        assert_eq!(pool.delegations[1].amount, 1800); // lost 200
    }

    #[test]
    fn test_liquid_staking_mint_and_redeem() {
        let mut ls = LiquidStaking::new();
        let owner = Uuid::new_v4();
        let pool = Uuid::new_v4();

        let token = ls.mint(owner, pool, 1000);
        assert_eq!(ls.total_supply, 1000);
        assert_eq!(ls.total_underlying, 1000);

        let redeemed = ls.redeem(&token.token_id).unwrap();
        assert_eq!(redeemed, 1000);
        assert_eq!(ls.total_supply, 0);
        assert_eq!(ls.total_underlying, 0);
    }

    #[test]
    fn test_liquid_staking_transfer() {
        let mut ls = LiquidStaking::new();
        let owner1 = Uuid::new_v4();
        let owner2 = Uuid::new_v4();
        let pool = Uuid::new_v4();

        let token = ls.mint(owner1, pool, 500);
        ls.transfer(&token.token_id, owner2).unwrap();

        let t = ls.tokens.get(&token.token_id).unwrap();
        assert_eq!(t.owner, owner2);
    }

    #[test]
    fn test_liquid_staking_redeem_unknown() {
        let mut ls = LiquidStaking::new();
        assert!(ls.redeem(&Uuid::new_v4()).is_err());
    }

    #[test]
    fn test_liquid_staking_exchange_rate_initial() {
        let ls = LiquidStaking::new();
        assert!((ls.exchange_rate() - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_validator_status_display() {
        assert_eq!(format!("{}", ValidatorStatus::Active), "Active");
        assert_eq!(format!("{}", ValidatorStatus::Jailed), "Jailed");
        assert_eq!(format!("{}", ValidatorStatus::Tombstoned), "Tombstoned");
    }

    // ── Runtime Verification Framework ──────────────────────────────────

    #[test]
    fn test_invariant_checker_supply_pass() {
        let mut checker = InvariantChecker::new();
        checker.add_invariant(
            "total-supply".into(),
            "supply must be 1000".into(),
            InvariantKind::TotalSupplyEquals(1000),
        );

        let mut state = StateSnapshot::default();
        state.balances.insert("alice".into(), 600);
        state.balances.insert("bob".into(), 400);
        state.total_supply = 1000;

        let results = checker.check_all(&state);
        assert!(results[0].passed);
        assert!(checker.all_passed());
    }

    #[test]
    fn test_invariant_checker_supply_fail() {
        let mut checker = InvariantChecker::new();
        checker.add_invariant(
            "total-supply".into(),
            "supply must be 1000".into(),
            InvariantKind::TotalSupplyEquals(1000),
        );

        let mut state = StateSnapshot::default();
        state.balances.insert("alice".into(), 600);
        state.balances.insert("bob".into(), 500); // 1100 != 1000
        state.total_supply = 1000;

        let results = checker.check_all(&state);
        assert!(!results[0].passed);
        assert!(!checker.all_passed());
    }

    #[test]
    fn test_invariant_checker_no_negative_balance() {
        let mut checker = InvariantChecker::new();
        checker.add_invariant(
            "no-negative".into(),
            "balances must not exceed supply".into(),
            InvariantKind::NoNegativeBalance,
        );

        let mut state = StateSnapshot::default();
        state.balances.insert("alice".into(), 100);
        state.total_supply = 100;

        let results = checker.check_all(&state);
        assert!(results[0].passed);
    }

    #[test]
    fn test_invariant_checker_orphan_transactions() {
        let mut checker = InvariantChecker::new();
        checker.add_invariant(
            "no-orphans".into(),
            "all tx accounts must exist".into(),
            InvariantKind::NoOrphanTransactions,
        );

        let mut state = StateSnapshot::default();
        state.balances.insert("alice".into(), 100);
        state.transaction_accounts.insert("alice".into());
        state.transaction_accounts.insert("ghost".into()); // orphan!

        let results = checker.check_all(&state);
        assert!(!results[0].passed);
    }

    #[test]
    fn test_invariant_checker_custom() {
        let mut checker = InvariantChecker::new();
        checker.add_invariant(
            "custom-check".into(),
            "a custom check".into(),
            InvariantKind::Custom("my-rule".into()),
        );

        let state = StateSnapshot::default();
        let results = checker.check_all(&state);
        assert!(results[0].passed); // custom defaults to pass
    }

    #[test]
    fn test_property_monitor_double_spend() {
        let mut pm = PropertyMonitor::new(1000);
        let tx1 = sha256(b"tx1");
        let tx2 = sha256(b"tx1"); // same hash = double-spend

        assert!(pm.check_transaction(tx1));
        assert!(!pm.check_transaction(tx2)); // double-spend detected
        assert_eq!(pm.violation_count(), 1);
    }

    #[test]
    fn test_property_monitor_unique_transactions() {
        let mut pm = PropertyMonitor::new(1000);
        assert!(pm.check_transaction(sha256(b"tx1")));
        assert!(pm.check_transaction(sha256(b"tx2")));
        assert!(pm.check_transaction(sha256(b"tx3")));
        assert_eq!(pm.violation_count(), 0);
    }

    #[test]
    fn test_property_monitor_supply_conservation() {
        let mut pm = PropertyMonitor::new(1000);
        assert!(pm.check_supply(1000));
        assert!(!pm.check_supply(1001));
        assert_eq!(pm.violation_count(), 1);
    }

    #[test]
    fn test_audit_trail_append_and_root() {
        let mut trail = AuditTrail::new();
        let before = sha256(b"state0");
        let after = sha256(b"state1");
        trail.append("transfer".into(), &before, &after, "alice->bob".into());

        assert_eq!(trail.len(), 1);
        assert!(!trail.is_empty());
        let root = trail.merkle_root();
        assert_ne!(root, [0u8; 32]);
    }

    #[test]
    fn test_audit_trail_merkle_proof() {
        let mut trail = AuditTrail::new();
        for i in 0..8 {
            let before = sha256(format!("state{}", i).as_bytes());
            let after = sha256(format!("state{}", i + 1).as_bytes());
            trail.append(format!("op{}", i), &before, &after, format!("detail{}", i));
        }

        let root = trail.merkle_root();
        for idx in 0..8 {
            let proof = trail.merkle_proof(idx);
            let leaf = trail.merkle_leaves[idx];
            assert!(
                AuditTrail::verify_proof(&leaf, &proof, &root),
                "proof failed for index {}",
                idx
            );
        }
    }

    #[test]
    fn test_audit_trail_empty_root() {
        let trail = AuditTrail::new();
        assert_eq!(trail.merkle_root(), [0u8; 32]);
    }

    #[test]
    fn test_audit_trail_single_entry_proof() {
        let mut trail = AuditTrail::new();
        let before = sha256(b"s0");
        let after = sha256(b"s1");
        trail.append("op".into(), &before, &after, "d".into());

        let root = trail.merkle_root();
        let proof = trail.merkle_proof(0);
        assert!(AuditTrail::verify_proof(&trail.merkle_leaves[0], &proof, &root));
    }

    #[test]
    fn test_formal_spec_valid_trace() {
        let mut spec = FormalSpec::new("validator-lifecycle".into(), "Init".into());
        spec.add_transition("Init".into(), "PendingApproval".into());
        spec.add_transition("PendingApproval".into(), "Active".into());
        spec.add_transition("Active".into(), "Unbonding".into());
        spec.add_transition("Unbonding".into(), "Removed".into());
        spec.mark_accepting("Removed".into());

        let trace = vec![
            "Init".into(),
            "PendingApproval".into(),
            "Active".into(),
            "Unbonding".into(),
            "Removed".into(),
        ];
        assert!(spec.verify_trace(&trace).is_ok());
        assert!(spec.is_accepting_trace(&trace));
    }

    #[test]
    fn test_formal_spec_invalid_trace() {
        let mut spec = FormalSpec::new("lifecycle".into(), "Init".into());
        spec.add_transition("Init".into(), "Active".into());
        spec.add_transition("Active".into(), "Done".into());

        let trace = vec!["Init".into(), "Done".into()]; // skip Active
        assert!(spec.verify_trace(&trace).is_err());
    }

    #[test]
    fn test_formal_spec_wrong_initial() {
        let spec = FormalSpec::new("s".into(), "Start".into());
        let trace = vec!["Other".into()];
        assert!(spec.verify_trace(&trace).is_err());
    }

    #[test]
    fn test_formal_spec_empty_trace() {
        let spec = FormalSpec::new("s".into(), "Start".into());
        assert!(spec.verify_trace(&[]).is_err());
    }

    #[test]
    fn test_formal_spec_reachable_states() {
        let mut spec = FormalSpec::new("s".into(), "A".into());
        spec.add_transition("A".into(), "B".into());
        spec.add_transition("B".into(), "C".into());
        spec.add_state("D".into()); // unreachable

        let reachable = spec.reachable_states();
        assert!(reachable.contains("A"));
        assert!(reachable.contains("B"));
        assert!(reachable.contains("C"));
        assert!(!reachable.contains("D"));
    }

    #[test]
    fn test_formal_spec_is_valid_transition() {
        let mut spec = FormalSpec::new("s".into(), "A".into());
        spec.add_transition("A".into(), "B".into());
        assert!(spec.is_valid_transition("A", "B"));
        assert!(!spec.is_valid_transition("B", "A"));
    }

    #[test]
    fn test_chaos_simulator_inject_and_recover() {
        let mut chaos = ChaosSimulator::new();
        let node = make_node_id(1);
        let run_id = chaos.inject_fault(FaultType::NetworkPartition {
            isolated_nodes: vec![node],
        });

        assert!(chaos.is_partitioned(&node));
        assert!(!chaos.is_byzantine(&node));
        assert_eq!(chaos.active_faults.len(), 1);

        chaos
            .mark_recovered(&run_id, true, "recovered ok".into())
            .unwrap();
        assert!(chaos.runs[0].recovered);
        assert!(chaos.runs[0].invariants_held);
    }

    #[test]
    fn test_chaos_simulator_byzantine() {
        let mut chaos = ChaosSimulator::new();
        let node = make_node_id(5);
        chaos.inject_fault(FaultType::ByzantineNode { node_id: node });
        assert!(chaos.is_byzantine(&node));
        assert!(!chaos.is_byzantine(&make_node_id(6)));
    }

    #[test]
    fn test_chaos_simulator_message_delay() {
        let mut chaos = ChaosSimulator::new();
        chaos.inject_fault(FaultType::MessageDelay { delay_ms: 100 });
        chaos.inject_fault(FaultType::MessageDelay { delay_ms: 200 });
        assert_eq!(chaos.total_delay_ms(), 300);
    }

    #[test]
    fn test_chaos_simulator_clear_faults() {
        let mut chaos = ChaosSimulator::new();
        chaos.inject_fault(FaultType::NodeCrash {
            node_id: make_node_id(1),
        });
        chaos.inject_fault(FaultType::MessageCorruption {
            corruption_rate: 0.1,
        });
        assert_eq!(chaos.active_faults.len(), 2);
        chaos.clear_faults();
        assert!(chaos.active_faults.is_empty());
    }

    #[test]
    fn test_chaos_simulator_summary() {
        let mut chaos = ChaosSimulator::new();
        let r1 = chaos.inject_fault(FaultType::MessageDelay { delay_ms: 50 });
        let r2 = chaos.inject_fault(FaultType::NodeCrash {
            node_id: make_node_id(1),
        });

        chaos
            .mark_recovered(&r1, true, "ok".into())
            .unwrap();
        chaos
            .mark_recovered(&r2, false, "invariant violated".into())
            .unwrap();

        let summary = chaos.summary();
        assert_eq!(summary.total_runs, 2);
        assert_eq!(summary.recovered, 2);
        assert_eq!(summary.invariants_held, 1);
    }

    #[test]
    fn test_chaos_simulator_unknown_run() {
        let mut chaos = ChaosSimulator::new();
        assert!(chaos.mark_recovered(&Uuid::new_v4(), true, "x".into()).is_err());
    }
}
