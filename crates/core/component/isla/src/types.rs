//! ISLA types for cnidarium storage.
//!
//! These types are serialized to JSON and stored in the JMT.
//! In a production deployment, these would be protobuf-encoded
//! for wire-format efficiency.

use serde::{Deserialize, Serialize};

/// Account balance entry stored in the JMT.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredBalance {
    pub amount: u128,
}

/// KYC verification level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KycLevel {
    None = 0,
    Basic = 1,
    Enhanced = 2,
    Full = 3,
    Institutional = 4,
}

impl Default for KycLevel {
    fn default() -> Self {
        Self::None
    }
}

/// Stored KYC level for an account.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredKyc {
    pub level: KycLevel,
}

/// Stored nonce for an account.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredNonce {
    pub value: u64,
}

/// Stored frozen flag for an account.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredFrozen {
    pub frozen: bool,
}

/// A token class stored in the JMT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTokenClass {
    pub id: String,
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub total_supply: u128,
    pub max_supply: u128,
    pub issuer: String,
    pub mintable: bool,
    pub burnable: bool,
    pub pausable: bool,
    pub paused: bool,
}

/// ISLA chain parameters (governance-adjustable).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IslaParams {
    /// Fee denomination.
    pub fee_denom: String,
    /// Minimum gas price.
    pub min_gas_price: u128,
    /// Risk guard whale threshold.
    pub risk_whale_threshold: u128,
    /// Max transactions per address per hour.
    pub risk_max_tx_per_hour: u32,
}

impl Default for IslaParams {
    fn default() -> Self {
        Self {
            fee_denom: "uisla".to_string(),
            min_gas_price: 1,
            risk_whale_threshold: 10_000_000_000,
            risk_max_tx_per_hour: 100,
        }
    }
}

/// Genesis state for the ISLA component.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IslaGenesisContent {
    /// Chain parameters.
    pub params: IslaParams,
    /// Pre-funded accounts: (address, Vec<(denom, amount)>).
    pub funded_accounts: Vec<(String, Vec<(String, u128)>)>,
    /// Initial token classes.
    pub token_classes: Vec<StoredTokenClass>,
}

/// Stored exchange market in the JMT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMarket {
    pub id: String,
    pub base_denom: String,
    pub quote_denom: String,
    pub min_order_size: u128,
    pub tick_size: u128,
    pub lot_size: u128,
    pub maker_fee_bps: u32,
    pub taker_fee_bps: u32,
    pub active: bool,
    pub total_trades: u64,
    pub total_volume: u128,
}

/// Stored ITO/ICO offering in the JMT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOffering {
    pub id: String,
    pub token_id: String,
    pub price_per_token: u128,
    pub payment_denom: String,
    pub hard_cap: u128,
    pub soft_cap: u128,
    pub tokens_sold: u128,
    pub payment_collected: u128,
    pub start_time: i64,
    pub end_time: i64,
    pub status: String,
    pub vesting_cliff_secs: u64,
    pub vesting_duration_secs: u64,
    pub tge_unlock_pct: u8,
}

/// Stored RWA asset in the JMT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRwaAsset {
    pub id: String,
    pub name: String,
    pub asset_class: String,
    pub token_denom: String,
    pub total_supply: u128,
    pub issued_supply: u128,
    pub face_value_usd_cents: u128,
    pub nav_per_token: u128,
    pub status: String,
}

/// Stored vAMM launch pool in the JMT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredLaunchPool {
    pub id: String,
    pub token_denom: String,
    pub payment_denom: String,
    pub total_tokens: u128,
    pub tokens_sold: u128,
    pub payment_collected: u128,
    pub floor_price: u128,
    pub ceiling_price: u128,
    pub curve_type: String,
    pub start_time: i64,
    pub end_time: i64,
    pub status: String,
}

impl Default for IslaGenesisContent {
    fn default() -> Self {
        Self {
            params: IslaParams::default(),
            funded_accounts: Vec::new(),
            token_classes: vec![
                StoredTokenClass {
                    id: "uisla".to_string(),
                    name: "ISLA".to_string(),
                    symbol: "ISLA".to_string(),
                    decimals: 6,
                    total_supply: 1_000_000_000_000_000, // 1B ISLA
                    max_supply: 10_000_000_000_000_000,
                    issuer: "isla1governance".to_string(),
                    mintable: true,
                    burnable: true,
                    pausable: false,
                    paused: false,
                },
            ],
        }
    }
}

// ═══════════════════════════════════════════════════════════
// DID / Decentralized Identity
// ═══════════════════════════════════════════════════════════

/// W3C-aligned DID document stored on-chain.
/// Follows DID Core Specification (https://www.w3.org/TR/did-core/).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDidDocument {
    /// DID identifier (e.g., "did:isla:isla1alice").
    pub id: String,
    /// The on-chain address that controls this DID.
    pub controller: String,
    /// Verification methods (public keys / attestation refs).
    pub verification_methods: Vec<VerificationMethod>,
    /// Service endpoints (off-chain services associated with this DID).
    pub services: Vec<DidService>,
    /// When this DID was created (block height).
    pub created_at_height: u64,
    /// Last update (block height).
    pub updated_at_height: u64,
    /// Whether the DID is active (can be deactivated by controller).
    pub active: bool,
}

/// A verification method within a DID document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationMethod {
    /// Unique ID within the DID doc (e.g., "did:isla:isla1alice#key-1").
    pub id: String,
    /// Type of verification (Ed25519, EcdsaSecp256k1, BiometricAttestation, etc.).
    pub verification_type: String,
    /// The controller of this key/attestation.
    pub controller: String,
    /// Public key or attestation hash (hex-encoded).
    pub public_key_hex: String,
}

/// A service endpoint in a DID document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DidService {
    /// Service ID.
    pub id: String,
    /// Service type (e.g., "KycProvider", "BiometricVerifier", "MessagingEndpoint").
    pub service_type: String,
    /// Service endpoint URL or reference.
    pub endpoint: String,
}

// ═══════════════════════════════════════════════════════════
// Biometric Attestation
// ═══════════════════════════════════════════════════════════

/// Biometric verification method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BiometricMethod {
    /// 3D face scan via TrueDepth/ARKit.
    Face3d,
    /// 2D face recognition via standard camera.
    Face2d,
    /// Fingerprint via Touch ID or sensor.
    Fingerprint,
    /// Iris scan.
    Iris,
    /// Voice recognition.
    Voice,
    /// NFC passport chip (ePassport PACE/BAC).
    PassportNfc,
    /// Document MRZ + photo match.
    DocumentPhoto,
}

/// On-chain biometric attestation — cryptographic proof that a wallet holder
/// passed biometric verification at a specific time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBiometricAttestation {
    /// The wallet address this attestation belongs to.
    pub address: String,
    /// Biometric method used.
    pub method: BiometricMethod,
    /// Match confidence score (0.0 to 1.0).
    pub confidence: f64,
    /// Whether liveness detection passed (anti-spoofing).
    pub liveness_passed: bool,
    /// Whether deepfake detection passed.
    pub deepfake_clear: bool,
    /// Number of liveness checks passed (multi-angle, blink, etc.).
    pub liveness_checks_passed: u32,
    /// Total liveness checks attempted.
    pub liveness_checks_total: u32,
    /// SHA-256 hash of the face embedding (never store raw biometric data on-chain).
    pub embedding_hash: String,
    /// The attestor's address (the entity that performed the verification).
    pub attestor: String,
    /// Attestor's signature over (address, method, confidence, embedding_hash, timestamp).
    pub attestor_signature: String,
    /// Block height when attestation was recorded.
    pub attested_at_height: u64,
    /// Unix timestamp of the verification.
    pub attested_at_timestamp: i64,
    /// Expiry timestamp (biometric attestations should be renewed periodically).
    pub expires_at_timestamp: i64,
    /// Whether this attestation has been revoked.
    pub revoked: bool,
}

/// Index of all biometric attestations for an address.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredBiometricIndex {
    /// List of (method, attestation_key) pairs.
    pub attestations: Vec<(String, String)>,
    /// Highest confidence attestation across all methods.
    pub best_confidence: f64,
    /// Whether the identity has been fully verified (face + liveness + document).
    pub fully_verified: bool,
}

// ═══════════════════════════════════════════════════════════
// Verifiable Credentials (ZK-KYC)
// ═══════════════════════════════════════════════════════════

/// On-chain verifiable credential — proves a claim about the holder
/// without revealing the underlying data (when used with ZK proofs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredVerifiableCredential {
    /// Unique credential ID.
    pub id: String,
    /// Subject (wallet address).
    pub subject: String,
    /// Issuer (who created this credential).
    pub issuer: String,
    /// Credential type (e.g., "KycVerification", "AccreditedInvestor", "AgeOver18").
    pub credential_type: String,
    /// Claims (key-value pairs, potentially encrypted or committed).
    pub claims: Vec<CredentialClaim>,
    /// Issuance block height.
    pub issued_at_height: u64,
    /// Expiry timestamp.
    pub expires_at_timestamp: i64,
    /// Revocation status.
    pub revoked: bool,
    /// ZK proof commitment (if selective disclosure is enabled).
    /// This is a Pedersen commitment to the claims, allowing ZK verification
    /// without revealing the actual claim values.
    pub zk_commitment: Option<String>,
    /// Issuer signature over the credential.
    pub signature: String,
}

/// A single claim within a verifiable credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialClaim {
    /// Claim key (e.g., "kyc_level", "jurisdiction", "accredited").
    pub key: String,
    /// Claim value (plaintext or hash depending on disclosure mode).
    pub value: String,
    /// Whether this claim can be selectively disclosed via ZK proof.
    pub zk_disclosable: bool,
}

// ═══════════════════════════════════════════════════════════
// Sanctions Screening (OFAC SDN)
// ═══════════════════════════════════════════════════════════

/// A sanctions list entry stored on-chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSdnEntry {
    /// SHA-256 hash of the normalized name.
    pub name_hash: String,
    /// SDN entry type (individual, entity, vessel, aircraft).
    pub entry_type: String,
    /// Source list (OFAC, EU, UN, etc.).
    pub source: String,
    /// SDN program (e.g., "SDGT", "IRAN", "UKRAINE-EO13662").
    pub program: String,
    /// When this entry was added to the on-chain list.
    pub added_at_height: u64,
}

/// Metadata about the on-chain sanctions list.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredSdnMetadata {
    /// Total entries in the on-chain list.
    pub entry_count: u64,
    /// Last update block height.
    pub last_update_height: u64,
    /// Last update timestamp.
    pub last_update_timestamp: i64,
    /// Source hash (for verifying completeness against the official OFAC list).
    pub source_hash: String,
}

// ═══════════════════════════════════════════════════════════
// Alias AGI Oracle
// ═══════════════════════════════════════════════════════════

/// Oracle update types that Alias AGI can push on-chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OracleUpdate {
    /// Update compliance rules based on new regulation analysis.
    ComplianceRuleUpdate {
        rule_id: String,
        jurisdiction: String,
        description: String,
        min_kyc_level: KycLevel,
        max_amount_without_enhanced: u128,
        effective_at_timestamp: i64,
    },
    /// Update FX rate for a corridor.
    FxRateUpdate {
        base_currency: String,
        quote_currency: String,
        rate_numerator: u128,
        rate_denominator: u128,
        source: String,
        timestamp: i64,
    },
    /// Update risk parameters based on anomaly detection.
    RiskParameterUpdate {
        parameter: String,
        old_value: u128,
        new_value: u128,
        reason: String,
    },
    /// Flag a suspicious address.
    SuspiciousAddressFlag {
        address: String,
        risk_score: f64,
        reasons: Vec<String>,
        recommended_action: String,
    },
    /// Regulatory alert — new regulation detected.
    RegulatoryAlert {
        jurisdiction: String,
        regulation_id: String,
        summary: String,
        impact: String,
        effective_date: String,
    },
}

/// Stored oracle state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOracle {
    /// Oracle ID.
    pub id: String,
    /// Oracle operator address (authorized to submit updates).
    pub operator: String,
    /// Description.
    pub description: String,
    /// Whether the oracle is active.
    pub active: bool,
    /// Total updates submitted.
    pub total_updates: u64,
    /// Last update block height.
    pub last_update_height: u64,
}

/// Oracle update log entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOracleLog {
    /// Oracle ID.
    pub oracle_id: String,
    /// The update that was applied.
    pub update: OracleUpdate,
    /// Block height.
    pub height: u64,
    /// Timestamp.
    pub timestamp: i64,
    /// Signature from the oracle operator.
    pub signature: String,
}

// ═══════════════════════════════════════════════════════════
// Insurance Pool
// ═══════════════════════════════════════════════════════════

/// Insurance pool state.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredInsurancePool {
    /// Total balance in the pool (in fee_denom).
    pub balance: u128,
    /// Total claims paid out.
    pub total_claims_paid: u128,
    /// Total claims filed.
    pub total_claims_filed: u64,
    /// Total claims approved.
    pub total_claims_approved: u64,
    /// Contribution rate (basis points of each transaction fee).
    pub contribution_rate_bps: u32,
}

/// An insurance claim.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredInsuranceClaim {
    /// Claim ID.
    pub id: String,
    /// Claimant address.
    pub claimant: String,
    /// Related transaction ID or hash.
    pub related_tx: String,
    /// Claim amount.
    pub amount: u128,
    /// Reason for claim.
    pub reason: String,
    /// Claim status.
    pub status: ClaimStatus,
    /// Filed at block height.
    pub filed_at_height: u64,
    /// Resolved at block height (if resolved).
    pub resolved_at_height: Option<u64>,
}

/// Insurance claim status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimStatus {
    Filed,
    UnderReview,
    Approved,
    Denied,
    Paid,
}

// ═══════════════════════════════════════════════════════════
// Continuous Authentication Session
// ═══════════════════════════════════════════════════════════

/// On-chain session authentication state.
/// Tracks whether a wallet's current session is behaviorally consistent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSessionAuth {
    /// Wallet address.
    pub address: String,
    /// Session ID (from the off-chain behavioral biometrics engine).
    pub session_id: String,
    /// Behavioral consistency score (0.0 = anomalous, 1.0 = perfectly consistent).
    pub consistency_score: f64,
    /// Whether the session is currently locked (behavioral anomaly detected).
    pub locked: bool,
    /// Last update block height.
    pub last_update_height: u64,
    /// Last update timestamp.
    pub last_update_timestamp: i64,
    /// Number of anomalies detected in this session.
    pub anomaly_count: u32,
    /// Whether re-authentication is required.
    pub reauth_required: bool,
}

// ═══════════════════════════════════════════════════════════
// Fee Collection
// ═══════════════════════════════════════════════════════════

/// Fee pool state.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredFeePool {
    /// Total fees collected.
    pub total_collected: u128,
    /// Fees collected this epoch.
    pub epoch_collected: u128,
    /// Last distribution block height.
    pub last_distribution_height: u64,
}

// ═══════════════════════════════════════════════════════════
// Futarchy Governance
// ═══════════════════════════════════════════════════════════

/// A governance proposal with prediction market outcomes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredGovernanceProposal {
    /// Proposal ID.
    pub id: String,
    /// Title.
    pub title: String,
    /// Description.
    pub description: String,
    /// Proposer address.
    pub proposer: String,
    /// Proposal type.
    pub proposal_type: ProposalType,
    /// Possible outcomes (e.g., ["approve", "reject"]).
    pub outcomes: Vec<String>,
    /// Total staked per outcome: outcome_index → total_staked.
    pub outcome_stakes: Vec<u128>,
    /// Total unique voters.
    pub voter_count: u64,
    /// When voting starts (block height).
    pub voting_start_height: u64,
    /// When voting ends (block height).
    pub voting_end_height: u64,
    /// Minimum stake required to vote.
    pub min_stake: u128,
    /// Current status.
    pub status: ProposalStatus,
    /// Winning outcome index (set when resolved).
    pub winning_outcome: Option<usize>,
    /// Whether the proposal's action was executed.
    pub executed: bool,
}

/// Types of governance proposals.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalType {
    /// Change chain parameters.
    ParameterChange { parameter: String, new_value: String },
    /// Add/remove a supported corridor.
    CorridorChange { corridor: String, action: String },
    /// Upgrade compliance rules.
    ComplianceUpdate { jurisdiction: String, rule_text: String },
    /// Add a new token listing.
    TokenListing { token_id: String },
    /// Generic text proposal.
    Text,
    /// Emergency action (fast-track voting).
    Emergency { action: String },
}

/// Proposal status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    /// Voting is active.
    Active,
    /// Voting period ended, outcome determined.
    Resolved,
    /// Proposal was executed on-chain.
    Executed,
    /// Proposal was cancelled by proposer.
    Cancelled,
    /// Proposal failed quorum.
    FailedQuorum,
}

/// A voter's stake in a governance prediction market.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredGovernanceStake {
    /// Voter address.
    pub voter: String,
    /// Proposal ID.
    pub proposal_id: String,
    /// Which outcome the voter staked on (index).
    pub outcome_index: usize,
    /// Amount staked.
    pub amount: u128,
    /// Block height of the stake.
    pub staked_at_height: u64,
    /// Whether the stake has been claimed back (after resolution).
    pub claimed: bool,
}

// ═══════════════════════════════════════════════════════════
// Quantum-Resistant Signatures
// ═══════════════════════════════════════════════════════════

/// Post-quantum signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PqcAlgorithm {
    /// CRYSTALS-Dilithium (NIST PQC standard, lattice-based).
    Dilithium3,
    /// Falcon-512 (NTRU-lattice based, compact signatures).
    Falcon512,
    /// SPHINCS+ (hash-based, stateless, conservative choice).
    SphincsPlus128,
}

/// Stored post-quantum public key for an address.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPqcKey {
    /// Owner address.
    pub address: String,
    /// Algorithm used.
    pub algorithm: PqcAlgorithm,
    /// Public key (hex-encoded).
    pub public_key_hex: String,
    /// Key size in bytes.
    pub key_size: u32,
    /// When registered (block height).
    pub registered_at_height: u64,
    /// Whether this is the primary signing key for the address.
    pub primary: bool,
}

// ═══════════════════════════════════════════════════════════
// Developer Marketplace
// ═══════════════════════════════════════════════════════════

/// A registered application/module in the developer marketplace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMarketplaceApp {
    /// Unique app ID.
    pub id: String,
    /// App name.
    pub name: String,
    /// Developer address.
    pub developer: String,
    /// App category.
    pub category: AppCategory,
    /// Description.
    pub description: String,
    /// Version string.
    pub version: String,
    /// Source code hash (for verification).
    pub source_hash: String,
    /// WASM bytecode hash (if applicable).
    pub wasm_hash: Option<String>,
    /// Revenue share (basis points — developer receives this % of fees generated).
    pub revenue_share_bps: u32,
    /// Total installs/integrations.
    pub install_count: u64,
    /// Total revenue generated (in fee_denom).
    pub total_revenue: u128,
    /// Average rating (0.0 to 5.0).
    pub avg_rating: f64,
    /// Number of reviews.
    pub review_count: u64,
    /// Whether the app is published and active.
    pub published: bool,
    /// Whether the app has been audited.
    pub audited: bool,
    /// Auditor address (if audited).
    pub auditor: Option<String>,
    /// Registration block height.
    pub registered_at_height: u64,
}

/// App categories in the marketplace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppCategory {
    /// Compliance module (KYC/AML/sanctions).
    Compliance,
    /// Payment/remittance corridor.
    PaymentCorridor,
    /// Tokenization template.
    Tokenization,
    /// Trading strategy/signal.
    TradingStrategy,
    /// Identity provider.
    IdentityProvider,
    /// Oracle/data feed.
    Oracle,
    /// DeFi integration.
    Defi,
    /// Analytics/reporting.
    Analytics,
    /// Other.
    Other,
}

/// A review for a marketplace app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAppReview {
    /// Reviewer address.
    pub reviewer: String,
    /// App ID.
    pub app_id: String,
    /// Rating (1-5).
    pub rating: u8,
    /// Review text.
    pub comment: String,
    /// Block height.
    pub reviewed_at_height: u64,
}

/// Marketplace statistics.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredMarketplaceStats {
    /// Total apps registered.
    pub total_apps: u64,
    /// Total developers.
    pub total_developers: u64,
    /// Total revenue distributed to developers.
    pub total_revenue_distributed: u128,
    /// Total installs across all apps.
    pub total_installs: u64,
}

// ═══════════════════════════════════════════════════════════
// Escrow
// ═══════════════════════════════════════════════════════════

/// Escrow status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscrowStatus {
    /// Funds locked, awaiting release conditions.
    Active,
    /// Released to recipient.
    Released,
    /// Refunded to sender.
    Refunded,
    /// Under dispute — requires governance resolution.
    Disputed,
    /// Expired — auto-refund.
    Expired,
}

/// On-chain escrow — holds funds until conditions are met.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredEscrow {
    pub id: String,
    pub sender: String,
    pub recipient: String,
    pub denom: String,
    pub amount: u128,
    /// Optional arbiter who can resolve disputes.
    pub arbiter: Option<String>,
    /// Conditions for automatic release (JSON-encoded).
    pub release_conditions: String,
    /// Expiry timestamp (auto-refund if not released).
    pub expires_at_timestamp: i64,
    pub status: EscrowStatus,
    pub created_at_height: u64,
    pub resolved_at_height: Option<u64>,
    /// Memo/description.
    pub memo: String,
}

// ═══════════════════════════════════════════════════════════
// Recurring Payments
// ═══════════════════════════════════════════════════════════

/// Recurring payment schedule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRecurringPayment {
    pub id: String,
    pub payer: String,
    pub recipient: String,
    pub denom: String,
    pub amount: u128,
    /// Interval in seconds between payments.
    pub interval_secs: u64,
    /// Next payment timestamp.
    pub next_payment_timestamp: i64,
    /// Total payments made.
    pub payments_made: u64,
    /// Maximum payments (0 = unlimited).
    pub max_payments: u64,
    /// Whether the schedule is active.
    pub active: bool,
    pub created_at_height: u64,
    pub memo: String,
}

// ═══════════════════════════════════════════════════════════
// Time-Lock
// ═══════════════════════════════════════════════════════════

/// Time-locked transaction — executes after delay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTimelock {
    pub id: String,
    pub sender: String,
    pub recipient: String,
    pub denom: String,
    pub amount: u128,
    /// When the lock was created.
    pub created_at_timestamp: i64,
    /// When the funds can be released.
    pub unlock_at_timestamp: i64,
    /// Whether already executed.
    pub executed: bool,
    /// Whether cancelled (before unlock).
    pub cancelled: bool,
}

// ═══════════════════════════════════════════════════════════
// Multisig Transaction Approval
// ═══════════════════════════════════════════════════════════

/// A multisig transaction proposal requiring N-of-M approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMultisigProposal {
    pub id: String,
    /// The action to execute when approved.
    pub action_json: String,
    /// Required number of approvals.
    pub threshold: u32,
    /// List of authorized signers.
    pub signers: Vec<String>,
    /// Addresses that have approved.
    pub approvals: Vec<String>,
    /// Whether the action has been executed.
    pub executed: bool,
    /// Proposer.
    pub proposer: String,
    pub created_at_height: u64,
    /// Expiry (block height).
    pub expires_at_height: u64,
}

// ═══════════════════════════════════════════════════════════
// Invoice / Payment Request
// ═══════════════════════════════════════════════════════════

/// Invoice status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceStatus {
    Open,
    Paid,
    Cancelled,
    Overdue,
    Disputed,
}

/// On-chain invoice / payment request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredInvoice {
    pub id: String,
    /// Who created the invoice (payee).
    pub issuer: String,
    /// Who should pay (empty = anyone can pay).
    pub payer: String,
    pub denom: String,
    pub amount: u128,
    /// Amount paid so far (supports partial payments).
    pub amount_paid: u128,
    pub status: InvoiceStatus,
    /// Due date timestamp.
    pub due_at_timestamp: i64,
    /// Description / line items (JSON).
    pub description: String,
    /// Reference number.
    pub reference: String,
    pub created_at_height: u64,
    pub paid_at_height: Option<u64>,
}

// ═══════════════════════════════════════════════════════════
// Staking + Delegation
// ═══════════════════════════════════════════════════════════

/// Validator status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidatorStatus {
    Active,
    Jailed,
    Tombstoned,
    Unbonding,
}

/// On-chain validator record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredValidator {
    pub address: String,
    pub moniker: String,
    pub commission_rate_bps: u32,
    pub total_staked: u128,
    pub total_delegators: u64,
    pub status: ValidatorStatus,
    pub jailed_until_height: Option<u64>,
    /// Cumulative rewards distributed.
    pub total_rewards_distributed: u128,
    pub registered_at_height: u64,
}

/// Delegation record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDelegation {
    pub delegator: String,
    pub validator: String,
    pub amount: u128,
    /// Accumulated unclaimed rewards.
    pub pending_rewards: u128,
    pub delegated_at_height: u64,
}

/// Global staking pool.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredStakingPool {
    pub total_staked: u128,
    pub total_validators: u64,
    pub reward_rate_per_block: u128,
    pub last_distribution_height: u64,
}

// ═══════════════════════════════════════════════════════════
// TWAP Oracle
// ═══════════════════════════════════════════════════════════

/// Time-weighted average price record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTwapPrice {
    pub base_denom: String,
    pub quote_denom: String,
    /// Current spot price (numerator/denominator for precision).
    pub price_numerator: u128,
    pub price_denominator: u128,
    /// TWAP over last N observations.
    pub twap_numerator: u128,
    pub twap_denominator: u128,
    /// Number of observations in the TWAP window.
    pub observation_count: u64,
    /// Cumulative price × time (for TWAP calculation).
    pub cumulative_price: u128,
    pub last_update_height: u64,
    pub last_update_timestamp: i64,
}

// ═══════════════════════════════════════════════════════════
// Liquidity Pools
// ═══════════════════════════════════════════════════════════

/// Constant-product AMM liquidity pool (x * y = k).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredLiquidityPool {
    pub id: String,
    pub token_a_denom: String,
    pub token_b_denom: String,
    pub reserve_a: u128,
    pub reserve_b: u128,
    /// LP token denom (minted to providers).
    pub lp_token_denom: String,
    pub total_lp_supply: u128,
    /// Swap fee in basis points.
    pub swap_fee_bps: u32,
    pub total_swaps: u64,
    pub total_volume_a: u128,
    pub total_volume_b: u128,
    pub created_at_height: u64,
}

/// LP provider position.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredLpPosition {
    pub provider: String,
    pub pool_id: String,
    pub lp_tokens: u128,
    pub deposited_at_height: u64,
}

// ═══════════════════════════════════════════════════════════
// NFT / Soul-Bound Tokens
// ═══════════════════════════════════════════════════════════

/// NFT collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredNftCollection {
    pub id: String,
    pub name: String,
    pub creator: String,
    /// Whether tokens are transferable (false = soul-bound).
    pub transferable: bool,
    pub total_minted: u64,
    pub max_supply: Option<u64>,
    pub metadata_uri: String,
    pub created_at_height: u64,
}

/// Individual NFT/SBT token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredNftToken {
    pub collection_id: String,
    pub token_id: String,
    pub owner: String,
    /// Token metadata (JSON — name, description, image, attributes).
    pub metadata: String,
    /// Whether this is a soul-bound token (non-transferable).
    pub soul_bound: bool,
    pub minted_at_height: u64,
    /// If soul-bound, the issuer who can revoke.
    pub issuer: Option<String>,
}

// ═══════════════════════════════════════════════════════════
// Webhook / Event Subscriptions
// ═══════════════════════════════════════════════════════════

/// Webhook subscription.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredWebhook {
    pub id: String,
    pub owner: String,
    /// URL to POST events to.
    pub url: String,
    /// Event filter (which event types to subscribe to).
    pub event_filter: Vec<String>,
    /// Whether the webhook is active.
    pub active: bool,
    /// Total events delivered.
    pub total_delivered: u64,
    /// Last delivery timestamp.
    pub last_delivered_timestamp: i64,
    pub created_at_height: u64,
}

// ═══════════════════════════════════════════════════════════
// Atomic Swap
// ═══════════════════════════════════════════════════════════

/// Atomic swap status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapStatus {
    /// Initiator locked funds, waiting for counterparty.
    Initiated,
    /// Counterparty locked funds, ready to claim.
    CounterpartyLocked,
    /// Both sides claimed — swap complete.
    Completed,
    /// Expired — refund both sides.
    Expired,
    /// Cancelled before counterparty locked.
    Cancelled,
}

/// Hash-time-locked atomic swap (HTLC).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAtomicSwap {
    pub id: String,
    pub initiator: String,
    pub counterparty: String,
    /// What initiator is sending.
    pub send_denom: String,
    pub send_amount: u128,
    /// What counterparty will send.
    pub receive_denom: String,
    pub receive_amount: u128,
    /// SHA-256 hash of the secret (hashlock).
    pub hash_lock: String,
    /// The secret (revealed when claiming).
    pub secret: Option<String>,
    /// Expiry timestamp.
    pub expires_at_timestamp: i64,
    pub status: SwapStatus,
    pub created_at_height: u64,
}

// ═══════════════════════════════════════════════════════════
// User Accounts & Sessions
// ═══════════════════════════════════════════════════════════

/// Registered exchange user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredUser {
    pub address: String,
    pub username: String,
    pub public_key_hex: String,
    pub email_hash: String,
    pub kyc_level: KycLevel,
    pub registered_at_height: u64,
    pub active: bool,
    /// Trading volume (lifetime).
    pub total_volume: u128,
    /// Fee tier (based on volume: 0=standard, 1=silver, 2=gold, 3=vip).
    pub fee_tier: u8,
    /// Organization memberships.
    pub organizations: Vec<String>,
    /// Roles within organizations.
    pub roles: Vec<StoredRole>,
}

/// Authenticated session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    pub session_id: String,
    pub address: String,
    pub created_at_timestamp: i64,
    pub expires_at_timestamp: i64,
    pub active: bool,
    pub ip_address: String,
}

// ═══════════════════════════════════════════════════════════
// RBAC / Organizations
// ═══════════════════════════════════════════════════════════

/// An organization (multi-tenant unit).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOrganization {
    pub id: String,
    pub name: String,
    pub admin: String,
    pub member_count: u64,
    pub created_at_height: u64,
}

/// A role assignment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRole {
    pub organization: String,
    pub role: String,
    pub granted_by: String,
    pub granted_at_height: u64,
}

/// Available roles and their permissions.
pub fn role_permissions(role: &str) -> Vec<&'static str> {
    match role {
        "admin" => vec!["trade", "withdraw", "manage_users", "manage_keys", "view_all", "compliance"],
        "trader" => vec!["trade", "view_own"],
        "compliance_officer" => vec!["view_all", "compliance", "freeze_accounts"],
        "viewer" => vec!["view_own"],
        _ => vec![],
    }
}

/// Check if a role has a specific permission.
pub fn has_permission(role: &str, permission: &str) -> bool {
    role_permissions(role).contains(&permission)
}

// ═══════════════════════════════════════════════════════════
// Commodity Tokenization
// ═══════════════════════════════════════════════════════════

/// Commodity asset class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommodityClass {
    PreciousMetal,  // Gold, Silver, Platinum
    Energy,         // Oil, Natural Gas, Uranium
    Agriculture,    // Wheat, Corn, Soybeans, Coffee
    Industrial,     // Copper, Aluminum, Lithium
    CarbonCredit,   // Verified carbon offsets
    RareEarth,      // Neodymium, Cobalt
}

/// Tokenized commodity stored on-chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCommodity {
    pub id: String,
    pub name: String,
    pub commodity_class: CommodityClass,
    /// Token denomination representing this commodity.
    pub token_denom: String,
    /// Unit of measurement (troy_oz, barrel, metric_ton, mwh, tco2e).
    pub unit: String,
    /// Total tokenized supply (in micro-units).
    pub total_supply: u128,
    /// Current spot price (in micro-USD per unit).
    pub spot_price_usd: u128,
    /// Price oracle source.
    pub price_oracle: String,
    /// Last price update block height.
    pub last_price_update_height: u64,
    /// Custodian (entity holding the physical commodity).
    pub custodian: String,
    /// Vault/warehouse location.
    pub storage_location: String,
    /// Whether physical delivery is available.
    pub deliverable: bool,
    /// Minimum delivery quantity.
    pub min_delivery_qty: u128,
    /// Status.
    pub status: String,
}

/// Commodity futures contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCommodityFuture {
    pub id: String,
    pub commodity_id: String,
    /// Long position holder.
    pub long: String,
    /// Short position holder.
    pub short: String,
    /// Contract size (units of commodity).
    pub size: u128,
    /// Agreed price per unit (micro-USD).
    pub strike_price: u128,
    /// Settlement date (unix timestamp).
    pub settlement_timestamp: i64,
    /// Margin deposited by long.
    pub long_margin: u128,
    /// Margin deposited by short.
    pub short_margin: u128,
    /// Whether settled.
    pub settled: bool,
    /// Settlement type.
    pub settlement_type: FutureSettlementType,
    pub created_at_height: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FutureSettlementType {
    /// Cash settlement (pay difference).
    Cash,
    /// Physical delivery of commodity.
    Physical,
}

/// Commodity price feed entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCommodityPrice {
    pub commodity_id: String,
    pub price_usd: u128,
    pub source: String,
    pub timestamp: i64,
    pub height: u64,
}

/// Commodity index (basket of commodities).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCommodityIndex {
    pub id: String,
    pub name: String,
    /// Components: commodity_id → weight (basis points, sum = 10000).
    pub components: Vec<(String, u32)>,
    /// Current index value (micro-USD).
    pub value: u128,
    pub last_rebalance_height: u64,
}

// ═══════════════════════════════════════════════════════════
// Islamic Finance (Sharia-Compliant Structures)
// ═══════════════════════════════════════════════════════════

/// Sharia compliance status for an asset or contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShariaStatus {
    /// Approved by Sharia Supervisory Board.
    Approved,
    /// Pending SSB review.
    PendingReview,
    /// Rejected — contains haram elements.
    Rejected,
    /// Conditional — approved with specific conditions.
    Conditional,
}

/// Sharia screening result for an asset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShariaScreening {
    pub asset_id: String,
    pub screened_at: i64,
    pub screened_by: String,
    pub status: ShariaStatus,
    /// Haram sectors detected (alcohol, pork, tobacco, weapons, gambling, adult).
    pub haram_sectors: Vec<String>,
    /// Debt-to-asset ratio (must be <33% for most scholars).
    pub debt_ratio_pct: f64,
    /// Interest income ratio (must be <5% for most scholars).
    pub interest_income_pct: f64,
    /// Sharia board fatwa reference.
    pub fatwa_reference: String,
    /// Conditions for approval (if conditional).
    pub conditions: Vec<String>,
}

/// Islamic contract type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IslamicContractType {
    /// Mudarabah — profit-sharing partnership (investor + manager).
    Mudarabah,
    /// Musharakah — joint venture (all parties contribute capital).
    Musharakah,
    /// Murabaha — cost-plus financing (seller discloses cost + markup).
    Murabaha,
    /// Ijara — lease-to-own (lessor retains ownership during lease).
    Ijara,
    /// Sukuk — Islamic bond (certificate of ownership in underlying asset).
    Sukuk,
    /// Wakala — agency agreement (agent acts on behalf of principal).
    Wakala,
    /// Salam — forward sale (payment now, delivery later — for commodities).
    Salam,
    /// Istisna — manufacturing contract (payment for goods to be manufactured).
    Istisna,
}

/// Sukuk (Islamic Bond) — asset-backed certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSukuk {
    pub id: String,
    pub name: String,
    /// Sukuk structure type.
    pub sukuk_type: SukukType,
    /// Underlying asset ID.
    pub underlying_asset_id: String,
    /// Token denomination.
    pub token_denom: String,
    /// Total certificates issued.
    pub total_supply: u128,
    /// Face value per certificate (micro-USD).
    pub face_value: u128,
    /// Profit rate (NOT interest — this is profit-sharing ratio in bps).
    pub profit_rate_bps: u32,
    /// Maturity date (unix timestamp).
    pub maturity_timestamp: i64,
    /// Issuer (SPV or originator).
    pub issuer: String,
    /// Sharia board approval status.
    pub sharia_status: ShariaStatus,
    /// Sharia board fatwa reference.
    pub fatwa_reference: String,
    /// Total profit distributed.
    pub total_profit_distributed: u128,
    pub created_at_height: u64,
    pub status: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SukukType {
    /// Ijara Sukuk — based on lease income.
    Ijara,
    /// Musharakah Sukuk — based on joint venture profits.
    Musharakah,
    /// Mudarabah Sukuk — based on profit-sharing.
    Mudarabah,
    /// Murabaha Sukuk — based on cost-plus sale.
    Murabaha,
    /// Wakala Sukuk — based on agency investment.
    Wakala,
    /// Salam Sukuk — based on forward commodity sale.
    Salam,
}

/// Mudarabah (profit-sharing) contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMudarabah {
    pub id: String,
    /// Rab al-Mal (capital provider).
    pub investor: String,
    /// Mudarib (fund manager).
    pub manager: String,
    /// Capital invested (micro-units).
    pub capital: u128,
    pub capital_denom: String,
    /// Profit-sharing ratio for investor (bps out of 10000).
    pub investor_profit_share_bps: u32,
    /// Profit-sharing ratio for manager (bps out of 10000).
    pub manager_profit_share_bps: u32,
    /// Total profit generated.
    pub total_profit: u128,
    /// Total distributed to investor.
    pub investor_received: u128,
    /// Total distributed to manager.
    pub manager_received: u128,
    /// Contract status.
    pub status: String,
    /// Sharia approval.
    pub sharia_status: ShariaStatus,
    pub created_at_height: u64,
}

/// Murabaha (cost-plus financing) contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMurabaha {
    pub id: String,
    /// Buyer.
    pub buyer: String,
    /// Seller (financier who purchases the asset first).
    pub seller: String,
    /// Asset being financed.
    pub asset_description: String,
    /// Cost price (disclosed to buyer — transparency required).
    pub cost_price: u128,
    /// Markup (agreed profit for seller).
    pub markup: u128,
    /// Total price (cost + markup).
    pub total_price: u128,
    pub denom: String,
    /// Installment count.
    pub installments: u32,
    /// Amount paid so far.
    pub amount_paid: u128,
    /// Installments paid.
    pub installments_paid: u32,
    pub sharia_status: ShariaStatus,
    pub created_at_height: u64,
}

/// Ijara (lease-to-own) contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIjara {
    pub id: String,
    /// Lessor (asset owner).
    pub lessor: String,
    /// Lessee (tenant).
    pub lessee: String,
    /// Leased asset ID.
    pub asset_id: String,
    /// Monthly rental amount.
    pub rental_amount: u128,
    pub denom: String,
    /// Lease duration in months.
    pub duration_months: u32,
    /// Months paid.
    pub months_paid: u32,
    /// Whether ownership transfers at end of lease.
    pub transfer_ownership: bool,
    /// Purchase price at end (if transfer_ownership).
    pub residual_value: u128,
    pub sharia_status: ShariaStatus,
    pub created_at_height: u64,
}

/// Takaful (Islamic insurance) pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTakaful {
    pub id: String,
    pub name: String,
    /// Pool balance (contributions from participants).
    pub pool_balance: u128,
    pub denom: String,
    /// Number of participants.
    pub participant_count: u64,
    /// Total contributions received.
    pub total_contributions: u128,
    /// Total claims paid.
    pub total_claims_paid: u128,
    /// Surplus distribution ratio to participants (bps).
    pub surplus_distribution_bps: u32,
    /// Wakala fee for operator (bps).
    pub operator_fee_bps: u32,
    pub sharia_status: ShariaStatus,
    pub created_at_height: u64,
}

/// Zakat calculation record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredZakatRecord {
    pub address: String,
    /// Nisab threshold (minimum wealth for zakat obligation, micro-USD).
    pub nisab_threshold: u128,
    /// Total eligible wealth (above nisab).
    pub eligible_wealth: u128,
    /// Zakat rate (usually 2.5% = 250 bps).
    pub zakat_rate_bps: u32,
    /// Zakat due (eligible_wealth × rate).
    pub zakat_due: u128,
    /// Zakat paid so far.
    pub zakat_paid: u128,
    /// Calculation date.
    pub calculated_at: i64,
    /// Hawl (one lunar year) start date.
    pub hawl_start: i64,
}

/// Islamic Coin Offering (ICO) / Islamic Token Offering (ITO).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIslamicOffering {
    pub id: String,
    pub name: String,
    /// Underlying contract type.
    pub contract_type: IslamicContractType,
    /// Token being offered.
    pub token_id: String,
    /// Price per token.
    pub price_per_token: u128,
    pub payment_denom: String,
    /// Hard cap.
    pub hard_cap: u128,
    /// Soft cap.
    pub soft_cap: u128,
    /// Tokens sold.
    pub tokens_sold: u128,
    /// Sharia board approval.
    pub sharia_status: ShariaStatus,
    pub fatwa_reference: String,
    /// Zakat auto-deduction enabled.
    pub zakat_enabled: bool,
    /// Zakat rate (bps).
    pub zakat_rate_bps: u32,
    /// Underlying asset ID (must exist — no unbacked tokens).
    pub underlying_asset_id: String,
    /// Whitepaper/prospectus hash.
    pub prospectus_hash: String,
    pub start_time: i64,
    pub end_time: i64,
    pub status: String,
}

/// Haram sector screening list.
pub const HARAM_SECTORS: &[&str] = &[
    "alcohol", "pork", "tobacco", "gambling", "adult_entertainment",
    "conventional_banking_interest", "weapons_mass_destruction",
    "speculative_derivatives",
];

/// Check if an asset description contains haram elements.
pub fn screen_for_haram(description: &str) -> Vec<String> {
    let lower = description.to_lowercase();
    HARAM_SECTORS.iter()
        .filter(|&&sector| lower.contains(sector) || lower.contains(&sector.replace('_', " ")))
        .map(|s| s.to_string())
        .collect()
}

/// Calculate zakat due on wealth.
pub fn calculate_zakat(total_wealth_micro: u128, nisab_micro: u128, rate_bps: u32) -> u128 {
    if total_wealth_micro < nisab_micro { return 0; }
    total_wealth_micro * rate_bps as u128 / 10000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kyc_level_ordering() {
        assert!(KycLevel::None < KycLevel::Basic);
        assert!(KycLevel::Basic < KycLevel::Enhanced);
        assert!(KycLevel::Enhanced < KycLevel::Full);
        assert!(KycLevel::Full < KycLevel::Institutional);
    }

    #[test]
    fn stored_token_class_serialization() {
        let token = StoredTokenClass {
            id: "uisla".into(), name: "ISLA".into(), symbol: "ISLA".into(),
            decimals: 6, total_supply: 1_000_000_000, max_supply: 10_000_000_000,
            issuer: "gov".into(), mintable: true, burnable: true, pausable: true, paused: false,
        };
        let json = serde_json::to_string(&token).unwrap();
        let parsed: StoredTokenClass = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.id, "uisla");
        assert_eq!(parsed.total_supply, 1_000_000_000);
    }

    #[test]
    fn stored_market_serialization() {
        let market = StoredMarket {
            id: "x/y".into(), base_denom: "x".into(), quote_denom: "y".into(),
            min_order_size: 100, tick_size: 1, lot_size: 10,
            maker_fee_bps: 10, taker_fee_bps: 25, active: true,
            total_trades: 0, total_volume: 0,
        };
        let json = serde_json::to_string(&market).unwrap();
        assert!(json.contains("x/y"));
    }

    #[test]
    fn stored_offering_serialization() {
        let offering = StoredOffering {
            id: "ito-1".into(), token_id: "tk".into(), price_per_token: 100,
            payment_denom: "uusdc".into(), hard_cap: 5000, soft_cap: 500,
            tokens_sold: 0, payment_collected: 0,
            start_time: 1000, end_time: 2000, status: "active".into(),
            vesting_cliff_secs: 0, vesting_duration_secs: 0, tge_unlock_pct: 100,
        };
        let json = serde_json::to_string(&offering).unwrap();
        let parsed: StoredOffering = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.status, "active");
    }

    #[test]
    fn isla_params_default() {
        let params = IslaParams::default();
        assert_eq!(params.fee_denom, "uisla");
        assert!(params.risk_whale_threshold > 0);
    }

    #[test]
    fn genesis_content_default_valid() {
        let genesis = IslaGenesisContent::default();
        assert!(!genesis.token_classes.is_empty());
        assert!(genesis.token_classes[0].id == "uisla");
    }

    // ── Islamic Finance Tests ──

    #[test]
    fn zakat_calculation() {
        // Nisab ~ $5,000 (gold equivalent)
        let nisab = 5_000_000_000u128; // $5K in micro
        let wealth = 100_000_000_000u128; // $100K in micro
        let zakat = calculate_zakat(wealth, nisab, 250); // 2.5%
        assert_eq!(zakat, 2_500_000_000); // $2,500
    }

    #[test]
    fn zakat_below_nisab() {
        let nisab = 5_000_000_000u128;
        let wealth = 3_000_000_000u128; // Below nisab
        assert_eq!(calculate_zakat(wealth, nisab, 250), 0);
    }

    #[test]
    fn haram_screening_detects_alcohol() {
        let result = screen_for_haram("This fund invests in alcohol production and distribution");
        assert!(result.contains(&"alcohol".to_string()));
    }

    #[test]
    fn haram_screening_clean() {
        let result = screen_for_haram("Real estate investment in residential properties");
        assert!(result.is_empty());
    }

    #[test]
    fn haram_screening_multiple() {
        let result = screen_for_haram("Casino and gambling with tobacco products");
        assert!(result.contains(&"gambling".to_string()));
        assert!(result.contains(&"tobacco".to_string()));
    }

    #[test]
    fn sukuk_type_serialization() {
        let st = SukukType::Ijara;
        let json = serde_json::to_string(&st).unwrap();
        assert!(json.contains("ijara"));
    }

    #[test]
    fn islamic_contract_type_serialization() {
        let ct = IslamicContractType::Mudarabah;
        let json = serde_json::to_string(&ct).unwrap();
        assert!(json.contains("mudarabah"));
    }

    #[test]
    fn sharia_status_serialization() {
        let ss = ShariaStatus::Approved;
        let json = serde_json::to_string(&ss).unwrap();
        assert!(json.contains("approved"));
    }

    #[test]
    fn commodity_class_serialization() {
        let cc = CommodityClass::PreciousMetal;
        let json = serde_json::to_string(&cc).unwrap();
        assert!(json.contains("precious_metal"));
    }
}
