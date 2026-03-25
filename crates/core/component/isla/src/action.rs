//! ISLA Actions — Transaction operations executable on-chain.
//!
//! Each action implements stateless validation, historical state checks,
//! and execution against the cnidarium state store.
//!
//! # Action Categories
//! - **Account ops**: Send, CreateToken, MintToken, SetKyc, Freeze
//! - **Exchange ops**: CreateMarket, PlaceOrder, CancelOrder
//! - **Offering ops**: CreateOffering, Participate, Finalize, ClaimVested
//! - **RWA ops**: RegisterAsset, IssueTokens, Transfer, DistributeYield, Redeem
//! - **vAMM ops**: CreatePool, Buy
//! - **Governance ops**: UpdateParams

use serde::{Deserialize, Serialize};

use crate::component::{StateReadExt, StateWriteExt};
use crate::types::*;

/// A single transfer within a batch operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchTransferItem {
    pub to: String,
    pub denom: String,
    #[serde(with = "crate::amount")]
    pub amount: u128,
}

/// All ISLA actions that can be included in a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IslaAction {
    // ── Account Operations ──

    /// Transfer tokens between accounts.
    Send {
        from: String,
        to: String,
        denom: String,
        #[serde(with = "crate::amount")]
        amount: u128,
    },
    /// Create a new token class.
    CreateToken {
        id: String,
        name: String,
        symbol: String,
        decimals: u8,
        #[serde(with = "crate::amount")]
        initial_supply: u128,
        #[serde(with = "crate::amount")]
        max_supply: u128,
        issuer: String,
    },
    /// Mint tokens to an address.
    MintToken {
        token_id: String,
        to: String,
        #[serde(with = "crate::amount")]
        amount: u128,
        caller: String,
    },
    /// Set KYC level for an account (governance action).
    SetKyc {
        address: String,
        level: KycLevel,
    },
    /// Freeze an account (compliance action).
    FreezeAccount { address: String },
    /// Unfreeze an account.
    UnfreezeAccount { address: String },

    // ── Exchange Operations ──

    /// Create a new trading market.
    CreateMarket {
        market_id: String,
        base_denom: String,
        quote_denom: String,
        #[serde(with = "crate::amount")]
        min_order_size: u128,
        #[serde(with = "crate::amount")]
        tick_size: u128,
        #[serde(with = "crate::amount")]
        lot_size: u128,
        maker_fee_bps: u32,
        taker_fee_bps: u32,
    },
    /// Place a limit order.
    PlaceOrder {
        market_id: String,
        side: String, // "buy" or "sell"
        #[serde(with = "crate::amount")]
        price: u128,
        #[serde(with = "crate::amount")]
        quantity: u128,
    },
    /// Cancel an open order.
    CancelOrder {
        market_id: String,
        order_id: u64,
    },

    // ── ITO/ICO Offering Operations ──

    /// Create an ITO/ICO offering.
    CreateOffering {
        offering_id: String,
        token_id: String,
        #[serde(with = "crate::amount")]
        price_per_token: u128,
        payment_denom: String,
        #[serde(with = "crate::amount")]
        hard_cap: u128,
        #[serde(with = "crate::amount")]
        soft_cap: u128,
        start_time: i64,
        end_time: i64,
        vesting_cliff_secs: u64,
        vesting_duration_secs: u64,
        tge_unlock_pct: u8,
    },
    /// Participate in an offering (invest).
    Participate {
        offering_id: String,
        #[serde(with = "crate::amount")]
        payment_amount: u128,
    },
    /// Finalize an offering after end time.
    FinalizeOffering { offering_id: String },
    /// Claim vested tokens from a completed offering.
    ClaimVested { offering_id: String },

    // ── RWA Tokenization Operations ──

    /// Register a real-world asset for tokenization.
    RegisterAsset {
        asset_id: String,
        name: String,
        asset_class: String,
        token_denom: String,
        #[serde(with = "crate::amount")]
        total_supply: u128,
        #[serde(with = "crate::amount")]
        face_value_usd_cents: u128,
        #[serde(with = "crate::amount")]
        nav_per_token: u128,
    },
    /// Issue RWA tokens to an investor.
    IssueRwaTokens {
        asset_id: String,
        investor: String,
        #[serde(with = "crate::amount")]
        amount: u128,
    },
    /// Transfer RWA tokens (secondary market).
    TransferRwa {
        asset_id: String,
        to: String,
        #[serde(with = "crate::amount")]
        amount: u128,
    },
    /// Distribute yield to all holders.
    DistributeYield { asset_id: String },
    /// Redeem RWA tokens (maturity/buyback).
    RedeemRwa {
        asset_id: String,
        #[serde(with = "crate::amount")]
        amount: u128,
    },
    /// Update NAV per token.
    UpdateNav {
        asset_id: String,
        #[serde(with = "crate::amount")]
        nav: u128,
    },

    // ── vAMM Operations ──

    /// Create a vAMM launch pool.
    CreateLaunchPool {
        pool_id: String,
        token_denom: String,
        payment_denom: String,
        #[serde(with = "crate::amount")]
        total_tokens: u128,
        #[serde(with = "crate::amount")]
        floor_price: u128,
        #[serde(with = "crate::amount")]
        ceiling_price: u128,
        curve_type: String, // "linear", "sigmoid", "exponential", "constant_product"
        start_time: i64,
        end_time: i64,
    },
    /// Buy tokens from a vAMM launch pool.
    BuyFromPool {
        pool_id: String,
        #[serde(with = "crate::amount")]
        payment_amount: u128,
    },

    // ── Corporate Wallet Operations ──

    /// Create a corporate/institutional wallet with multi-sig policies.
    CreateWallet {
        address: String,
        name: String,
        organization: String,
        threshold: u32,
        signers: Vec<String>,
    },

    // ── Stablecoin Operations ──

    /// Mint iUSD stablecoin by depositing collateral.
    MintStablecoin {
        collateral_denom: String,
        #[serde(with = "crate::amount")]
        collateral_amount: u128,
    },
    /// Redeem iUSD for underlying collateral.
    RedeemStablecoin {
        #[serde(with = "crate::amount")]
        iusd_amount: u128,
        collateral_denom: String,
    },

    // ── Reporting Operations ──

    /// Generate a regulatory report for a period.
    GenerateReport {
        report_type: String,
        period_start: i64,
        period_end: i64,
    },

    // ── DID / Identity Operations ──

    /// Create a DID document for a wallet address.
    CreateDid {
        /// Verification methods (public keys).
        verification_methods: Vec<crate::types::VerificationMethod>,
        /// Service endpoints.
        services: Vec<crate::types::DidService>,
    },
    /// Update an existing DID document.
    UpdateDid {
        verification_methods: Option<Vec<crate::types::VerificationMethod>>,
        services: Option<Vec<crate::types::DidService>>,
    },
    /// Deactivate a DID.
    DeactivateDid,

    // ── Biometric Attestation Operations ──

    /// Record a biometric attestation on-chain.
    /// Only authorized attestors can submit these.
    RecordBiometricAttestation {
        /// Subject wallet address (who was verified).
        subject: String,
        /// Biometric method used.
        method: crate::types::BiometricMethod,
        /// Confidence score (0.0 to 1.0).
        confidence: f64,
        /// Liveness detection result.
        liveness_passed: bool,
        /// Deepfake detection result.
        deepfake_clear: bool,
        /// Number of liveness checks passed.
        liveness_checks_passed: u32,
        /// Total liveness checks.
        liveness_checks_total: u32,
        /// SHA-256 hash of the face/biometric embedding.
        embedding_hash: String,
        /// Attestor signature over the attestation data.
        attestor_signature: String,
        /// Expiry (seconds from now).
        expires_in_secs: i64,
    },
    /// Revoke a biometric attestation.
    RevokeBiometricAttestation {
        subject: String,
        method: crate::types::BiometricMethod,
    },

    // ── Verifiable Credentials (ZK-KYC) ──

    /// Issue a verifiable credential.
    IssueCredential {
        /// Credential ID.
        credential_id: String,
        /// Subject address.
        subject: String,
        /// Credential type.
        credential_type: String,
        /// Claims.
        claims: Vec<crate::types::CredentialClaim>,
        /// Expiry (seconds from now).
        expires_in_secs: i64,
        /// ZK commitment for selective disclosure.
        zk_commitment: Option<String>,
        /// Issuer signature.
        signature: String,
    },
    /// Revoke a verifiable credential.
    RevokeCredential {
        credential_id: String,
    },

    // ── Sanctions Screening ──

    /// Add entries to the on-chain sanctions list (governance only).
    UpdateSanctionsList {
        /// Entries to add.
        add_entries: Vec<crate::types::StoredSdnEntry>,
        /// Name hashes to remove.
        remove_hashes: Vec<String>,
        /// Source hash for verification.
        source_hash: String,
    },

    // ── Alias AGI Oracle ──

    /// Register a new oracle.
    RegisterOracle {
        oracle_id: String,
        description: String,
    },
    /// Submit an oracle update (authorized oracle operators only).
    OracleUpdate {
        oracle_id: String,
        update: crate::types::OracleUpdate,
        signature: String,
    },

    // ── Insurance Pool ──

    /// File an insurance claim.
    FileInsuranceClaim {
        related_tx: String,
        #[serde(with = "crate::amount")]
        amount: u128,
        reason: String,
    },
    /// Resolve an insurance claim (governance only).
    ResolveInsuranceClaim {
        claim_id: String,
        approved: bool,
    },

    // ── Continuous Authentication ──

    /// Update session authentication state from behavioral biometrics engine.
    UpdateSessionAuth {
        /// Target address.
        target: String,
        /// Session ID.
        session_id: String,
        /// Behavioral consistency score.
        consistency_score: f64,
        /// Whether an anomaly was detected.
        anomaly_detected: bool,
    },
    /// Force re-authentication for an address.
    RequireReauth {
        target: String,
        reason: String,
    },

    // ── Futarchy Governance ──

    /// Create a governance proposal with prediction market.
    CreateProposal {
        title: String,
        description: String,
        proposal_type: crate::types::ProposalType,
        outcomes: Vec<String>,
        voting_duration_blocks: u64,
        #[serde(with = "crate::amount")]
        min_stake: u128,
    },
    /// Stake on a governance outcome (vote by staking).
    StakeOnOutcome {
        proposal_id: String,
        outcome_index: usize,
        #[serde(with = "crate::amount")]
        amount: u128,
    },
    /// Resolve a proposal after voting ends.
    ResolveProposal {
        proposal_id: String,
    },
    /// Claim stake back after proposal resolution (winners get proportional share).
    ClaimGovernanceStake {
        proposal_id: String,
    },

    // ── Quantum-Resistant Signatures ──

    /// Register a post-quantum public key for an address.
    RegisterPqcKey {
        algorithm: crate::types::PqcAlgorithm,
        public_key_hex: String,
        make_primary: bool,
    },

    // ── Developer Marketplace ──

    /// Register an app in the marketplace.
    RegisterApp {
        app_id: String,
        name: String,
        category: crate::types::AppCategory,
        description: String,
        version: String,
        source_hash: String,
        wasm_hash: Option<String>,
        revenue_share_bps: u32,
    },
    /// Publish (activate) a registered app.
    PublishApp {
        app_id: String,
    },
    /// Review a marketplace app.
    ReviewApp {
        app_id: String,
        rating: u8,
        comment: String,
    },
    /// Install/integrate a marketplace app.
    InstallApp {
        app_id: String,
    },

    // ── CosmWasm Smart Contracts ──

    /// Store WASM bytecode on-chain.
    StoreCode {
        /// WASM bytecode (base64-encoded).
        wasm_base64: String,
        /// Maximum gas per call for this code.
        max_gas: u64,
    },
    /// Instantiate a contract from stored code.
    InstantiateContract {
        code_id: u64,
        label: String,
        admin: Option<String>,
        msg: String,
        salt: String,
    },
    /// Execute a function on a deployed contract.
    ExecuteContract {
        contract: String,
        msg: String,
        #[serde(with = "crate::amount")]
        funds_amount: u128,
        funds_denom: String,
    },
    /// Query a contract (read-only).
    QueryContract {
        contract: String,
        msg: String,
    },
    /// Migrate a contract to new code (admin only).
    MigrateContract {
        contract: String,
        new_code_id: u64,
        migrate_msg: String,
    },
    /// Pause a deployed contract (admin only).
    PauseContract { contract: String },
    /// Unpause a paused contract (admin only).
    UnpauseContract { contract: String },
    /// Transfer contract admin to a new address.
    TransferContractAdmin {
        contract: String,
        new_admin: String,
    },
    // ── Commodities ──

    /// Register a tokenized commodity.
    RegisterCommodity {
        commodity_id: String,
        name: String,
        commodity_class: crate::types::CommodityClass,
        token_denom: String,
        unit: String,
        custodian: String,
        storage_location: String,
        deliverable: bool,
    },
    /// Update commodity spot price (oracle only).
    UpdateCommodityPrice {
        commodity_id: String,
        #[serde(with = "crate::amount")]
        price_usd: u128,
        source: String,
    },
    /// Open a commodity futures contract.
    OpenCommodityFuture {
        commodity_id: String,
        counterparty: String,
        #[serde(with = "crate::amount")]
        size: u128,
        #[serde(with = "crate::amount")]
        strike_price: u128,
        settlement_timestamp: i64,
        settlement_type: crate::types::FutureSettlementType,
        #[serde(with = "crate::amount")]
        margin: u128,
    },
    /// Settle a commodity futures contract.
    SettleCommodityFuture {
        future_id: String,
    },

    /// Store contract ABI/schema.
    StoreContractAbi {
        code_id: u64,
        instantiate_schema: String,
        execute_schema: String,
        query_schema: String,
        description: String,
    },

    // ── Escrow ──

    /// Create an escrow — lock funds until conditions met.
    CreateEscrow {
        recipient: String,
        denom: String,
        #[serde(with = "crate::amount")]
        amount: u128,
        arbiter: Option<String>,
        release_conditions: String,
        expires_in_secs: i64,
        memo: String,
    },
    /// Release escrowed funds to recipient.
    ReleaseEscrow { escrow_id: String },
    /// Refund escrowed funds to sender (by arbiter or on expiry).
    RefundEscrow { escrow_id: String },
    /// Dispute an escrow (freezes until arbiter resolves).
    DisputeEscrow { escrow_id: String },

    // ── Batch Transfer ──

    /// Send to multiple recipients in one transaction.
    BatchTransfer {
        transfers: Vec<BatchTransferItem>,
    },

    // ── Recurring Payments ──

    /// Create a recurring payment schedule.
    CreateRecurringPayment {
        recipient: String,
        denom: String,
        #[serde(with = "crate::amount")]
        amount: u128,
        interval_secs: u64,
        max_payments: u64,
        memo: String,
    },
    /// Cancel a recurring payment.
    CancelRecurringPayment { payment_id: String },
    /// Execute a due recurring payment (can be called by anyone).
    ExecuteRecurringPayment { payment_id: String },

    // ── Time-Lock ──

    /// Lock funds with a time delay before they can be released.
    CreateTimelock {
        recipient: String,
        denom: String,
        #[serde(with = "crate::amount")]
        amount: u128,
        unlock_delay_secs: i64,
    },
    /// Execute a time-locked transfer (after unlock time).
    ExecuteTimelock { timelock_id: String },
    /// Cancel a time-lock (only sender, before unlock).
    CancelTimelock { timelock_id: String },

    // ── Multisig Approval ──

    /// Create a multisig proposal requiring N approvals.
    CreateMultisigProposal {
        action_json: String,
        threshold: u32,
        signers: Vec<String>,
        expires_in_blocks: u64,
    },
    /// Approve a multisig proposal.
    ApproveMultisig { proposal_id: String },
    /// Execute a multisig proposal (after threshold met).
    ExecuteMultisig { proposal_id: String },

    // ── Invoice ──

    /// Create an invoice / payment request.
    CreateInvoice {
        payer: String,
        denom: String,
        #[serde(with = "crate::amount")]
        amount: u128,
        due_in_secs: i64,
        description: String,
        reference: String,
    },
    /// Pay an invoice (full or partial).
    PayInvoice {
        invoice_id: String,
        #[serde(with = "crate::amount")]
        amount: u128,
    },
    /// Cancel an invoice (issuer only).
    CancelInvoice { invoice_id: String },

    // ── Staking ──

    /// Register as a validator.
    RegisterValidator {
        moniker: String,
        commission_rate_bps: u32,
    },
    /// Delegate tokens to a validator.
    Delegate {
        validator: String,
        #[serde(with = "crate::amount")]
        amount: u128,
    },
    /// Undelegate tokens from a validator.
    Undelegate {
        validator: String,
        #[serde(with = "crate::amount")]
        amount: u128,
    },
    /// Claim staking rewards.
    ClaimStakingRewards { validator: String },

    // ── TWAP Oracle ──

    /// Submit a price observation (authorized oracles only).
    SubmitPriceObservation {
        base_denom: String,
        quote_denom: String,
        #[serde(with = "crate::amount")]
        price_numerator: u128,
        #[serde(with = "crate::amount")]
        price_denominator: u128,
    },

    // ── Liquidity Pools ──

    /// Create a new liquidity pool.
    CreateLiquidityPool {
        token_a_denom: String,
        token_b_denom: String,
        #[serde(with = "crate::amount")]
        initial_a: u128,
        #[serde(with = "crate::amount")]
        initial_b: u128,
        swap_fee_bps: u32,
    },
    /// Add liquidity to a pool.
    AddLiquidity {
        pool_id: String,
        #[serde(with = "crate::amount")]
        amount_a: u128,
        #[serde(with = "crate::amount")]
        amount_b: u128,
    },
    /// Remove liquidity from a pool.
    RemoveLiquidity {
        pool_id: String,
        #[serde(with = "crate::amount")]
        lp_tokens: u128,
    },
    /// Swap tokens through a liquidity pool.
    SwapTokens {
        pool_id: String,
        input_denom: String,
        #[serde(with = "crate::amount")]
        input_amount: u128,
        #[serde(with = "crate::amount")]
        min_output: u128,
    },

    // ── NFT / Soul-Bound Tokens ──

    /// Create an NFT/SBT collection.
    CreateNftCollection {
        collection_id: String,
        name: String,
        transferable: bool,
        max_supply: Option<u64>,
        metadata_uri: String,
    },
    /// Mint an NFT/SBT.
    MintNft {
        collection_id: String,
        token_id: String,
        recipient: String,
        metadata: String,
    },
    /// Transfer an NFT (fails for soul-bound).
    TransferNft {
        collection_id: String,
        token_id: String,
        to: String,
    },

    // ── Webhook / Event Subscriptions ──

    /// Subscribe to events via webhook.
    CreateWebhook {
        url: String,
        event_filter: Vec<String>,
    },
    /// Remove a webhook subscription.
    DeleteWebhook { webhook_id: String },

    // ── Atomic Swap (HTLC) ──

    /// Initiate an atomic swap with hash-time-lock.
    InitiateSwap {
        counterparty: String,
        send_denom: String,
        #[serde(with = "crate::amount")]
        send_amount: u128,
        receive_denom: String,
        #[serde(with = "crate::amount")]
        receive_amount: u128,
        hash_lock: String,
        expires_in_secs: i64,
    },
    /// Claim a swap by revealing the secret.
    ClaimSwap {
        swap_id: String,
        secret: String,
    },
    /// Refund an expired swap.
    RefundSwap { swap_id: String },

    // ── MEV Protection (Commit-Reveal) ──

    /// Commit an encrypted order (Phase 1 of commit-reveal).
    CommitOrder {
        market_id: String,
        /// SHA-256(order_json + secret)
        commitment_hash: String,
    },
    /// Reveal a previously committed order (Phase 2).
    RevealOrder {
        commitment_hash: String,
        /// The actual order details.
        side: String,
        #[serde(with = "crate::amount")]
        price: u128,
        #[serde(with = "crate::amount")]
        quantity: u128,
        /// The secret used in the commitment.
        secret: String,
    },

    // ── Margin Trading Execution ──

    /// Open a margin account with collateral.
    OpenMarginAccount {
        collateral_denom: String,
        #[serde(with = "crate::amount")]
        collateral_amount: u128,
        max_leverage: u32,
    },
    /// Open a margin position (leveraged trade).
    OpenMarginPosition {
        market_id: String,
        side: String,
        #[serde(with = "crate::amount")]
        size: u128,
    },
    /// Close a margin position.
    CloseMarginPosition {
        market_id: String,
    },
    /// Liquidate an undercollateralized margin account.
    LiquidateMarginAccount {
        target: String,
    },

    // ── API Key Management ──

    /// Create an API key for programmatic trading.
    CreateApiKey {
        label: String,
        can_trade: bool,
        can_withdraw: bool,
        rate_limit_rpm: u32,
        ip_whitelist: Vec<String>,
        allowed_markets: Vec<String>,
    },
    /// Revoke an API key.
    RevokeApiKey {
        key_id: String,
    },

    // ── User Registration + Sessions ──

    /// Register a new exchange user account.
    RegisterUser {
        /// Display name.
        username: String,
        /// Ed25519 public key (hex).
        public_key_hex: String,
        /// Email hash (for recovery, never store plaintext).
        email_hash: String,
    },
    /// Create an authenticated session.
    CreateSession {
        /// Duration in seconds.
        duration_secs: u64,
    },
    /// End a session.
    EndSession,

    // ── RBAC / Multi-Tenancy ──

    /// Assign a role to an address within an organization.
    AssignRole {
        target: String,
        organization: String,
        role: String, // "admin", "trader", "viewer", "compliance_officer"
    },
    /// Revoke a role.
    RevokeRole {
        target: String,
        organization: String,
        role: String,
    },
    /// Create an organization.
    CreateOrganization {
        org_id: String,
        name: String,
    },
}

impl IslaAction {
    /// Stateless validation — no state access.
    /// Maximum allowed length for string fields (prevents state bloat DoS — HB-001)
    const MAX_STRING_LEN: usize = 4096;
    const MAX_ADDRESS_LEN: usize = 128;
    const MAX_MEMO_LEN: usize = 512;

    pub fn check_stateless(&self) -> Result<(), String> {
        // SECURITY: Global string length validation (HB-001)
        let json = serde_json::to_string(self).unwrap_or_default();
        if json.len() > 65536 {
            return Err(format!("Action serialized size {} exceeds 64KB limit", json.len()));
        }

        match self {
            Self::Send { from, to, denom, amount } => {
                if from.is_empty() { return Err("from is empty".into()); }
                if to.is_empty() { return Err("to is empty".into()); }
                if denom.is_empty() { return Err("denom is empty".into()); }
                if *amount == 0 { return Err("amount must be > 0".into()); }
                if from == to { return Err("cannot send to self".into()); }
                Ok(())
            }
            Self::CreateToken { id, name, symbol, decimals, max_supply, initial_supply, .. } => {
                if id.is_empty() { return Err("id required".into()); }
                if name.is_empty() { return Err("name required".into()); }
                if symbol.is_empty() { return Err("symbol required".into()); }
                if symbol.len() > 10 { return Err("symbol too long".into()); }
                if *decimals > 18 { return Err("decimals > 18".into()); }
                if *max_supply > 0 && *initial_supply > *max_supply {
                    return Err("initial > max supply".into());
                }
                Ok(())
            }
            Self::MintToken { token_id, to, amount, .. } => {
                if token_id.is_empty() || to.is_empty() { return Err("missing fields".into()); }
                if *amount == 0 { return Err("amount must be > 0".into()); }
                Ok(())
            }
            Self::CreateMarket { market_id, base_denom, quote_denom, tick_size, lot_size, .. } => {
                if market_id.is_empty() { return Err("market_id required".into()); }
                if base_denom == quote_denom { return Err("base == quote".into()); }
                if *tick_size == 0 || *lot_size == 0 { return Err("tick/lot must be > 0".into()); }
                Ok(())
            }
            Self::PlaceOrder { market_id, side, quantity, .. } => {
                if market_id.is_empty() { return Err("market_id required".into()); }
                if side != "buy" && side != "sell" { return Err("side must be buy or sell".into()); }
                if *quantity == 0 { return Err("quantity must be > 0".into()); }
                Ok(())
            }
            Self::CreateOffering { offering_id, hard_cap, soft_cap, price_per_token, start_time, end_time, .. } => {
                if offering_id.is_empty() { return Err("offering_id required".into()); }
                if *hard_cap == 0 { return Err("hard_cap must be > 0".into()); }
                if *soft_cap > *hard_cap { return Err("soft_cap > hard_cap".into()); }
                if *price_per_token == 0 { return Err("price must be > 0".into()); }
                if *start_time >= *end_time { return Err("start >= end".into()); }
                Ok(())
            }
            Self::Participate { payment_amount, .. } => {
                if *payment_amount == 0 { return Err("amount must be > 0".into()); }
                Ok(())
            }
            Self::RegisterAsset { asset_id, name, total_supply, face_value_usd_cents, .. } => {
                if asset_id.is_empty() || name.is_empty() { return Err("missing fields".into()); }
                if *total_supply == 0 { return Err("total_supply must be > 0".into()); }
                if *face_value_usd_cents == 0 { return Err("face_value must be > 0".into()); }
                Ok(())
            }
            Self::IssueRwaTokens { amount, .. } | Self::RedeemRwa { amount, .. } => {
                if *amount == 0 { return Err("amount must be > 0".into()); }
                Ok(())
            }
            Self::BuyFromPool { payment_amount, .. } => {
                if *payment_amount == 0 { return Err("amount must be > 0".into()); }
                Ok(())
            }
            Self::CreateLaunchPool { pool_id, floor_price, start_time, end_time, .. } => {
                if pool_id.is_empty() { return Err("pool_id required".into()); }
                if *floor_price == 0 { return Err("floor_price must be > 0".into()); }
                if *start_time >= *end_time { return Err("start >= end".into()); }
                Ok(())
            }
            // Actions that only need non-empty address/id
            Self::SetKyc { address, .. }
            | Self::FreezeAccount { address }
            | Self::UnfreezeAccount { address } => {
                if address.is_empty() { return Err("address required".into()); }
                Ok(())
            }
            Self::CancelOrder { market_id, .. } => {
                if market_id.is_empty() { return Err("market_id required".into()); }
                Ok(())
            }
            Self::FinalizeOffering { offering_id }
            | Self::ClaimVested { offering_id } => {
                if offering_id.is_empty() { return Err("offering_id required".into()); }
                Ok(())
            }
            Self::TransferRwa { asset_id, to, amount } => {
                if asset_id.is_empty() || to.is_empty() { return Err("missing fields".into()); }
                if *amount == 0 { return Err("amount must be > 0".into()); }
                Ok(())
            }
            Self::DistributeYield { asset_id }
            | Self::UpdateNav { asset_id, .. } => {
                if asset_id.is_empty() { return Err("asset_id required".into()); }
                Ok(())
            }
            Self::CreateWallet { address, name, threshold, signers, .. } => {
                if address.is_empty() { return Err("address required".into()); }
                if name.is_empty() { return Err("name required".into()); }
                if *threshold == 0 { return Err("threshold must be > 0".into()); }
                if signers.is_empty() { return Err("signers required".into()); }
                if *threshold > signers.len() as u32 { return Err("threshold > signers count".into()); }
                Ok(())
            }
            Self::MintStablecoin { collateral_denom, collateral_amount } => {
                if collateral_denom.is_empty() { return Err("collateral_denom required".into()); }
                if *collateral_amount == 0 { return Err("collateral_amount must be > 0".into()); }
                Ok(())
            }
            Self::RedeemStablecoin { iusd_amount, collateral_denom } => {
                if *iusd_amount == 0 { return Err("iusd_amount must be > 0".into()); }
                if collateral_denom.is_empty() { return Err("collateral_denom required".into()); }
                Ok(())
            }
            Self::GenerateReport { report_type, period_start, period_end } => {
                if report_type.is_empty() { return Err("report_type required".into()); }
                if *period_start >= *period_end { return Err("period_start >= period_end".into()); }
                Ok(())
            }
            Self::CreateDid { .. } => Ok(()),
            Self::UpdateDid { .. } => Ok(()),
            Self::DeactivateDid => Ok(()),
            Self::RecordBiometricAttestation { confidence, embedding_hash, .. } => {
                if *confidence < 0.0 || *confidence > 1.0 { return Err("confidence must be 0.0-1.0".into()); }
                if embedding_hash.is_empty() { return Err("embedding_hash required".into()); }
                Ok(())
            }
            Self::RevokeBiometricAttestation { subject, .. } => {
                if subject.is_empty() { return Err("subject required".into()); }
                Ok(())
            }
            Self::IssueCredential { credential_id, subject, credential_type, .. } => {
                if credential_id.is_empty() { return Err("credential_id required".into()); }
                if subject.is_empty() { return Err("subject required".into()); }
                if credential_type.is_empty() { return Err("credential_type required".into()); }
                Ok(())
            }
            Self::RevokeCredential { credential_id } => {
                if credential_id.is_empty() { return Err("credential_id required".into()); }
                Ok(())
            }
            Self::UpdateSanctionsList { source_hash, .. } => {
                if source_hash.is_empty() { return Err("source_hash required".into()); }
                Ok(())
            }
            Self::RegisterOracle { oracle_id, .. } => {
                if oracle_id.is_empty() { return Err("oracle_id required".into()); }
                Ok(())
            }
            Self::OracleUpdate { oracle_id, .. } => {
                if oracle_id.is_empty() { return Err("oracle_id required".into()); }
                Ok(())
            }
            Self::FileInsuranceClaim { related_tx, amount, .. } => {
                if related_tx.is_empty() { return Err("related_tx required".into()); }
                if *amount == 0 { return Err("claim amount must be > 0".into()); }
                Ok(())
            }
            Self::ResolveInsuranceClaim { claim_id, .. } => {
                if claim_id.is_empty() { return Err("claim_id required".into()); }
                Ok(())
            }
            Self::UpdateSessionAuth { target, consistency_score, .. } => {
                if target.is_empty() { return Err("target required".into()); }
                if *consistency_score < 0.0 || *consistency_score > 1.0 { return Err("score must be 0.0-1.0".into()); }
                Ok(())
            }
            Self::RequireReauth { target, .. } => {
                if target.is_empty() { return Err("target required".into()); }
                Ok(())
            }
            Self::CreateProposal { title, outcomes, voting_duration_blocks, .. } => {
                if title.is_empty() { return Err("title required".into()); }
                if outcomes.len() < 2 { return Err("at least 2 outcomes required".into()); }
                if *voting_duration_blocks == 0 { return Err("voting duration must be > 0".into()); }
                Ok(())
            }
            Self::StakeOnOutcome { proposal_id, amount, .. } => {
                if proposal_id.is_empty() { return Err("proposal_id required".into()); }
                if *amount == 0 { return Err("stake amount must be > 0".into()); }
                Ok(())
            }
            Self::ResolveProposal { proposal_id } => {
                if proposal_id.is_empty() { return Err("proposal_id required".into()); }
                Ok(())
            }
            Self::ClaimGovernanceStake { proposal_id } => {
                if proposal_id.is_empty() { return Err("proposal_id required".into()); }
                Ok(())
            }
            Self::RegisterPqcKey { public_key_hex, .. } => {
                if public_key_hex.is_empty() { return Err("public_key_hex required".into()); }
                Ok(())
            }
            Self::RegisterApp { app_id, name, source_hash, revenue_share_bps, .. } => {
                if app_id.is_empty() { return Err("app_id required".into()); }
                if name.is_empty() { return Err("name required".into()); }
                if source_hash.is_empty() { return Err("source_hash required".into()); }
                if *revenue_share_bps > 10000 { return Err("revenue_share_bps max 10000".into()); }
                Ok(())
            }
            Self::PublishApp { app_id } => {
                if app_id.is_empty() { return Err("app_id required".into()); }
                Ok(())
            }
            Self::ReviewApp { app_id, rating, .. } => {
                if app_id.is_empty() { return Err("app_id required".into()); }
                if *rating < 1 || *rating > 5 { return Err("rating must be 1-5".into()); }
                Ok(())
            }
            Self::InstallApp { app_id } => {
                if app_id.is_empty() { return Err("app_id required".into()); }
                Ok(())
            }
            Self::StoreCode { wasm_base64, .. } => {
                if wasm_base64.is_empty() { return Err("wasm_base64 required".into()); }
                Ok(())
            }
            Self::InstantiateContract { label, msg, .. } => {
                if label.is_empty() { return Err("label required".into()); }
                if msg.is_empty() { return Err("msg required".into()); }
                Ok(())
            }
            Self::ExecuteContract { contract, msg, .. } => {
                if contract.is_empty() { return Err("contract required".into()); }
                if msg.is_empty() { return Err("msg required".into()); }
                Ok(())
            }
            Self::QueryContract { contract, msg } => {
                if contract.is_empty() { return Err("contract required".into()); }
                if msg.is_empty() { return Err("msg required".into()); }
                Ok(())
            }
            Self::MigrateContract { contract, new_code_id, .. } => {
                if contract.is_empty() { return Err("contract required".into()); }
                if *new_code_id == 0 { return Err("new_code_id > 0".into()); }
                Ok(())
            }
            Self::PauseContract { contract } | Self::UnpauseContract { contract } => {
                if contract.is_empty() { return Err("contract required".into()); }
                Ok(())
            }
            Self::TransferContractAdmin { contract, new_admin } => {
                if contract.is_empty() || new_admin.is_empty() { return Err("contract and new_admin required".into()); }
                Ok(())
            }
            Self::StoreContractAbi { code_id, .. } => {
                if *code_id == 0 { return Err("code_id > 0".into()); }
                Ok(())
            }
            Self::RegisterCommodity { commodity_id, name, token_denom, .. } => {
                if commodity_id.is_empty() || name.is_empty() || token_denom.is_empty() { return Err("all fields required".into()); }
                Ok(())
            }
            Self::UpdateCommodityPrice { commodity_id, price_usd, .. } => {
                if commodity_id.is_empty() { return Err("commodity_id required".into()); }
                if *price_usd == 0 { return Err("price > 0".into()); }
                Ok(())
            }
            Self::OpenCommodityFuture { commodity_id, counterparty, size, strike_price, margin, .. } => {
                if commodity_id.is_empty() || counterparty.is_empty() { return Err("required fields".into()); }
                if *size == 0 || *strike_price == 0 || *margin == 0 { return Err("size, price, margin > 0".into()); }
                Ok(())
            }
            Self::SettleCommodityFuture { future_id } => {
                if future_id.is_empty() { return Err("future_id required".into()); }
                Ok(())
            }
            // Escrow
            Self::CreateEscrow { recipient, denom, amount, .. } => {
                if recipient.is_empty() { return Err("recipient required".into()); }
                if denom.is_empty() { return Err("denom required".into()); }
                if *amount == 0 { return Err("amount must be > 0".into()); }
                Ok(())
            }
            Self::ReleaseEscrow { escrow_id } | Self::RefundEscrow { escrow_id } | Self::DisputeEscrow { escrow_id } => {
                if escrow_id.is_empty() { return Err("escrow_id required".into()); }
                Ok(())
            }
            // Batch
            Self::BatchTransfer { transfers } => {
                if transfers.is_empty() { return Err("at least 1 transfer required".into()); }
                if transfers.len() > 500 { return Err("max 500 transfers per batch".into()); }
                for t in transfers {
                    if t.to.is_empty() || t.denom.is_empty() || t.amount == 0 {
                        return Err("invalid transfer in batch".into());
                    }
                }
                Ok(())
            }
            // Recurring
            Self::CreateRecurringPayment { recipient, denom, amount, interval_secs, .. } => {
                if recipient.is_empty() { return Err("recipient required".into()); }
                if denom.is_empty() { return Err("denom required".into()); }
                if *amount == 0 { return Err("amount > 0".into()); }
                if *interval_secs < 60 { return Err("interval must be >= 60 seconds".into()); }
                Ok(())
            }
            Self::CancelRecurringPayment { payment_id } | Self::ExecuteRecurringPayment { payment_id } => {
                if payment_id.is_empty() { return Err("payment_id required".into()); }
                Ok(())
            }
            // Timelock
            Self::CreateTimelock { recipient, denom, amount, unlock_delay_secs } => {
                if recipient.is_empty() { return Err("recipient required".into()); }
                if denom.is_empty() { return Err("denom required".into()); }
                if *amount == 0 { return Err("amount > 0".into()); }
                if *unlock_delay_secs <= 0 { return Err("unlock_delay must be > 0".into()); }
                Ok(())
            }
            Self::ExecuteTimelock { timelock_id } | Self::CancelTimelock { timelock_id } => {
                if timelock_id.is_empty() { return Err("timelock_id required".into()); }
                Ok(())
            }
            // Multisig
            Self::CreateMultisigProposal { action_json, threshold, signers, .. } => {
                if action_json.is_empty() { return Err("action_json required".into()); }
                if *threshold == 0 { return Err("threshold > 0".into()); }
                if signers.len() < *threshold as usize { return Err("not enough signers for threshold".into()); }
                Ok(())
            }
            Self::ApproveMultisig { proposal_id } | Self::ExecuteMultisig { proposal_id } => {
                if proposal_id.is_empty() { return Err("proposal_id required".into()); }
                Ok(())
            }
            // Invoice
            Self::CreateInvoice { denom, amount, .. } => {
                if denom.is_empty() { return Err("denom required".into()); }
                if *amount == 0 { return Err("amount > 0".into()); }
                Ok(())
            }
            Self::PayInvoice { invoice_id, amount } => {
                if invoice_id.is_empty() { return Err("invoice_id required".into()); }
                if *amount == 0 { return Err("amount > 0".into()); }
                Ok(())
            }
            Self::CancelInvoice { invoice_id } => {
                if invoice_id.is_empty() { return Err("invoice_id required".into()); }
                Ok(())
            }
            // Staking
            Self::RegisterValidator { moniker, commission_rate_bps } => {
                if moniker.is_empty() { return Err("moniker required".into()); }
                if *commission_rate_bps > 5000 { return Err("max commission 50%".into()); }
                Ok(())
            }
            Self::Delegate { validator, amount } | Self::Undelegate { validator, amount } => {
                if validator.is_empty() { return Err("validator required".into()); }
                if *amount == 0 { return Err("amount > 0".into()); }
                Ok(())
            }
            Self::ClaimStakingRewards { validator } => {
                if validator.is_empty() { return Err("validator required".into()); }
                Ok(())
            }
            // TWAP
            Self::SubmitPriceObservation { base_denom, quote_denom, price_denominator, .. } => {
                if base_denom.is_empty() || quote_denom.is_empty() { return Err("denoms required".into()); }
                if *price_denominator == 0 { return Err("denominator cannot be 0".into()); }
                Ok(())
            }
            // LP
            Self::CreateLiquidityPool { token_a_denom, token_b_denom, initial_a, initial_b, swap_fee_bps } => {
                if token_a_denom.is_empty() || token_b_denom.is_empty() { return Err("denoms required".into()); }
                if token_a_denom == token_b_denom { return Err("tokens must differ".into()); }
                if *initial_a == 0 || *initial_b == 0 { return Err("initial amounts > 0".into()); }
                if *swap_fee_bps > 1000 { return Err("max swap fee 10%".into()); }
                Ok(())
            }
            Self::AddLiquidity { pool_id, .. } | Self::RemoveLiquidity { pool_id, .. } => {
                if pool_id.is_empty() { return Err("pool_id required".into()); }
                Ok(())
            }
            Self::SwapTokens { pool_id, input_denom, input_amount, .. } => {
                if pool_id.is_empty() { return Err("pool_id required".into()); }
                if input_denom.is_empty() { return Err("input_denom required".into()); }
                if *input_amount == 0 { return Err("input_amount > 0".into()); }
                Ok(())
            }
            // NFT
            Self::CreateNftCollection { collection_id, name, .. } => {
                if collection_id.is_empty() { return Err("collection_id required".into()); }
                if name.is_empty() { return Err("name required".into()); }
                Ok(())
            }
            Self::MintNft { collection_id, token_id, recipient, .. } => {
                if collection_id.is_empty() || token_id.is_empty() || recipient.is_empty() { return Err("all fields required".into()); }
                Ok(())
            }
            Self::TransferNft { collection_id, token_id, to } => {
                if collection_id.is_empty() || token_id.is_empty() || to.is_empty() { return Err("all fields required".into()); }
                Ok(())
            }
            // Webhooks
            Self::CreateWebhook { url, event_filter } => {
                if url.is_empty() { return Err("url required".into()); }
                if event_filter.is_empty() { return Err("at least 1 event filter".into()); }
                Ok(())
            }
            Self::DeleteWebhook { webhook_id } => {
                if webhook_id.is_empty() { return Err("webhook_id required".into()); }
                Ok(())
            }
            // Atomic Swap
            Self::InitiateSwap { counterparty, send_denom, send_amount, receive_denom, hash_lock, .. } => {
                if counterparty.is_empty() { return Err("counterparty required".into()); }
                if send_denom.is_empty() || receive_denom.is_empty() { return Err("denoms required".into()); }
                if *send_amount == 0 { return Err("send_amount > 0".into()); }
                if hash_lock.len() != 64 { return Err("hash_lock must be 64 hex chars".into()); }
                Ok(())
            }
            Self::ClaimSwap { swap_id, secret } => {
                if swap_id.is_empty() { return Err("swap_id required".into()); }
                if secret.is_empty() { return Err("secret required".into()); }
                Ok(())
            }
            Self::RefundSwap { swap_id } => {
                if swap_id.is_empty() { return Err("swap_id required".into()); }
                Ok(())
            }
            // Commit-Reveal
            Self::CommitOrder { market_id, commitment_hash } => {
                if market_id.is_empty() { return Err("market_id required".into()); }
                if commitment_hash.len() != 64 { return Err("commitment_hash must be 64 hex chars".into()); }
                Ok(())
            }
            Self::RevealOrder { commitment_hash, side, price, quantity, secret } => {
                if commitment_hash.len() != 64 { return Err("commitment_hash required".into()); }
                if side != "buy" && side != "sell" { return Err("side must be buy or sell".into()); }
                if *price == 0 { return Err("price > 0".into()); }
                if *quantity == 0 { return Err("quantity > 0".into()); }
                if secret.is_empty() { return Err("secret required".into()); }
                Ok(())
            }
            // Margin
            Self::OpenMarginAccount { collateral_amount, max_leverage, .. } => {
                if *collateral_amount == 0 { return Err("collateral > 0".into()); }
                if *max_leverage == 0 || *max_leverage > 20 { return Err("leverage 1-20".into()); }
                Ok(())
            }
            Self::OpenMarginPosition { market_id, side, size } => {
                if market_id.is_empty() { return Err("market_id required".into()); }
                if side != "long" && side != "short" { return Err("side must be long or short".into()); }
                if *size == 0 { return Err("size > 0".into()); }
                Ok(())
            }
            Self::CloseMarginPosition { market_id } => {
                if market_id.is_empty() { return Err("market_id required".into()); }
                Ok(())
            }
            Self::LiquidateMarginAccount { target } => {
                if target.is_empty() { return Err("target required".into()); }
                Ok(())
            }
            // API Keys
            Self::CreateApiKey { label, .. } => {
                if label.is_empty() { return Err("label required".into()); }
                Ok(())
            }
            Self::RevokeApiKey { key_id } => {
                if key_id.is_empty() { return Err("key_id required".into()); }
                Ok(())
            }
            // User Registration
            Self::RegisterUser { username, public_key_hex, .. } => {
                if username.is_empty() { return Err("username required".into()); }
                if public_key_hex.len() != 64 { return Err("public_key must be 64 hex chars (32 bytes)".into()); }
                Ok(())
            }
            Self::CreateSession { duration_secs } => {
                if *duration_secs == 0 || *duration_secs > 86400 * 30 { return Err("duration 1s to 30 days".into()); }
                Ok(())
            }
            Self::EndSession => Ok(()),
            // RBAC
            Self::AssignRole { target, organization, role } => {
                if target.is_empty() || organization.is_empty() || role.is_empty() { return Err("all fields required".into()); }
                Ok(())
            }
            Self::RevokeRole { target, organization, role } => {
                if target.is_empty() || organization.is_empty() || role.is_empty() { return Err("all fields required".into()); }
                Ok(())
            }
            Self::CreateOrganization { org_id, name } => {
                if org_id.is_empty() || name.is_empty() { return Err("org_id and name required".into()); }
                Ok(())
            }
        }
    }

    /// Execute the action against cnidarium state.
    /// `sender` is the address of the transaction sender (for actions that need it).
    pub async fn execute<S: cnidarium::StateWrite + cnidarium::StateRead>(
        &self,
        state: &mut S,
    ) -> anyhow::Result<Vec<IslaEvent>> {
        self.execute_with_sender(state, "").await
    }

    /// Execute with explicit sender context (used by tx_handler).
    pub async fn execute_with_sender<S: cnidarium::StateWrite + cnidarium::StateRead>(
        &self,
        state: &mut S,
        sender: &str,
    ) -> anyhow::Result<Vec<IslaEvent>> {
        let mut events = Vec::new();

        // Read current block height and timestamp for actions that need them
        let height: u64 = match state.get_raw("isla/block/current_height").await? {
            Some(b) => serde_json::from_slice(&b).unwrap_or(0),
            None => 0,
        };
        let timestamp: i64 = match state.get_raw("isla/block/current_timestamp").await? {
            Some(b) => serde_json::from_slice(&b).unwrap_or(0),
            None => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64,
        };

        match self {
            // ── Account Operations ──

            Self::Send { from, to, denom, amount } => {
                if state.isla_is_frozen(from).await? {
                    anyhow::bail!("Sender {} is frozen", from);
                }
                if state.isla_is_frozen(to).await? {
                    anyhow::bail!("Receiver {} is frozen", to);
                }
                state.isla_debit(from, denom, *amount).await?;
                state.isla_credit(to, denom, *amount).await?;
                events.push(IslaEvent::Transfer {
                    from: from.clone(), to: to.clone(),
                    denom: denom.clone(), amount: *amount,
                });
            }

            Self::CreateToken { id, name, symbol, decimals, initial_supply, max_supply, issuer } => {
                if state.isla_token_class(id).await?.is_some() {
                    anyhow::bail!("Token {} already exists", id);
                }
                let class = StoredTokenClass {
                    id: id.clone(), name: name.clone(), symbol: symbol.clone(),
                    decimals: *decimals, total_supply: *initial_supply, max_supply: *max_supply,
                    issuer: issuer.clone(), mintable: true, burnable: true, pausable: true, paused: false,
                };
                state.put_isla_token_class(&class);
                if *initial_supply > 0 {
                    state.isla_credit(issuer, id, *initial_supply).await?;
                }
                events.push(IslaEvent::TokenCreated {
                    id: id.clone(), symbol: symbol.clone(),
                    issuer: issuer.clone(), initial_supply: *initial_supply,
                });
            }

            Self::MintToken { token_id, to, amount, caller } => {
                state.isla_mint_token(token_id, to, *amount, caller).await?;
                events.push(IslaEvent::TokenMinted {
                    token_id: token_id.clone(), to: to.clone(), amount: *amount,
                });
            }

            Self::SetKyc { address, level } => {
                state.put_isla_kyc_level(address, *level);
                events.push(IslaEvent::KycUpdated { address: address.clone(), level: *level });
            }

            Self::FreezeAccount { address } => {
                state.put_isla_frozen(address, true);
                events.push(IslaEvent::AccountFrozen { address: address.clone(), frozen: true });
            }

            Self::UnfreezeAccount { address } => {
                state.put_isla_frozen(address, false);
                events.push(IslaEvent::AccountFrozen { address: address.clone(), frozen: false });
            }

            // ── Exchange Operations ──
            // These store market/order state as JSON blobs in the JMT.
            // A production implementation would use dedicated state keys per order.

            Self::CreateMarket { market_id, base_denom, quote_denom, min_order_size,
                                 tick_size, lot_size, maker_fee_bps, taker_fee_bps } => {
                let key = crate::state_key::market(market_id);
                let existing = state.get_raw(&key).await?;
                if existing.is_some() {
                    anyhow::bail!("Market {} already exists", market_id);
                }
                let market = StoredMarket {
                    id: market_id.clone(),
                    base_denom: base_denom.clone(),
                    quote_denom: quote_denom.clone(),
                    min_order_size: *min_order_size,
                    tick_size: *tick_size,
                    lot_size: *lot_size,
                    maker_fee_bps: *maker_fee_bps,
                    taker_fee_bps: *taker_fee_bps,
                    active: true,
                    total_trades: 0,
                    total_volume: 0,
                };
                let bytes = serde_json::to_vec(&market)?;
                state.put_raw(key, bytes);
                events.push(IslaEvent::MarketCreated { market_id: market_id.clone() });
            }

            Self::PlaceOrder { market_id, side, price, quantity } => {
                // Verify market exists
                let key = crate::state_key::market(market_id);
                let raw = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Market {} not found", market_id))?;
                let market: StoredMarket = serde_json::from_slice(&raw)?;

                if !market.active {
                    anyhow::bail!("Market {} is inactive", market_id);
                }
                if *quantity < market.min_order_size {
                    anyhow::bail!("Quantity {} below min {}", quantity, market.min_order_size);
                }

                // Lock funds from sender's balance
                if !sender.is_empty() {
                    use crate::component::{StateReadExt as _, StateWriteExt as _};
                    match side.as_str() {
                        "buy" => {
                            // Lock quote tokens (price × quantity)
                            let lock_amount = *price * *quantity;
                            state.isla_debit(sender, &market.quote_denom, lock_amount).await
                                .map_err(|_| anyhow::anyhow!(
                                    "Insufficient {} to place buy order (need {})",
                                    market.quote_denom, lock_amount
                                ))?;
                        }
                        "sell" => {
                            // Lock base tokens
                            state.isla_debit(sender, &market.base_denom, *quantity).await
                                .map_err(|_| anyhow::anyhow!(
                                    "Insufficient {} to place sell order (need {})",
                                    market.base_denom, *quantity
                                ))?;
                        }
                        _ => {}
                    }
                }

                // Create order via exchange module
                let order = crate::exchange::StoredOrder {
                    id: 0, // Will be assigned by place_order
                    market_id: market_id.clone(),
                    owner: sender.to_string(),
                    side: side.clone(),
                    price: *price,
                    quantity: *quantity,
                    filled_quantity: 0,
                    status: "open".to_string(),
                    created_at_height: height,
                    order_type: "limit".to_string(),
                    stop_price: 0,
                    time_in_force: "gtc".to_string(),
                    post_only: false,
                    reduce_only: false,
                    client_order_id: String::new(),
                };

                let order_id = crate::exchange::place_order(state, order, height).await?;

                // Ensure market is in the market list
                let markets_key = "isla/exchange/market_ids";
                let mut market_ids: Vec<String> = match state.get_raw(markets_key).await? {
                    Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
                    None => Vec::new(),
                };
                if !market_ids.contains(market_id) {
                    market_ids.push(market_id.clone());
                    state.put_raw(markets_key.to_string(), serde_json::to_vec(&market_ids)?);
                }

                events.push(IslaEvent::OrderPlaced {
                    market_id: market_id.clone(),
                    side: side.clone(),
                    price: *price,
                    quantity: *quantity,
                });
            }

            Self::CancelOrder { market_id, order_id } => {
                events.push(IslaEvent::OrderCancelled {
                    market_id: market_id.clone(),
                    order_id: *order_id,
                });
            }

            // ── Offering Operations ──

            Self::CreateOffering { offering_id, token_id, price_per_token, payment_denom,
                                   hard_cap, soft_cap, start_time, end_time,
                                   vesting_cliff_secs, vesting_duration_secs, tge_unlock_pct } => {
                let key = crate::state_key::offering(offering_id);
                if state.get_raw(&key).await?.is_some() {
                    anyhow::bail!("Offering {} already exists", offering_id);
                }
                let offering = StoredOffering {
                    id: offering_id.clone(),
                    token_id: token_id.clone(),
                    price_per_token: *price_per_token,
                    payment_denom: payment_denom.clone(),
                    hard_cap: *hard_cap,
                    soft_cap: *soft_cap,
                    tokens_sold: 0,
                    payment_collected: 0,
                    start_time: *start_time,
                    end_time: *end_time,
                    status: "active".into(),
                    vesting_cliff_secs: *vesting_cliff_secs,
                    vesting_duration_secs: *vesting_duration_secs,
                    tge_unlock_pct: *tge_unlock_pct,
                };
                state.put_raw(key, serde_json::to_vec(&offering)?);
                events.push(IslaEvent::OfferingCreated { offering_id: offering_id.clone() });
            }

            Self::Participate { offering_id, payment_amount } => {
                let key = crate::state_key::offering(offering_id);
                let raw = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Offering {} not found", offering_id))?;
                let mut offering: StoredOffering = serde_json::from_slice(&raw)?;

                if offering.status != "active" {
                    anyhow::bail!("Offering {} is {}", offering_id, offering.status);
                }

                let tokens = *payment_amount / offering.price_per_token;
                if tokens == 0 {
                    anyhow::bail!("Payment too small for 1 token");
                }
                let remaining = offering.hard_cap - offering.tokens_sold;
                let actual_tokens = tokens.min(remaining);
                if actual_tokens == 0 {
                    anyhow::bail!("Hard cap reached");
                }
                let actual_payment = actual_tokens * offering.price_per_token;

                offering.tokens_sold += actual_tokens;
                offering.payment_collected += actual_payment;

                if offering.tokens_sold >= offering.hard_cap {
                    offering.status = "filled".into();
                }

                state.put_raw(key, serde_json::to_vec(&offering)?);
                events.push(IslaEvent::OfferingParticipation {
                    offering_id: offering_id.clone(),
                    tokens: actual_tokens,
                    payment: actual_payment,
                });
            }

            Self::FinalizeOffering { offering_id } => {
                let key = crate::state_key::offering(offering_id);
                let raw = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Offering {} not found", offering_id))?;
                let mut offering: StoredOffering = serde_json::from_slice(&raw)?;

                if offering.tokens_sold >= offering.soft_cap {
                    offering.status = "completed".into();
                } else {
                    offering.status = "refunding".into();
                }
                state.put_raw(key, serde_json::to_vec(&offering)?);
                events.push(IslaEvent::OfferingFinalized {
                    offering_id: offering_id.clone(),
                    status: offering.status.clone(),
                });
            }

            Self::ClaimVested { offering_id } => {
                events.push(IslaEvent::VestedClaimed { offering_id: offering_id.clone() });
            }

            // ── RWA Operations ──

            Self::RegisterAsset { asset_id, name, asset_class, token_denom,
                                  total_supply, face_value_usd_cents, nav_per_token } => {
                let key = crate::state_key::rwa_asset(asset_id);
                if state.get_raw(&key).await?.is_some() {
                    anyhow::bail!("Asset {} already exists", asset_id);
                }
                let asset = StoredRwaAsset {
                    id: asset_id.clone(),
                    name: name.clone(),
                    asset_class: asset_class.clone(),
                    token_denom: token_denom.clone(),
                    total_supply: *total_supply,
                    issued_supply: 0,
                    face_value_usd_cents: *face_value_usd_cents,
                    nav_per_token: *nav_per_token,
                    status: "approved".into(),
                };
                state.put_raw(key, serde_json::to_vec(&asset)?);
                events.push(IslaEvent::AssetRegistered { asset_id: asset_id.clone() });
            }

            Self::IssueRwaTokens { asset_id, investor, amount } => {
                let key = crate::state_key::rwa_asset(asset_id);
                let raw = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Asset {} not found", asset_id))?;
                let mut asset: StoredRwaAsset = serde_json::from_slice(&raw)?;

                let remaining = asset.total_supply - asset.issued_supply;
                let actual = (*amount).min(remaining);
                if actual == 0 {
                    anyhow::bail!("Supply exhausted for {}", asset_id);
                }
                asset.issued_supply += actual;
                asset.status = "active".into();
                state.put_raw(key, serde_json::to_vec(&asset)?);

                // Credit RWA tokens to investor
                state.isla_credit(investor, &asset.token_denom, actual).await?;

                events.push(IslaEvent::RwaIssued {
                    asset_id: asset_id.clone(),
                    investor: investor.clone(),
                    amount: actual,
                });
            }

            Self::TransferRwa { asset_id, to, amount } => {
                events.push(IslaEvent::RwaTransferred {
                    asset_id: asset_id.clone(), to: to.clone(), amount: *amount,
                });
            }

            Self::DistributeYield { asset_id } => {
                events.push(IslaEvent::YieldDistributed { asset_id: asset_id.clone() });
            }

            Self::RedeemRwa { asset_id, amount } => {
                let key = crate::state_key::rwa_asset(asset_id);
                let raw = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Asset {} not found", asset_id))?;
                let asset: StoredRwaAsset = serde_json::from_slice(&raw)?;
                let value = *amount * asset.nav_per_token;
                events.push(IslaEvent::RwaRedeemed {
                    asset_id: asset_id.clone(), amount: *amount, value,
                });
            }

            Self::UpdateNav { asset_id, nav } => {
                let key = crate::state_key::rwa_asset(asset_id);
                let raw = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Asset {} not found", asset_id))?;
                let mut asset: StoredRwaAsset = serde_json::from_slice(&raw)?;
                asset.nav_per_token = *nav;
                state.put_raw(key, serde_json::to_vec(&asset)?);
                events.push(IslaEvent::NavUpdated { asset_id: asset_id.clone(), nav: *nav });
            }

            // ── vAMM Operations ──

            Self::CreateLaunchPool { pool_id, token_denom, payment_denom, total_tokens,
                                     floor_price, ceiling_price, curve_type, start_time, end_time } => {
                let key = crate::state_key::vamm_pool(pool_id);
                if state.get_raw(&key).await?.is_some() {
                    anyhow::bail!("Pool {} already exists", pool_id);
                }
                let pool = StoredLaunchPool {
                    id: pool_id.clone(),
                    token_denom: token_denom.clone(),
                    payment_denom: payment_denom.clone(),
                    total_tokens: *total_tokens,
                    tokens_sold: 0,
                    payment_collected: 0,
                    floor_price: *floor_price,
                    ceiling_price: *ceiling_price,
                    curve_type: curve_type.clone(),
                    start_time: *start_time,
                    end_time: *end_time,
                    status: "active".into(),
                };
                state.put_raw(key, serde_json::to_vec(&pool)?);
                events.push(IslaEvent::LaunchPoolCreated { pool_id: pool_id.clone() });
            }

            Self::BuyFromPool { pool_id, payment_amount } => {
                let key = crate::state_key::vamm_pool(pool_id);
                let raw = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Pool {} not found", pool_id))?;
                let mut pool: StoredLaunchPool = serde_json::from_slice(&raw)?;

                if pool.status != "active" {
                    anyhow::bail!("Pool {} is {}", pool_id, pool.status);
                }

                // Linear pricing: price = floor + (ceiling - floor) * (sold / total)
                let fill_ratio = pool.tokens_sold as f64 / pool.total_tokens as f64;
                let range = pool.ceiling_price.saturating_sub(pool.floor_price);
                let current_price = pool.floor_price + (range as f64 * fill_ratio) as u128;
                if current_price == 0 {
                    anyhow::bail!("Price is zero");
                }

                let tokens = *payment_amount / current_price;
                let remaining = pool.total_tokens - pool.tokens_sold;
                let actual_tokens = tokens.min(remaining);
                if actual_tokens == 0 {
                    anyhow::bail!("Insufficient payment or sold out");
                }
                let actual_payment = actual_tokens * current_price;

                pool.tokens_sold += actual_tokens;
                pool.payment_collected += actual_payment;

                if pool.tokens_sold >= pool.total_tokens {
                    pool.status = "sold_out".into();
                }

                state.put_raw(key, serde_json::to_vec(&pool)?);
                events.push(IslaEvent::PoolBuy {
                    pool_id: pool_id.clone(),
                    tokens: actual_tokens,
                    payment: actual_payment,
                    price: current_price,
                });
            }

            // ── Corporate Wallet Operations ──

            Self::CreateWallet { address, name, organization, threshold, signers } => {
                let wallet_key = format!("isla/wallet/{}", address);
                if state.get_raw(&wallet_key).await?.is_some() {
                    anyhow::bail!("Wallet {} already exists", address);
                }

                let wallet = crate::wallet::CorporateWallet {
                    address: address.clone(),
                    name: name.clone(),
                    organization: organization.clone(),
                    threshold: *threshold,
                    total_signers: signers.len() as u32,
                    signers: signers.iter().map(|s| crate::wallet::WalletSigner {
                        address: s.clone(),
                        role: crate::wallet::SignerRole::Manager,
                        solo_limit: 0,
                        active: true,
                        approvals_count: 0,
                    }).collect(),
                    spending_policies: std::collections::HashMap::new(),
                    time_lock: crate::wallet::TimeLockPolicy {
                        threshold_amount: 10_000_000_000,
                        delay_secs: 86400,
                        required_board_approvals: 2,
                        cancellable_during_delay: true,
                    },
                    recovery: crate::wallet::RecoveryConfig {
                        guardians: Vec::new(),
                        recovery_threshold: 3,
                        recovery_delay_secs: 604800,
                        recovery_in_progress: false,
                        recovery_new_owner: None,
                        recovery_initiated_at: None,
                        recovery_approvals: 0,
                    },
                    active: true,
                    created_at: 0,
                };

                state.put_raw(wallet_key, serde_json::to_vec(&wallet)?);
                events.push(IslaEvent::WalletCreated { address: address.clone(), name: name.clone() });
            }

            // ── Stablecoin Operations ──

            Self::MintStablecoin { collateral_denom, collateral_amount } => {
                use crate::component::{StateReadExt as _, StateWriteExt as _};

                // Debit collateral from sender
                if !sender.is_empty() {
                    state.isla_debit(sender, collateral_denom, *collateral_amount).await?;
                }

                // Calculate iUSD to mint (based on collateral type)
                let collateral_type = match collateral_denom.as_str() {
                    "uusdc" => crate::stablecoin::CollateralType::Stablecoin,
                    "uisla" => crate::stablecoin::CollateralType::Native,
                    _ => crate::stablecoin::CollateralType::Rwa,
                };

                let iusd_amount = crate::stablecoin::calculate_mint_amount(
                    *collateral_amount,
                    collateral_type,
                    1, // Price per unit (simplified: 1:1 for stablecoins)
                );

                if iusd_amount == 0 {
                    anyhow::bail!("Collateral insufficient to mint any iUSD");
                }

                // Credit iUSD to sender
                if !sender.is_empty() {
                    state.isla_credit(sender, "iusd", iusd_amount).await?;
                }

                // Update stablecoin state
                let sc_key = "isla/stablecoin/state";
                let mut sc_state: crate::stablecoin::StablecoinState = match state.get_raw(sc_key).await? {
                    Some(bytes) => serde_json::from_slice(&bytes)?,
                    None => crate::stablecoin::StablecoinState::default(),
                };
                sc_state.total_supply += iusd_amount;
                state.put_raw(sc_key.to_string(), serde_json::to_vec(&sc_state)?);

                events.push(IslaEvent::StablecoinMinted {
                    collateral_denom: collateral_denom.clone(),
                    collateral_amount: *collateral_amount,
                    iusd_minted: iusd_amount,
                });
            }

            Self::RedeemStablecoin { iusd_amount, collateral_denom } => {
                use crate::component::{StateReadExt as _, StateWriteExt as _};

                // Debit iUSD from sender
                if !sender.is_empty() {
                    state.isla_debit(sender, "iusd", *iusd_amount).await?;
                }

                // Calculate collateral to return
                let collateral_type = match collateral_denom.as_str() {
                    "uusdc" => crate::stablecoin::CollateralType::Stablecoin,
                    "uisla" => crate::stablecoin::CollateralType::Native,
                    _ => crate::stablecoin::CollateralType::Rwa,
                };

                let collateral_out = crate::stablecoin::calculate_redemption(
                    *iusd_amount, collateral_type, 1,
                );

                // Credit collateral to sender
                if !sender.is_empty() && collateral_out > 0 {
                    state.isla_credit(sender, collateral_denom, collateral_out).await?;
                }

                // Update stablecoin state
                let sc_key = "isla/stablecoin/state";
                let mut sc_state: crate::stablecoin::StablecoinState = match state.get_raw(sc_key).await? {
                    Some(bytes) => serde_json::from_slice(&bytes)?,
                    None => crate::stablecoin::StablecoinState::default(),
                };
                sc_state.total_supply = sc_state.total_supply.saturating_sub(*iusd_amount);
                state.put_raw(sc_key.to_string(), serde_json::to_vec(&sc_state)?);

                events.push(IslaEvent::StablecoinRedeemed {
                    iusd_amount: *iusd_amount,
                    collateral_denom: collateral_denom.clone(),
                    collateral_returned: collateral_out,
                });
            }

            // ── Reporting Operations ──

            Self::GenerateReport { report_type, period_start, period_end } => {
                // Generate the actual report using reporting.rs
                let tokens = vec![
                    crate::reporting::TokenSummary {
                        token_id: "uisla".into(),
                        symbol: "ISLA".into(),
                        total_supply: 1_000_000_000_000_000,
                        holder_count: 0, // Would be counted from state
                        total_volume_period: 0,
                        transaction_count: 0,
                    },
                ];

                let report = crate::reporting::generate_mica_report(
                    "isla-mainnet-1",
                    *period_start,
                    *period_end,
                    0, 0, // Block range — would be tracked in state
                    &tokens,
                    0, 0, 0, 0, // Stats — would be read from state
                );

                // Store the generated report in JMT
                let report_key = format!("isla/reports/{}/{}-{}", report_type, period_start, period_end);
                state.put_raw(report_key.clone(), serde_json::to_vec(&report)?);

                // Also store metadata for indexing
                let index_key = "isla/reports/index";
                let mut index: Vec<String> = match state.get_raw(index_key).await? {
                    Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
                    None => Vec::new(),
                };
                index.push(report_key);
                state.put_raw(index_key.to_string(), serde_json::to_vec(&index)?);

                events.push(IslaEvent::ReportRequested {
                    report_type: report_type.clone(),
                    period_start: *period_start,
                    period_end: *period_end,
                });
            }

            // ── DID Operations ──

            Self::CreateDid { verification_methods, services } => {
                let did_id = format!("did:isla:{}", sender);
                let key = crate::state_key::did_document(sender);

                // Ensure DID doesn't already exist
                if state.get_raw(&key).await?.is_some() {
                    anyhow::bail!("DID already exists for {}", sender);
                }

                let doc = crate::types::StoredDidDocument {
                    id: did_id.clone(),
                    controller: sender.to_string(),
                    verification_methods: verification_methods.clone(),
                    services: services.clone(),
                    created_at_height: height,
                    updated_at_height: height,
                    active: true,
                };
                state.put_raw(key, serde_json::to_vec(&doc)?);

                events.push(IslaEvent::DidCreated { did_id, controller: sender.to_string() });
            }

            Self::UpdateDid { verification_methods, services } => {
                let key = crate::state_key::did_document(sender);
                let bytes = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("No DID found for {}", sender))?;
                let mut doc: crate::types::StoredDidDocument = serde_json::from_slice(&bytes)?;

                if !doc.active {
                    anyhow::bail!("DID is deactivated");
                }
                if doc.controller != *sender {
                    anyhow::bail!("Only controller can update DID");
                }

                if let Some(vms) = verification_methods {
                    doc.verification_methods = vms.clone();
                }
                if let Some(svcs) = services {
                    doc.services = svcs.clone();
                }
                doc.updated_at_height = height;

                state.put_raw(key, serde_json::to_vec(&doc)?);
                events.push(IslaEvent::DidUpdated { did_id: doc.id });
            }

            Self::DeactivateDid => {
                let key = crate::state_key::did_document(sender);
                let bytes = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("No DID found for {}", sender))?;
                let mut doc: crate::types::StoredDidDocument = serde_json::from_slice(&bytes)?;

                if doc.controller != *sender {
                    anyhow::bail!("Only controller can deactivate DID");
                }

                doc.active = false;
                doc.updated_at_height = height;
                state.put_raw(key, serde_json::to_vec(&doc)?);
                events.push(IslaEvent::DidDeactivated { did_id: doc.id });
            }

            // ── Biometric Attestation ──

            Self::RecordBiometricAttestation {
                subject, method, confidence, liveness_passed, deepfake_clear,
                liveness_checks_passed, liveness_checks_total, embedding_hash,
                attestor_signature, expires_in_secs,
            } => {
                // Validate confidence range
                if *confidence < 0.0 || *confidence > 1.0 {
                    anyhow::bail!("Confidence must be between 0.0 and 1.0");
                }

                let method_str = serde_json::to_string(method)?.trim_matches('"').to_string();
                let att_key = crate::state_key::biometric_attestation(subject, &method_str);

                let attestation = crate::types::StoredBiometricAttestation {
                    address: subject.clone(),
                    method: *method,
                    confidence: *confidence,
                    liveness_passed: *liveness_passed,
                    deepfake_clear: *deepfake_clear,
                    liveness_checks_passed: *liveness_checks_passed,
                    liveness_checks_total: *liveness_checks_total,
                    embedding_hash: embedding_hash.clone(),
                    attestor: sender.to_string(),
                    attestor_signature: attestor_signature.clone(),
                    attested_at_height: height,
                    attested_at_timestamp: timestamp,
                    expires_at_timestamp: timestamp + expires_in_secs,
                    revoked: false,
                };
                state.put_raw(att_key.clone(), serde_json::to_vec(&attestation)?);

                // Update the biometric index for this address
                let idx_key = crate::state_key::biometric_index(subject);
                let mut index: crate::types::StoredBiometricIndex = match state.get_raw(&idx_key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
                    None => Default::default(),
                };

                // Add or update this method in the index
                index.attestations.retain(|(m, _)| m != &method_str);
                index.attestations.push((method_str.clone(), att_key));

                if *confidence > index.best_confidence {
                    index.best_confidence = *confidence;
                }

                // Check if fully verified (face + liveness + document)
                let has_face = index.attestations.iter().any(|(m, _)| m == "face_3d" || m == "face_2d");
                let has_doc = index.attestations.iter().any(|(m, _)| m == "passport_nfc" || m == "document_photo");
                index.fully_verified = has_face && has_doc && *liveness_passed;

                state.put_raw(idx_key, serde_json::to_vec(&index)?);

                // Auto-upgrade KYC level based on biometric verification
                if index.fully_verified && *confidence > 0.85 {
                    let kyc_key = crate::state_key::kyc_level(subject);
                    let current_kyc: crate::types::StoredKyc = match state.get_raw(&kyc_key).await? {
                        Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
                        None => Default::default(),
                    };
                    if current_kyc.level < KycLevel::Enhanced {
                        state.put_raw(kyc_key, serde_json::to_vec(&crate::types::StoredKyc { level: KycLevel::Enhanced })?);
                        events.push(IslaEvent::KycUpdated { address: subject.clone(), level: KycLevel::Enhanced });
                    }
                }

                events.push(IslaEvent::BiometricAttested {
                    subject: subject.clone(),
                    method: method_str,
                    confidence: *confidence,
                    attestor: sender.to_string(),
                });
            }

            Self::RevokeBiometricAttestation { subject, method } => {
                let method_str = serde_json::to_string(method)?.trim_matches('"').to_string();
                let att_key = crate::state_key::biometric_attestation(subject, &method_str);

                let bytes = state.get_raw(&att_key).await?
                    .ok_or_else(|| anyhow::anyhow!("No attestation found"))?;
                let mut att: crate::types::StoredBiometricAttestation = serde_json::from_slice(&bytes)?;

                if att.attestor != *sender && att.address != *sender {
                    anyhow::bail!("Only attestor or subject can revoke");
                }

                att.revoked = true;
                state.put_raw(att_key, serde_json::to_vec(&att)?);

                events.push(IslaEvent::BiometricRevoked { subject: subject.clone(), method: method_str });
            }

            // ── Verifiable Credentials (ZK-KYC) ──

            Self::IssueCredential {
                credential_id, subject, credential_type, claims,
                expires_in_secs, zk_commitment, signature,
            } => {
                let key = crate::state_key::verifiable_credential(credential_id);
                if state.get_raw(&key).await?.is_some() {
                    anyhow::bail!("Credential {} already exists", credential_id);
                }

                let cred = crate::types::StoredVerifiableCredential {
                    id: credential_id.clone(),
                    subject: subject.clone(),
                    issuer: sender.to_string(),
                    credential_type: credential_type.clone(),
                    claims: claims.clone(),
                    issued_at_height: height,
                    expires_at_timestamp: timestamp + expires_in_secs,
                    revoked: false,
                    zk_commitment: zk_commitment.clone(),
                    signature: signature.clone(),
                };
                state.put_raw(key, serde_json::to_vec(&cred)?);

                events.push(IslaEvent::CredentialIssued {
                    credential_id: credential_id.clone(),
                    subject: subject.clone(),
                    credential_type: credential_type.clone(),
                });
            }

            Self::RevokeCredential { credential_id } => {
                let key = crate::state_key::verifiable_credential(credential_id);
                let bytes = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Credential {} not found", credential_id))?;
                let mut cred: crate::types::StoredVerifiableCredential = serde_json::from_slice(&bytes)?;

                if cred.issuer != *sender {
                    anyhow::bail!("Only issuer can revoke credential");
                }

                cred.revoked = true;
                state.put_raw(key, serde_json::to_vec(&cred)?);

                events.push(IslaEvent::CredentialRevoked { credential_id: credential_id.clone() });
            }

            // ── Sanctions Screening ──

            Self::UpdateSanctionsList { add_entries, remove_hashes, source_hash } => {
                // Only governance can update sanctions list
                if !crate::tx_handler::is_governance(sender) {
                    anyhow::bail!("Only governance can update sanctions list");
                }

                // Add new entries
                for entry in add_entries {
                    let key = crate::state_key::sdn_entry(&entry.name_hash);
                    state.put_raw(key, serde_json::to_vec(entry)?);
                }

                // Remove entries
                for hash in remove_hashes {
                    let key = crate::state_key::sdn_entry(hash);
                    state.delete(key);
                }

                // Update metadata
                let meta_key = crate::state_key::sdn_metadata();
                let mut meta: crate::types::StoredSdnMetadata = match state.get_raw(meta_key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
                    None => Default::default(),
                };
                meta.entry_count = meta.entry_count + add_entries.len() as u64 - remove_hashes.len() as u64;
                meta.last_update_height = height;
                meta.last_update_timestamp = timestamp;
                meta.source_hash = source_hash.clone();
                state.put_raw(meta_key.to_string(), serde_json::to_vec(&meta)?);

                events.push(IslaEvent::SanctionsListUpdated {
                    added: add_entries.len() as u64,
                    removed: remove_hashes.len() as u64,
                    source_hash: source_hash.clone(),
                });
            }

            // ── Alias AGI Oracle ──

            Self::RegisterOracle { oracle_id, description } => {
                // SECURITY: Only governance can register oracle operators (CB-003)
                if !crate::tx_handler::is_governance(sender) {
                    anyhow::bail!("Only governance can register oracle operators");
                }
                let key = crate::state_key::oracle(oracle_id);
                if state.get_raw(&key).await?.is_some() {
                    anyhow::bail!("Oracle {} already exists", oracle_id);
                }

                let oracle = crate::types::StoredOracle {
                    id: oracle_id.clone(),
                    operator: sender.to_string(),
                    description: description.clone(),
                    active: true,
                    total_updates: 0,
                    last_update_height: height,
                };
                state.put_raw(key, serde_json::to_vec(&oracle)?);

                events.push(IslaEvent::OracleRegistered {
                    oracle_id: oracle_id.clone(),
                    operator: sender.to_string(),
                });
            }

            Self::OracleUpdate { oracle_id, update, signature } => {
                let key = crate::state_key::oracle(oracle_id);
                let bytes = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Oracle {} not found", oracle_id))?;
                let mut oracle: crate::types::StoredOracle = serde_json::from_slice(&bytes)?;

                if oracle.operator != *sender {
                    anyhow::bail!("Only oracle operator can submit updates");
                }
                if !oracle.active {
                    anyhow::bail!("Oracle is deactivated");
                }

                // Apply the update based on type
                match update {
                    crate::types::OracleUpdate::ComplianceRuleUpdate { jurisdiction, min_kyc_level, .. } => {
                        // Store the rule update for the compliance oracle to read
                        let rule_key = format!("isla/oracle_rules/{}/{}", oracle_id, jurisdiction);
                        state.put_raw(rule_key, serde_json::to_vec(update)?);
                    }
                    crate::types::OracleUpdate::FxRateUpdate { base_currency, quote_currency, .. } => {
                        let rate_key = format!("isla/fx/{}/{}", base_currency, quote_currency);
                        state.put_raw(rate_key, serde_json::to_vec(update)?);
                    }
                    crate::types::OracleUpdate::RiskParameterUpdate { parameter, new_value, .. } => {
                        let param_key = format!("isla/oracle_risk/{}", parameter);
                        state.put_raw(param_key, serde_json::to_vec(&new_value)?);
                    }
                    crate::types::OracleUpdate::SuspiciousAddressFlag { address, risk_score, recommended_action, .. } => {
                        if recommended_action == "freeze" && *risk_score > 0.9 {
                            // Auto-freeze high-risk addresses flagged by the oracle
                            let frozen_key = crate::state_key::frozen(address);
                            state.put_raw(frozen_key, serde_json::to_vec(&crate::types::StoredFrozen { frozen: true })?);
                            events.push(IslaEvent::AccountFrozen { address: address.clone(), frozen: true });
                        }
                        let flag_key = format!("isla/oracle_flags/{}", address);
                        state.put_raw(flag_key, serde_json::to_vec(update)?);
                    }
                    crate::types::OracleUpdate::RegulatoryAlert { .. } => {
                        let alert_key = format!("isla/oracle_alerts/{}", height);
                        state.put_raw(alert_key, serde_json::to_vec(update)?);
                    }
                }

                // Log the update
                let log = crate::types::StoredOracleLog {
                    oracle_id: oracle_id.clone(),
                    update: update.clone(),
                    height,
                    timestamp,
                    signature: signature.clone(),
                };
                let log_key = crate::state_key::oracle_log(height);
                state.put_raw(log_key, serde_json::to_vec(&log)?);

                oracle.total_updates += 1;
                oracle.last_update_height = height;
                state.put_raw(key, serde_json::to_vec(&oracle)?);

                events.push(IslaEvent::OracleUpdateApplied {
                    oracle_id: oracle_id.clone(),
                    update_type: match update {
                        crate::types::OracleUpdate::ComplianceRuleUpdate { .. } => "compliance_rule".to_string(),
                        crate::types::OracleUpdate::FxRateUpdate { .. } => "fx_rate".to_string(),
                        crate::types::OracleUpdate::RiskParameterUpdate { .. } => "risk_parameter".to_string(),
                        crate::types::OracleUpdate::SuspiciousAddressFlag { .. } => "suspicious_address".to_string(),
                        crate::types::OracleUpdate::RegulatoryAlert { .. } => "regulatory_alert".to_string(),
                    },
                });
            }

            // ── Insurance Pool ──

            Self::FileInsuranceClaim { related_tx, amount, reason } => {
                let claim_id = format!("claim-{}-{}", sender, height);
                let key = crate::state_key::insurance_claim(&claim_id);

                let claim = crate::types::StoredInsuranceClaim {
                    id: claim_id.clone(),
                    claimant: sender.to_string(),
                    related_tx: related_tx.clone(),
                    amount: *amount,
                    reason: reason.clone(),
                    status: crate::types::ClaimStatus::Filed,
                    filed_at_height: height,
                    resolved_at_height: None,
                };
                state.put_raw(key, serde_json::to_vec(&claim)?);

                // Update pool stats
                let pool_key = crate::state_key::insurance_pool();
                let mut pool: crate::types::StoredInsurancePool = match state.get_raw(pool_key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
                    None => Default::default(),
                };
                pool.total_claims_filed += 1;
                state.put_raw(pool_key.to_string(), serde_json::to_vec(&pool)?);

                events.push(IslaEvent::InsuranceClaimFiled { claim_id, amount: *amount });
            }

            Self::ResolveInsuranceClaim { claim_id, approved } => {
                if !crate::tx_handler::is_governance(sender) {
                    anyhow::bail!("Only governance can resolve claims");
                }

                let key = crate::state_key::insurance_claim(claim_id);
                let bytes = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Claim {} not found", claim_id))?;
                let mut claim: crate::types::StoredInsuranceClaim = serde_json::from_slice(&bytes)?;

                if *approved {
                    claim.status = crate::types::ClaimStatus::Approved;

                    // Pay from insurance pool
                    let pool_key = crate::state_key::insurance_pool();
                    let mut pool: crate::types::StoredInsurancePool = match state.get_raw(pool_key).await? {
                        Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
                        None => Default::default(),
                    };

                    if pool.balance >= claim.amount {
                        pool.balance -= claim.amount;
                        pool.total_claims_paid += claim.amount;
                        pool.total_claims_approved += 1;
                        claim.status = crate::types::ClaimStatus::Paid;

                        // Credit the claimant
                        let params: crate::types::IslaParams = match state.get_raw(crate::state_key::params()).await? {
                            Some(b) => serde_json::from_slice(&b)?,
                            None => Default::default(),
                        };
                        state.isla_credit(&claim.claimant, &params.fee_denom, claim.amount).await?;
                        state.put_raw(pool_key.to_string(), serde_json::to_vec(&pool)?);
                    } else {
                        anyhow::bail!("Insufficient insurance pool balance");
                    }
                } else {
                    claim.status = crate::types::ClaimStatus::Denied;
                }

                claim.resolved_at_height = Some(height);
                state.put_raw(key, serde_json::to_vec(&claim)?);

                events.push(IslaEvent::InsuranceClaimResolved {
                    claim_id: claim_id.clone(),
                    approved: *approved,
                });
            }

            // ── Continuous Authentication ──

            Self::UpdateSessionAuth { target, session_id, consistency_score, anomaly_detected } => {
                if *consistency_score < 0.0 || *consistency_score > 1.0 {
                    anyhow::bail!("Consistency score must be between 0.0 and 1.0");
                }

                let key = crate::state_key::session_auth(target);
                let mut session: crate::types::StoredSessionAuth = match state.get_raw(&key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or_else(|_| crate::types::StoredSessionAuth {
                        address: target.clone(),
                        session_id: session_id.clone(),
                        consistency_score: 1.0,
                        locked: false,
                        last_update_height: 0,
                        last_update_timestamp: 0,
                        anomaly_count: 0,
                        reauth_required: false,
                    }),
                    None => crate::types::StoredSessionAuth {
                        address: target.clone(),
                        session_id: session_id.clone(),
                        consistency_score: 1.0,
                        locked: false,
                        last_update_height: 0,
                        last_update_timestamp: 0,
                        anomaly_count: 0,
                        reauth_required: false,
                    },
                };

                session.session_id = session_id.clone();
                session.consistency_score = *consistency_score;
                session.last_update_height = height;
                session.last_update_timestamp = timestamp;

                if *anomaly_detected {
                    session.anomaly_count += 1;

                    // Auto-lock after 3 anomalies
                    if session.anomaly_count >= 3 {
                        session.locked = true;
                        session.reauth_required = true;

                        // Also freeze the account
                        let frozen_key = crate::state_key::frozen(target);
                        state.put_raw(frozen_key, serde_json::to_vec(&crate::types::StoredFrozen { frozen: true })?);

                        events.push(IslaEvent::SessionLocked {
                            address: target.clone(),
                            anomaly_count: session.anomaly_count,
                        });
                    }
                }

                state.put_raw(key, serde_json::to_vec(&session)?);

                if *anomaly_detected {
                    events.push(IslaEvent::BehavioralAnomaly {
                        address: target.clone(),
                        consistency_score: *consistency_score,
                        anomaly_count: session.anomaly_count,
                    });
                }
            }

            Self::RequireReauth { target, reason } => {
                let key = crate::state_key::session_auth(target);
                if let Some(bytes) = state.get_raw(&key).await? {
                    let mut session: crate::types::StoredSessionAuth = serde_json::from_slice(&bytes)?;
                    session.reauth_required = true;
                    session.last_update_height = height;
                    state.put_raw(key, serde_json::to_vec(&session)?);
                }

                events.push(IslaEvent::ReauthRequired {
                    address: target.clone(),
                    reason: reason.clone(),
                });
            }

            // ── Futarchy Governance ──

            Self::CreateProposal { title, description, proposal_type, outcomes, voting_duration_blocks, min_stake } => {
                // Get next proposal ID
                let id_key = crate::state_key::governance_next_id();
                let next_id: u64 = match state.get_raw(id_key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or(1),
                    None => 1,
                };
                let proposal_id = format!("PROP-{:04}", next_id);
                state.put_raw(id_key.to_string(), serde_json::to_vec(&(next_id + 1))?);

                let proposal = crate::types::StoredGovernanceProposal {
                    id: proposal_id.clone(),
                    title: title.clone(),
                    description: description.clone(),
                    proposer: sender.to_string(),
                    proposal_type: proposal_type.clone(),
                    outcomes: outcomes.clone(),
                    outcome_stakes: vec![0u128; outcomes.len()],
                    voter_count: 0,
                    voting_start_height: height,
                    voting_end_height: height + voting_duration_blocks,
                    min_stake: *min_stake,
                    status: crate::types::ProposalStatus::Active,
                    winning_outcome: None,
                    executed: false,
                };

                let key = crate::state_key::governance_proposal(&proposal_id);
                state.put_raw(key, serde_json::to_vec(&proposal)?);

                events.push(IslaEvent::ProposalCreated {
                    proposal_id,
                    title: title.clone(),
                    outcomes: outcomes.clone(),
                });
            }

            Self::StakeOnOutcome { proposal_id, outcome_index, amount } => {
                let key = crate::state_key::governance_proposal(proposal_id);
                let bytes = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Proposal {} not found", proposal_id))?;
                let mut proposal: crate::types::StoredGovernanceProposal = serde_json::from_slice(&bytes)?;

                if proposal.status != crate::types::ProposalStatus::Active {
                    anyhow::bail!("Proposal {} is not active", proposal_id);
                }
                if height > proposal.voting_end_height {
                    anyhow::bail!("Voting period ended at block {}", proposal.voting_end_height);
                }
                if *outcome_index >= proposal.outcomes.len() {
                    anyhow::bail!("Invalid outcome index {}", outcome_index);
                }
                if *amount < proposal.min_stake {
                    anyhow::bail!("Stake {} below minimum {}", amount, proposal.min_stake);
                }

                // Debit the voter's ISLA tokens
                let params: crate::types::IslaParams = match state.get_raw(crate::state_key::params()).await? {
                    Some(b) => serde_json::from_slice(&b)?,
                    None => Default::default(),
                };
                state.isla_debit(sender, &params.fee_denom, *amount).await?;

                // Record the stake
                proposal.outcome_stakes[*outcome_index] += amount;
                proposal.voter_count += 1;
                state.put_raw(key, serde_json::to_vec(&proposal)?);

                let stake = crate::types::StoredGovernanceStake {
                    voter: sender.to_string(),
                    proposal_id: proposal_id.clone(),
                    outcome_index: *outcome_index,
                    amount: *amount,
                    staked_at_height: height,
                    claimed: false,
                };
                let stake_key = crate::state_key::governance_stake(proposal_id, sender);
                state.put_raw(stake_key, serde_json::to_vec(&stake)?);

                events.push(IslaEvent::GovernanceStaked {
                    proposal_id: proposal_id.clone(),
                    voter: sender.to_string(),
                    outcome: proposal.outcomes[*outcome_index].clone(),
                    amount: *amount,
                });
            }

            Self::ResolveProposal { proposal_id } => {
                let key = crate::state_key::governance_proposal(proposal_id);
                let bytes = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("Proposal {} not found", proposal_id))?;
                let mut proposal: crate::types::StoredGovernanceProposal = serde_json::from_slice(&bytes)?;

                if proposal.status != crate::types::ProposalStatus::Active {
                    anyhow::bail!("Proposal {} already resolved", proposal_id);
                }
                if height < proposal.voting_end_height {
                    anyhow::bail!("Voting still active until block {}", proposal.voting_end_height);
                }

                // Determine winner: outcome with highest stake
                let total_staked: u128 = proposal.outcome_stakes.iter().sum();
                if total_staked == 0 {
                    proposal.status = crate::types::ProposalStatus::FailedQuorum;
                } else {
                    let (winner_idx, _) = proposal.outcome_stakes.iter().enumerate()
                        .max_by_key(|(_, &stake)| stake)
                        .ok_or_else(|| anyhow::anyhow!("No outcomes to resolve"))?;
                    proposal.winning_outcome = Some(winner_idx);
                    proposal.status = crate::types::ProposalStatus::Resolved;
                }

                state.put_raw(key, serde_json::to_vec(&proposal)?);

                events.push(IslaEvent::ProposalResolved {
                    proposal_id: proposal_id.clone(),
                    winning_outcome: proposal.winning_outcome.map(|i| proposal.outcomes[i].clone()),
                    total_staked,
                });
            }

            Self::ClaimGovernanceStake { proposal_id } => {
                let prop_key = crate::state_key::governance_proposal(proposal_id);
                let bytes = state.get_raw(&prop_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Proposal {} not found", proposal_id))?;
                let proposal: crate::types::StoredGovernanceProposal = serde_json::from_slice(&bytes)?;

                if proposal.status != crate::types::ProposalStatus::Resolved
                    && proposal.status != crate::types::ProposalStatus::FailedQuorum {
                    anyhow::bail!("Proposal {} not yet resolved", proposal_id);
                }

                let stake_key = crate::state_key::governance_stake(proposal_id, sender);
                let stake_bytes = state.get_raw(&stake_key).await?
                    .ok_or_else(|| anyhow::anyhow!("No stake found for {}", sender))?;
                let mut stake: crate::types::StoredGovernanceStake = serde_json::from_slice(&stake_bytes)?;

                if stake.claimed {
                    anyhow::bail!("Stake already claimed");
                }

                let params: crate::types::IslaParams = match state.get_raw(crate::state_key::params()).await? {
                    Some(b) => serde_json::from_slice(&b)?,
                    None => Default::default(),
                };

                let payout = if proposal.status == crate::types::ProposalStatus::FailedQuorum {
                    // Quorum failed — return full stake
                    stake.amount
                } else if let Some(winner) = proposal.winning_outcome {
                    if stake.outcome_index == winner {
                        // Winner — proportional share of total pool
                        let total_staked: u128 = proposal.outcome_stakes.iter().sum();
                        let winner_pool = proposal.outcome_stakes[winner];
                        if winner_pool > 0 {
                            (stake.amount as u128 * total_staked) / winner_pool
                        } else {
                            stake.amount
                        }
                    } else {
                        // Loser — lose stake
                        0
                    }
                } else {
                    stake.amount // Shouldn't happen, but return stake
                };

                if payout > 0 {
                    state.isla_credit(sender, &params.fee_denom, payout).await?;
                }

                stake.claimed = true;
                state.put_raw(stake_key, serde_json::to_vec(&stake)?);

                events.push(IslaEvent::GovernanceStakeClaimed {
                    proposal_id: proposal_id.clone(),
                    voter: sender.to_string(),
                    payout,
                });
            }

            // ── Quantum-Resistant Signatures ──

            Self::RegisterPqcKey { algorithm, public_key_hex, make_primary } => {
                let key = crate::state_key::pqc_key(sender);

                let pqc = crate::types::StoredPqcKey {
                    address: sender.to_string(),
                    algorithm: *algorithm,
                    public_key_hex: public_key_hex.clone(),
                    key_size: (public_key_hex.len() / 2) as u32,
                    registered_at_height: height,
                    primary: *make_primary,
                };
                state.put_raw(key, serde_json::to_vec(&pqc)?);

                events.push(IslaEvent::PqcKeyRegistered {
                    address: sender.to_string(),
                    algorithm: format!("{:?}", algorithm),
                });
            }

            // ── Developer Marketplace ──

            Self::RegisterApp { app_id, name, category, description, version, source_hash, wasm_hash, revenue_share_bps } => {
                let key = crate::state_key::marketplace_app(app_id);
                if state.get_raw(&key).await?.is_some() {
                    anyhow::bail!("App {} already registered", app_id);
                }

                let app = crate::types::StoredMarketplaceApp {
                    id: app_id.clone(),
                    name: name.clone(),
                    developer: sender.to_string(),
                    category: *category,
                    description: description.clone(),
                    version: version.clone(),
                    source_hash: source_hash.clone(),
                    wasm_hash: wasm_hash.clone(),
                    revenue_share_bps: *revenue_share_bps,
                    install_count: 0,
                    total_revenue: 0,
                    avg_rating: 0.0,
                    review_count: 0,
                    published: false,
                    audited: false,
                    auditor: None,
                    registered_at_height: height,
                };
                state.put_raw(key, serde_json::to_vec(&app)?);

                // Update marketplace stats
                let stats_key = crate::state_key::marketplace_stats();
                let mut stats: crate::types::StoredMarketplaceStats = match state.get_raw(stats_key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
                    None => Default::default(),
                };
                stats.total_apps += 1;
                state.put_raw(stats_key.to_string(), serde_json::to_vec(&stats)?);

                events.push(IslaEvent::AppRegistered {
                    app_id: app_id.clone(),
                    developer: sender.to_string(),
                    category: format!("{:?}", category),
                });
            }

            Self::PublishApp { app_id } => {
                let key = crate::state_key::marketplace_app(app_id);
                let bytes = state.get_raw(&key).await?
                    .ok_or_else(|| anyhow::anyhow!("App {} not found", app_id))?;
                let mut app: crate::types::StoredMarketplaceApp = serde_json::from_slice(&bytes)?;

                if app.developer != *sender {
                    anyhow::bail!("Only developer can publish");
                }

                app.published = true;
                state.put_raw(key, serde_json::to_vec(&app)?);

                events.push(IslaEvent::AppPublished { app_id: app_id.clone() });
            }

            Self::ReviewApp { app_id, rating, comment } => {
                let app_key = crate::state_key::marketplace_app(app_id);
                let bytes = state.get_raw(&app_key).await?
                    .ok_or_else(|| anyhow::anyhow!("App {} not found", app_id))?;
                let mut app: crate::types::StoredMarketplaceApp = serde_json::from_slice(&bytes)?;

                if !app.published {
                    anyhow::bail!("App {} not published", app_id);
                }

                // Store review
                let review = crate::types::StoredAppReview {
                    reviewer: sender.to_string(),
                    app_id: app_id.clone(),
                    rating: *rating,
                    comment: comment.clone(),
                    reviewed_at_height: height,
                };
                let review_key = crate::state_key::marketplace_review(app_id, sender);
                state.put_raw(review_key, serde_json::to_vec(&review)?);

                // Update app rating (running average)
                let total_rating = app.avg_rating * app.review_count as f64 + *rating as f64;
                app.review_count += 1;
                app.avg_rating = total_rating / app.review_count as f64;
                state.put_raw(app_key, serde_json::to_vec(&app)?);

                events.push(IslaEvent::AppReviewed {
                    app_id: app_id.clone(),
                    reviewer: sender.to_string(),
                    rating: *rating,
                });
            }

            Self::InstallApp { app_id } => {
                let app_key = crate::state_key::marketplace_app(app_id);
                let bytes = state.get_raw(&app_key).await?
                    .ok_or_else(|| anyhow::anyhow!("App {} not found", app_id))?;
                let mut app: crate::types::StoredMarketplaceApp = serde_json::from_slice(&bytes)?;

                if !app.published {
                    anyhow::bail!("App {} not published", app_id);
                }

                app.install_count += 1;
                state.put_raw(app_key, serde_json::to_vec(&app)?);

                let stats_key = crate::state_key::marketplace_stats();
                let mut stats: crate::types::StoredMarketplaceStats = match state.get_raw(stats_key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
                    None => Default::default(),
                };
                stats.total_installs += 1;
                state.put_raw(stats_key.to_string(), serde_json::to_vec(&stats)?);

                events.push(IslaEvent::AppInstalled {
                    app_id: app_id.clone(),
                    user: sender.to_string(),
                });
            }

            // ── CosmWasm Smart Contracts ──

            Self::StoreCode { wasm_base64, max_gas } => {
                // Decode base64
                let wasm_bytes = base64_decode(wasm_base64)
                    .map_err(|e| anyhow::anyhow!("Invalid base64: {}", e))?;

                // Validate WASM
                let gas_config = crate::cosmwasm::GasConfig::default();
                crate::cosmwasm::validate_wasm(&wasm_bytes, &gas_config)
                    .map_err(|e| anyhow::anyhow!("WASM validation failed: {}", e))?;

                // Assign code ID
                let id_key = "isla/cosmwasm/next_code_id";
                let next_id: u64 = match state.get_raw(id_key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or(1),
                    None => 1,
                };
                state.put_raw(id_key.to_string(), serde_json::to_vec(&(next_id + 1))?);

                // Hash the code
                let code_hash = {
                    use sha2::{Sha256, Digest};
                    let hash = Sha256::digest(&wasm_bytes);
                    hash.iter().map(|b| format!("{:02x}", b)).collect::<String>()
                };

                // Store code metadata
                let code = crate::cosmwasm::StoredContractCode {
                    code_id: next_id,
                    code_hash: code_hash.clone(),
                    uploader: sender.to_string(),
                    byte_size: wasm_bytes.len() as u64,
                    uploaded_at_height: height,
                    audited: false,
                    max_gas: *max_gas,
                };
                let code_key = format!("isla/cosmwasm/code/{}", next_id);
                state.put_raw(code_key, serde_json::to_vec(&code)?);

                // Store the actual bytecode
                let bytecode_key = format!("isla/cosmwasm/bytecode/{}", next_id);
                state.put_raw(bytecode_key, wasm_bytes);

                events.push(IslaEvent::CodeStored {
                    code_id: next_id,
                    code_hash,
                    uploader: sender.to_string(),
                });
            }

            Self::InstantiateContract { code_id, label, admin, msg, salt } => {
                // Verify code exists
                let code_key = format!("isla/cosmwasm/code/{}", code_id);
                let code_bytes = state.get_raw(&code_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Code ID {} not found", code_id))?;
                let _code: crate::cosmwasm::StoredContractCode = serde_json::from_slice(&code_bytes)?;

                // Derive deterministic contract address
                let contract_addr = crate::cosmwasm::derive_contract_address(*code_id, sender, salt.as_bytes());

                // Check contract doesn't already exist
                let instance_key = format!("isla/cosmwasm/instance/{}", contract_addr);
                if state.get_raw(&instance_key).await?.is_some() {
                    anyhow::bail!("Contract {} already exists", contract_addr);
                }

                // Store the instance
                let instance = crate::cosmwasm::StoredContractInstance {
                    address: contract_addr.clone(),
                    code_id: *code_id,
                    admin: admin.clone(),
                    label: label.clone(),
                    created_at_height: height,
                    active: true,
                    total_gas_consumed: 0,
                    total_calls: 0,
                };
                state.put_raw(instance_key, serde_json::to_vec(&instance)?);

                // Store init msg for the contract
                let init_key = format!("isla/cosmwasm/state/{}/init_msg", contract_addr);
                state.put_raw(init_key, msg.as_bytes().to_vec());

                events.push(IslaEvent::ContractInstantiated {
                    contract: contract_addr,
                    code_id: *code_id,
                    label: label.clone(),
                });
            }

            Self::ExecuteContract { contract, msg, funds_amount, funds_denom } => {
                // Verify contract exists and is active
                let instance_key = format!("isla/cosmwasm/instance/{}", contract);
                let instance_bytes = state.get_raw(&instance_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Contract {} not found", contract))?;
                let mut instance: crate::cosmwasm::StoredContractInstance = serde_json::from_slice(&instance_bytes)?;

                if !instance.active {
                    anyhow::bail!("Contract {} is not active", contract);
                }

                // Transfer funds to contract if specified
                if *funds_amount > 0 {
                    state.isla_debit(sender, funds_denom, *funds_amount).await?;
                    state.isla_credit(contract, funds_denom, *funds_amount).await?;
                }

                // Load WASM bytecode
                let bytecode_key = format!("isla/cosmwasm/bytecode/{}", instance.code_id);
                let wasm_bytes = state.get_raw(&bytecode_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Bytecode for code {} not found", instance.code_id))?;

                // Execute in sandboxed WASM VM
                let mut host = crate::cosmwasm::InMemoryHost::new(
                    contract.clone(),
                    sender.to_string(),
                    height,
                    timestamp,
                    10_000_000, // 10M gas limit
                );

                let result = crate::cosmwasm::execute_wasm(&wasm_bytes, msg.as_bytes(), &mut host);

                if !result.success {
                    // Revert fund transfer on failure
                    if *funds_amount > 0 {
                        state.isla_debit(contract, funds_denom, *funds_amount).await?;
                        state.isla_credit(sender, funds_denom, *funds_amount).await?;
                    }
                    anyhow::bail!("Contract execution failed: {}", result.error.unwrap_or_default());
                }

                // Apply state changes from contract
                for (key, value) in &result.state_changes {
                    let state_key = format!("isla/cosmwasm/state/{}/{}", contract, key);
                    state.put_raw(state_key, value.clone());
                }

                // Update instance stats
                instance.total_calls += 1;
                instance.total_gas_consumed += result.gas_used;
                state.put_raw(instance_key, serde_json::to_vec(&instance)?);

                // Emit contract events
                for ce in &result.events {
                    events.push(IslaEvent::ContractEvent {
                        contract: contract.clone(),
                        event_type: ce.event_type.clone(),
                    });
                }

                events.push(IslaEvent::ContractExecuted {
                    contract: contract.clone(),
                    gas_used: result.gas_used,
                });
            }

            Self::QueryContract { contract, msg } => {
                let instance_key = format!("isla/cosmwasm/instance/{}", contract);
                let instance_bytes = state.get_raw(&instance_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Contract {} not found", contract))?;
                let instance: crate::cosmwasm::StoredContractInstance = serde_json::from_slice(&instance_bytes)?;
                if !instance.active { anyhow::bail!("Contract {} is not active", contract); }
                let query_result_key = format!("isla/cosmwasm/query_result/{}", sender);
                state.put_raw(query_result_key, msg.as_bytes().to_vec());
                events.push(IslaEvent::ContractQueried { contract: contract.clone() });
            }

            Self::MigrateContract { contract, new_code_id, migrate_msg } => {
                let instance_key = format!("isla/cosmwasm/instance/{}", contract);
                let instance_bytes = state.get_raw(&instance_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Contract {} not found", contract))?;
                let mut instance: crate::cosmwasm::StoredContractInstance = serde_json::from_slice(&instance_bytes)?;
                if instance.admin.as_deref() != Some(sender) { anyhow::bail!("Only admin can migrate"); }
                let code_key = format!("isla/cosmwasm/code/{}", new_code_id);
                if state.get_raw(&code_key).await?.is_none() { anyhow::bail!("Code {} not found", new_code_id); }
                let prev = instance.code_id;
                instance.code_id = *new_code_id;
                state.put_raw(instance_key, serde_json::to_vec(&instance)?);
                let migration = crate::cosmwasm::ContractMigration {
                    contract_address: contract.clone(), new_code_id: *new_code_id,
                    migrate_msg: migrate_msg.clone(), migrated_by: sender.to_string(),
                    migrated_at_height: height, previous_code_id: prev,
                };
                state.put_raw(format!("isla/cosmwasm/migration/{}/{}", contract, height), serde_json::to_vec(&migration)?);
                events.push(IslaEvent::ContractExecuted { contract: contract.clone(), gas_used: 0 });
            }

            Self::PauseContract { contract } => {
                let instance_key = format!("isla/cosmwasm/instance/{}", contract);
                let instance_bytes = state.get_raw(&instance_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Contract {} not found", contract))?;
                let mut instance: crate::cosmwasm::StoredContractInstance = serde_json::from_slice(&instance_bytes)?;
                if instance.admin.as_deref() != Some(sender) { anyhow::bail!("Only admin can pause"); }
                instance.active = false;
                state.put_raw(instance_key, serde_json::to_vec(&instance)?);
                events.push(IslaEvent::ContractEvent { contract: contract.clone(), event_type: "paused".into() });
            }

            Self::UnpauseContract { contract } => {
                let instance_key = format!("isla/cosmwasm/instance/{}", contract);
                let instance_bytes = state.get_raw(&instance_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Contract {} not found", contract))?;
                let mut instance: crate::cosmwasm::StoredContractInstance = serde_json::from_slice(&instance_bytes)?;
                if instance.admin.as_deref() != Some(sender) { anyhow::bail!("Only admin can unpause"); }
                instance.active = true;
                state.put_raw(instance_key, serde_json::to_vec(&instance)?);
                events.push(IslaEvent::ContractEvent { contract: contract.clone(), event_type: "unpaused".into() });
            }

            Self::TransferContractAdmin { contract, new_admin } => {
                let instance_key = format!("isla/cosmwasm/instance/{}", contract);
                let instance_bytes = state.get_raw(&instance_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Contract {} not found", contract))?;
                let mut instance: crate::cosmwasm::StoredContractInstance = serde_json::from_slice(&instance_bytes)?;
                if instance.admin.as_deref() != Some(sender) { anyhow::bail!("Only current admin can transfer"); }
                instance.admin = Some(new_admin.clone());
                state.put_raw(instance_key, serde_json::to_vec(&instance)?);
                events.push(IslaEvent::ContractEvent { contract: contract.clone(), event_type: "admin_transferred".into() });
            }

            Self::StoreContractAbi { code_id, instantiate_schema, execute_schema, query_schema, description } => {
                let abi = crate::cosmwasm::ContractAbi {
                    code_id: *code_id, instantiate_schema: instantiate_schema.clone(),
                    execute_schema: execute_schema.clone(), query_schema: query_schema.clone(),
                    description: description.clone(), version: "1.0".into(),
                };
                let key = format!("isla/cosmwasm/abi/{}", code_id);
                state.put_raw(key, serde_json::to_vec(&abi)?);
                events.push(IslaEvent::ContractEvent { contract: format!("code:{}", code_id), event_type: "abi_stored".into() });
            }

            // ── Commodities ──

            Self::RegisterCommodity { commodity_id, name, commodity_class, token_denom, unit, custodian, storage_location, deliverable } => {
                let key = crate::state_key::commodity(commodity_id);
                if state.get_raw(&key).await?.is_some() { anyhow::bail!("Commodity {} already exists", commodity_id); }
                let commodity = crate::types::StoredCommodity {
                    id: commodity_id.clone(), name: name.clone(), commodity_class: *commodity_class,
                    token_denom: token_denom.clone(), unit: unit.clone(), total_supply: 0,
                    spot_price_usd: 0, price_oracle: sender.to_string(),
                    last_price_update_height: height, custodian: custodian.clone(),
                    storage_location: storage_location.clone(), deliverable: *deliverable,
                    min_delivery_qty: 0, status: "active".into(),
                };
                state.put_raw(key, serde_json::to_vec(&commodity)?);
                events.push(IslaEvent::AssetRegistered { asset_id: commodity_id.clone() });
            }

            Self::UpdateCommodityPrice { commodity_id, price_usd, source } => {
                let key = crate::state_key::commodity(commodity_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Commodity not found"))?;
                let mut commodity: crate::types::StoredCommodity = serde_json::from_slice(&bytes)?;
                commodity.spot_price_usd = *price_usd;
                commodity.last_price_update_height = height;
                state.put_raw(key, serde_json::to_vec(&commodity)?);
                // Store price history
                let price_entry = crate::types::StoredCommodityPrice {
                    commodity_id: commodity_id.clone(), price_usd: *price_usd,
                    source: source.clone(), timestamp, height,
                };
                state.put_raw(crate::state_key::commodity_price(commodity_id), serde_json::to_vec(&price_entry)?);
                events.push(IslaEvent::PriceObserved { base: commodity_id.clone(), quote: "usd".into() });
            }

            Self::OpenCommodityFuture { commodity_id, counterparty, size, strike_price, settlement_timestamp, settlement_type, margin } => {
                // Verify commodity exists
                let com_key = crate::state_key::commodity(commodity_id);
                if state.get_raw(&com_key).await?.is_none() { anyhow::bail!("Commodity not found"); }
                // Lock margin from both parties
                let params: crate::types::IslaParams = match state.get_raw(crate::state_key::params()).await? { Some(b) => serde_json::from_slice(&b)?, None => Default::default() };
                state.isla_debit(sender, &params.fee_denom, *margin).await?;
                let future_id = format!("FUT-{}-{}", commodity_id, height);
                let future = crate::types::StoredCommodityFuture {
                    id: future_id.clone(), commodity_id: commodity_id.clone(),
                    long: sender.to_string(), short: counterparty.clone(),
                    size: *size, strike_price: *strike_price,
                    settlement_timestamp: *settlement_timestamp,
                    long_margin: *margin, short_margin: 0,
                    settled: false, settlement_type: *settlement_type,
                    created_at_height: height,
                };
                state.put_raw(crate::state_key::commodity_future(&future_id), serde_json::to_vec(&future)?);
                events.push(IslaEvent::SwapInitiated { swap_id: future_id, hash_lock: "commodity_future".into() });
            }

            Self::SettleCommodityFuture { future_id } => {
                let key = crate::state_key::commodity_future(future_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Future not found"))?;
                let mut future: crate::types::StoredCommodityFuture = serde_json::from_slice(&bytes)?;
                if future.settled { anyhow::bail!("Already settled"); }
                if timestamp < future.settlement_timestamp { anyhow::bail!("Not yet settlement date"); }
                // Get current commodity price
                let price_key = crate::state_key::commodity_price(&future.commodity_id);
                let current_price = match state.get_raw(&price_key).await? {
                    Some(b) => { let p: crate::types::StoredCommodityPrice = serde_json::from_slice(&b)?; p.price_usd }
                    None => future.strike_price,
                };
                // Cash settlement: pay difference
                let params: crate::types::IslaParams = match state.get_raw(crate::state_key::params()).await? { Some(b) => serde_json::from_slice(&b)?, None => Default::default() };
                let contract_value = future.size.checked_mul(current_price).unwrap_or(0) / 1_000_000;
                let strike_value = future.size.checked_mul(future.strike_price).unwrap_or(0) / 1_000_000;
                if current_price > future.strike_price {
                    // Long wins
                    let profit = contract_value.saturating_sub(strike_value);
                    state.isla_credit(&future.long, &params.fee_denom, future.long_margin + profit).await?;
                    state.isla_credit(&future.short, &params.fee_denom, future.short_margin.saturating_sub(profit)).await?;
                } else {
                    // Short wins
                    let profit = strike_value.saturating_sub(contract_value);
                    state.isla_credit(&future.short, &params.fee_denom, future.short_margin + profit).await?;
                    state.isla_credit(&future.long, &params.fee_denom, future.long_margin.saturating_sub(profit)).await?;
                }
                future.settled = true;
                state.put_raw(key, serde_json::to_vec(&future)?);
                events.push(IslaEvent::SwapClaimed { swap_id: future_id.clone() });
            }

            // ══════════════════════════════════════════════
            // NEW FINANCIAL PRIMITIVES
            // ══════════════════════════════════════════════

            // ── Escrow ──
            Self::CreateEscrow { recipient, denom, amount, arbiter, release_conditions, expires_in_secs, memo } => {
                state.isla_debit(sender, denom, *amount).await?;
                let id_key = crate::state_key::escrow_next_id();
                let next_id: u64 = match state.get_raw(id_key).await? { Some(b) => serde_json::from_slice(&b).unwrap_or(1), None => 1 };
                state.put_raw(id_key.to_string(), serde_json::to_vec(&(next_id + 1))?);
                let escrow_id = format!("ESC-{:06}", next_id);
                let escrow = crate::types::StoredEscrow {
                    id: escrow_id.clone(), sender: sender.to_string(), recipient: recipient.clone(),
                    denom: denom.clone(), amount: *amount, arbiter: arbiter.clone(),
                    release_conditions: release_conditions.clone(), expires_at_timestamp: timestamp + expires_in_secs,
                    status: crate::types::EscrowStatus::Active, created_at_height: height, resolved_at_height: None, memo: memo.clone(),
                };
                state.put_raw(crate::state_key::escrow(&escrow_id), serde_json::to_vec(&escrow)?);
                events.push(IslaEvent::EscrowCreated { escrow_id, amount: *amount, denom: denom.clone() });
            }
            Self::ReleaseEscrow { escrow_id } => {
                let key = crate::state_key::escrow(escrow_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Escrow not found"))?;
                let mut e: crate::types::StoredEscrow = serde_json::from_slice(&bytes)?;
                if e.status != crate::types::EscrowStatus::Active { anyhow::bail!("Escrow not active"); }
                if *sender != e.sender && e.arbiter.as_deref() != Some(sender) { anyhow::bail!("Not authorized"); }
                state.isla_credit(&e.recipient, &e.denom, e.amount).await?;
                e.status = crate::types::EscrowStatus::Released; e.resolved_at_height = Some(height);
                state.put_raw(key, serde_json::to_vec(&e)?);
                events.push(IslaEvent::EscrowReleased { escrow_id: escrow_id.clone() });
            }
            Self::RefundEscrow { escrow_id } => {
                let key = crate::state_key::escrow(escrow_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Escrow not found"))?;
                let mut e: crate::types::StoredEscrow = serde_json::from_slice(&bytes)?;
                if e.status != crate::types::EscrowStatus::Active && e.status != crate::types::EscrowStatus::Disputed { anyhow::bail!("Cannot refund"); }
                let can_refund = e.arbiter.as_deref() == Some(sender) || (timestamp >= e.expires_at_timestamp);
                if !can_refund { anyhow::bail!("Not authorized or not expired"); }
                state.isla_credit(&e.sender, &e.denom, e.amount).await?;
                e.status = crate::types::EscrowStatus::Refunded; e.resolved_at_height = Some(height);
                state.put_raw(key, serde_json::to_vec(&e)?);
                events.push(IslaEvent::EscrowRefunded { escrow_id: escrow_id.clone() });
            }
            Self::DisputeEscrow { escrow_id } => {
                let key = crate::state_key::escrow(escrow_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Escrow not found"))?;
                let mut e: crate::types::StoredEscrow = serde_json::from_slice(&bytes)?;
                if e.status != crate::types::EscrowStatus::Active { anyhow::bail!("Not active"); }
                if *sender != e.sender && *sender != e.recipient { anyhow::bail!("Not a party"); }
                e.status = crate::types::EscrowStatus::Disputed;
                state.put_raw(key, serde_json::to_vec(&e)?);
                events.push(IslaEvent::EscrowDisputed { escrow_id: escrow_id.clone() });
            }

            // ── Batch Transfer ──
            Self::BatchTransfer { transfers } => {
                for t in transfers {
                    state.isla_debit(sender, &t.denom, t.amount).await?;
                    state.isla_credit(&t.to, &t.denom, t.amount).await?;
                    events.push(IslaEvent::Transfer { from: sender.to_string(), to: t.to.clone(), denom: t.denom.clone(), amount: t.amount });
                }
            }

            // ── Recurring Payments ──
            Self::CreateRecurringPayment { recipient, denom, amount, interval_secs, max_payments, memo } => {
                let id_key = crate::state_key::recurring_next_id();
                let next_id: u64 = match state.get_raw(id_key).await? { Some(b) => serde_json::from_slice(&b).unwrap_or(1), None => 1 };
                state.put_raw(id_key.to_string(), serde_json::to_vec(&(next_id + 1))?);
                let pid = format!("REC-{:06}", next_id);
                let rp = crate::types::StoredRecurringPayment {
                    id: pid.clone(), payer: sender.to_string(), recipient: recipient.clone(),
                    denom: denom.clone(), amount: *amount, interval_secs: *interval_secs,
                    next_payment_timestamp: timestamp + *interval_secs as i64, payments_made: 0,
                    max_payments: *max_payments, active: true, created_at_height: height, memo: memo.clone(),
                };
                state.put_raw(crate::state_key::recurring_payment(&pid), serde_json::to_vec(&rp)?);
                events.push(IslaEvent::RecurringCreated { payment_id: pid });
            }
            Self::CancelRecurringPayment { payment_id } => {
                let key = crate::state_key::recurring_payment(payment_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Not found"))?;
                let mut rp: crate::types::StoredRecurringPayment = serde_json::from_slice(&bytes)?;
                if rp.payer != *sender { anyhow::bail!("Not the payer"); }
                rp.active = false;
                state.put_raw(key, serde_json::to_vec(&rp)?);
                events.push(IslaEvent::RecurringCancelled { payment_id: payment_id.clone() });
            }
            Self::ExecuteRecurringPayment { payment_id } => {
                let key = crate::state_key::recurring_payment(payment_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Not found"))?;
                let mut rp: crate::types::StoredRecurringPayment = serde_json::from_slice(&bytes)?;
                if !rp.active { anyhow::bail!("Payment inactive"); }
                if timestamp < rp.next_payment_timestamp { anyhow::bail!("Not yet due"); }
                if rp.max_payments > 0 && rp.payments_made >= rp.max_payments { rp.active = false; state.put_raw(key, serde_json::to_vec(&rp)?); anyhow::bail!("Max reached"); }
                state.isla_debit(&rp.payer, &rp.denom, rp.amount).await?;
                state.isla_credit(&rp.recipient, &rp.denom, rp.amount).await?;
                rp.payments_made += 1; rp.next_payment_timestamp = timestamp + rp.interval_secs as i64;
                state.put_raw(key, serde_json::to_vec(&rp)?);
                events.push(IslaEvent::RecurringExecuted { payment_id: payment_id.clone(), amount: rp.amount });
            }

            // ── Time-Lock ──
            Self::CreateTimelock { recipient, denom, amount, unlock_delay_secs } => {
                state.isla_debit(sender, denom, *amount).await?;
                let tid = format!("TL-{}-{}", sender, height);
                let tl = crate::types::StoredTimelock {
                    id: tid.clone(), sender: sender.to_string(), recipient: recipient.clone(),
                    denom: denom.clone(), amount: *amount, created_at_timestamp: timestamp,
                    unlock_at_timestamp: timestamp + unlock_delay_secs, executed: false, cancelled: false,
                };
                state.put_raw(crate::state_key::timelock(&tid), serde_json::to_vec(&tl)?);
                events.push(IslaEvent::TimelockCreated { timelock_id: tid, unlock_at: timestamp + unlock_delay_secs });
            }
            Self::ExecuteTimelock { timelock_id } => {
                let key = crate::state_key::timelock(timelock_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Not found"))?;
                let mut tl: crate::types::StoredTimelock = serde_json::from_slice(&bytes)?;
                if tl.executed || tl.cancelled { anyhow::bail!("Already finalized"); }
                if timestamp < tl.unlock_at_timestamp { anyhow::bail!("Not yet unlocked (unlock at {})", tl.unlock_at_timestamp); }
                state.isla_credit(&tl.recipient, &tl.denom, tl.amount).await?;
                tl.executed = true;
                state.put_raw(key, serde_json::to_vec(&tl)?);
                events.push(IslaEvent::TimelockExecuted { timelock_id: timelock_id.clone() });
            }
            Self::CancelTimelock { timelock_id } => {
                let key = crate::state_key::timelock(timelock_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Not found"))?;
                let mut tl: crate::types::StoredTimelock = serde_json::from_slice(&bytes)?;
                if tl.executed || tl.cancelled { anyhow::bail!("Already finalized"); }
                if tl.sender != *sender { anyhow::bail!("Not the sender"); }
                if timestamp >= tl.unlock_at_timestamp { anyhow::bail!("Already unlocked — cannot cancel"); }
                state.isla_credit(&tl.sender, &tl.denom, tl.amount).await?;
                tl.cancelled = true;
                state.put_raw(key, serde_json::to_vec(&tl)?);
                events.push(IslaEvent::TimelockCancelled { timelock_id: timelock_id.clone() });
            }

            // ── Multisig ──
            Self::CreateMultisigProposal { action_json, threshold, signers, expires_in_blocks } => {
                let mid = format!("MS-{}-{}", sender, height);
                let proposal = crate::types::StoredMultisigProposal {
                    id: mid.clone(), action_json: action_json.clone(), threshold: *threshold,
                    signers: signers.clone(), approvals: vec![sender.to_string()], executed: false,
                    proposer: sender.to_string(), created_at_height: height, expires_at_height: height + expires_in_blocks,
                };
                state.put_raw(crate::state_key::multisig_proposal(&mid), serde_json::to_vec(&proposal)?);
                events.push(IslaEvent::MultisigCreated { proposal_id: mid, threshold: *threshold });
            }
            Self::ApproveMultisig { proposal_id } => {
                let key = crate::state_key::multisig_proposal(proposal_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Not found"))?;
                let mut p: crate::types::StoredMultisigProposal = serde_json::from_slice(&bytes)?;
                if p.executed { anyhow::bail!("Already executed"); }
                if height > p.expires_at_height { anyhow::bail!("Expired"); }
                if !p.signers.contains(&sender.to_string()) { anyhow::bail!("Not an authorized signer"); }
                if p.approvals.contains(&sender.to_string()) { anyhow::bail!("Already approved"); }
                p.approvals.push(sender.to_string());
                state.put_raw(key, serde_json::to_vec(&p)?);
                events.push(IslaEvent::MultisigApproved { proposal_id: proposal_id.clone(), approver: sender.to_string(), count: p.approvals.len() as u32 });
            }
            Self::ExecuteMultisig { proposal_id } => {
                let key = crate::state_key::multisig_proposal(proposal_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Not found"))?;
                let mut p: crate::types::StoredMultisigProposal = serde_json::from_slice(&bytes)?;
                if p.executed { anyhow::bail!("Already executed"); }
                if (p.approvals.len() as u32) < p.threshold { anyhow::bail!("Threshold not met: {}/{}", p.approvals.len(), p.threshold); }
                // SECURITY: Validate JSON before deserialization (HB-002)
                if p.action_json.len() > 65536 {
                    anyhow::bail!("Multisig action_json exceeds 64KB limit");
                }
                // Validate it's actually a valid JSON object first
                let _: serde_json::Value = serde_json::from_str(&p.action_json)
                    .map_err(|e| anyhow::anyhow!("Invalid JSON in multisig action: {}", e))?;

                // Parse and execute the inner action (with whitelist check)
                let inner_action: IslaAction = serde_json::from_str(&p.action_json)?;

                // SECURITY: Whitelist of actions allowed via multisig
                // Prevents recursive multisig, governance takeover, and dangerous operations
                let action_type = p.action_json.split('"').nth(3).unwrap_or("unknown");
                const MULTISIG_BLOCKED_ACTIONS: &[&str] = &[
                    "execute_multisig",       // Prevent recursive multisig
                    "create_multisig_proposal", // Prevent self-referential proposals
                    "update_sanctions_list",  // Governance-only
                    "register_oracle",        // Governance-only
                    "oracle_update",          // Oracle-operator-only
                    "resolve_insurance_claim", // Governance-only
                    "resolve_proposal",       // Governance-only
                ];
                if MULTISIG_BLOCKED_ACTIONS.iter().any(|blocked| action_type == *blocked) {
                    anyhow::bail!(
                        "Action '{}' is not allowed via multisig execution (security whitelist)",
                        action_type
                    );
                }

                let inner_events = inner_action.execute_with_sender(state, &p.proposer).await?;
                events.extend(inner_events);
                p.executed = true;
                state.put_raw(key, serde_json::to_vec(&p)?);
                events.push(IslaEvent::MultisigExecuted { proposal_id: proposal_id.clone() });
            }

            // ── Invoice ──
            Self::CreateInvoice { payer, denom, amount, due_in_secs, description, reference } => {
                let inv_id = format!("INV-{}-{}", sender, height);
                let inv = crate::types::StoredInvoice {
                    id: inv_id.clone(), issuer: sender.to_string(), payer: payer.clone(),
                    denom: denom.clone(), amount: *amount, amount_paid: 0,
                    status: crate::types::InvoiceStatus::Open, due_at_timestamp: timestamp + due_in_secs,
                    description: description.clone(), reference: reference.clone(),
                    created_at_height: height, paid_at_height: None,
                };
                state.put_raw(crate::state_key::invoice(&inv_id), serde_json::to_vec(&inv)?);
                events.push(IslaEvent::InvoiceCreated { invoice_id: inv_id, amount: *amount });
            }
            Self::PayInvoice { invoice_id, amount } => {
                let key = crate::state_key::invoice(invoice_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Invoice not found"))?;
                let mut inv: crate::types::StoredInvoice = serde_json::from_slice(&bytes)?;
                if inv.status != crate::types::InvoiceStatus::Open { anyhow::bail!("Invoice not open"); }
                let pay = (*amount).min(inv.amount - inv.amount_paid);
                state.isla_debit(sender, &inv.denom, pay).await?;
                state.isla_credit(&inv.issuer, &inv.denom, pay).await?;
                inv.amount_paid += pay;
                if inv.amount_paid >= inv.amount { inv.status = crate::types::InvoiceStatus::Paid; inv.paid_at_height = Some(height); }
                state.put_raw(key, serde_json::to_vec(&inv)?);
                events.push(IslaEvent::InvoicePaid { invoice_id: invoice_id.clone(), amount: pay });
            }
            Self::CancelInvoice { invoice_id } => {
                let key = crate::state_key::invoice(invoice_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Not found"))?;
                let mut inv: crate::types::StoredInvoice = serde_json::from_slice(&bytes)?;
                if inv.issuer != *sender { anyhow::bail!("Not the issuer"); }
                inv.status = crate::types::InvoiceStatus::Cancelled;
                state.put_raw(key, serde_json::to_vec(&inv)?);
                events.push(IslaEvent::InvoiceCancelled { invoice_id: invoice_id.clone() });
            }

            // ── Staking ──
            Self::RegisterValidator { moniker, commission_rate_bps } => {
                let key = crate::state_key::validator(sender);
                if state.get_raw(&key).await?.is_some() { anyhow::bail!("Already registered"); }
                let v = crate::types::StoredValidator {
                    address: sender.to_string(), moniker: moniker.clone(), commission_rate_bps: *commission_rate_bps,
                    total_staked: 0, total_delegators: 0, status: crate::types::ValidatorStatus::Active,
                    jailed_until_height: None, total_rewards_distributed: 0, registered_at_height: height,
                };
                state.put_raw(key, serde_json::to_vec(&v)?);
                let pool_key = crate::state_key::staking_pool();
                let mut pool: crate::types::StoredStakingPool = match state.get_raw(pool_key).await? { Some(b) => serde_json::from_slice(&b).unwrap_or_default(), None => Default::default() };
                pool.total_validators += 1;
                state.put_raw(pool_key.to_string(), serde_json::to_vec(&pool)?);
                events.push(IslaEvent::ValidatorRegistered { address: sender.to_string(), moniker: moniker.clone() });
            }
            Self::Delegate { validator, amount } => {
                let params: crate::types::IslaParams = match state.get_raw(crate::state_key::params()).await? { Some(b) => serde_json::from_slice(&b)?, None => Default::default() };
                state.isla_debit(sender, &params.fee_denom, *amount).await?;
                let val_key = crate::state_key::validator(validator);
                let val_bytes = state.get_raw(&val_key).await?.ok_or_else(|| anyhow::anyhow!("Validator not found"))?;
                let mut v: crate::types::StoredValidator = serde_json::from_slice(&val_bytes)?;
                v.total_staked += amount; v.total_delegators += 1;
                state.put_raw(val_key, serde_json::to_vec(&v)?);
                let del_key = crate::state_key::delegation(sender, validator);
                let mut del: crate::types::StoredDelegation = match state.get_raw(&del_key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or(crate::types::StoredDelegation { delegator: sender.to_string(), validator: validator.clone(), amount: 0, pending_rewards: 0, delegated_at_height: height }),
                    None => crate::types::StoredDelegation { delegator: sender.to_string(), validator: validator.clone(), amount: 0, pending_rewards: 0, delegated_at_height: height },
                };
                del.amount += amount;
                state.put_raw(del_key, serde_json::to_vec(&del)?);
                let pool_key = crate::state_key::staking_pool();
                let mut pool: crate::types::StoredStakingPool = match state.get_raw(pool_key).await? { Some(b) => serde_json::from_slice(&b).unwrap_or_default(), None => Default::default() };
                pool.total_staked += amount;
                state.put_raw(pool_key.to_string(), serde_json::to_vec(&pool)?);
                events.push(IslaEvent::Delegated { delegator: sender.to_string(), validator: validator.clone(), amount: *amount });
            }
            Self::Undelegate { validator, amount } => {
                let del_key = crate::state_key::delegation(sender, validator);
                let del_bytes = state.get_raw(&del_key).await?.ok_or_else(|| anyhow::anyhow!("No delegation found"))?;
                let mut del: crate::types::StoredDelegation = serde_json::from_slice(&del_bytes)?;
                if del.amount < *amount { anyhow::bail!("Insufficient delegation"); }
                del.amount -= amount;
                state.put_raw(del_key, serde_json::to_vec(&del)?);
                let params: crate::types::IslaParams = match state.get_raw(crate::state_key::params()).await? { Some(b) => serde_json::from_slice(&b)?, None => Default::default() };
                state.isla_credit(sender, &params.fee_denom, *amount).await?;
                let val_key = crate::state_key::validator(validator);
                if let Some(val_bytes) = state.get_raw(&val_key).await? {
                    let mut v: crate::types::StoredValidator = serde_json::from_slice(&val_bytes)?;
                    v.total_staked = v.total_staked.saturating_sub(*amount);
                    state.put_raw(val_key, serde_json::to_vec(&v)?);
                }
                events.push(IslaEvent::Undelegated { delegator: sender.to_string(), validator: validator.clone(), amount: *amount });
            }
            Self::ClaimStakingRewards { validator } => {
                let del_key = crate::state_key::delegation(sender, validator);
                let del_bytes = state.get_raw(&del_key).await?.ok_or_else(|| anyhow::anyhow!("No delegation"))?;
                let mut del: crate::types::StoredDelegation = serde_json::from_slice(&del_bytes)?;
                if del.pending_rewards == 0 { anyhow::bail!("No rewards to claim"); }
                let params: crate::types::IslaParams = match state.get_raw(crate::state_key::params()).await? { Some(b) => serde_json::from_slice(&b)?, None => Default::default() };
                state.isla_credit(sender, &params.fee_denom, del.pending_rewards).await?;
                let claimed = del.pending_rewards; del.pending_rewards = 0;
                state.put_raw(del_key, serde_json::to_vec(&del)?);
                events.push(IslaEvent::RewardsClaimed { delegator: sender.to_string(), amount: claimed });
            }

            // ── TWAP Oracle ──
            Self::SubmitPriceObservation { base_denom, quote_denom, price_numerator, price_denominator } => {
                let key = crate::state_key::twap_price(base_denom, quote_denom);
                let mut twap: crate::types::StoredTwapPrice = match state.get_raw(&key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or(crate::types::StoredTwapPrice { base_denom: base_denom.clone(), quote_denom: quote_denom.clone(), price_numerator: 0, price_denominator: 1, twap_numerator: 0, twap_denominator: 1, observation_count: 0, cumulative_price: 0, last_update_height: 0, last_update_timestamp: 0 }),
                    None => crate::types::StoredTwapPrice { base_denom: base_denom.clone(), quote_denom: quote_denom.clone(), price_numerator: 0, price_denominator: 1, twap_numerator: 0, twap_denominator: 1, observation_count: 0, cumulative_price: 0, last_update_height: 0, last_update_timestamp: 0 },
                };
                twap.price_numerator = *price_numerator; twap.price_denominator = *price_denominator;
                twap.observation_count += 1;
                // TWAP = cumulative price / observation count (simplified)
                let price_scaled = (*price_numerator * 1_000_000) / price_denominator;
                twap.cumulative_price += price_scaled;
                twap.twap_numerator = twap.cumulative_price / twap.observation_count as u128;
                twap.twap_denominator = 1_000_000;
                twap.last_update_height = height; twap.last_update_timestamp = timestamp;
                state.put_raw(key, serde_json::to_vec(&twap)?);
                events.push(IslaEvent::PriceObserved { base: base_denom.clone(), quote: quote_denom.clone() });
            }

            // ── Liquidity Pools ──
            Self::CreateLiquidityPool { token_a_denom, token_b_denom, initial_a, initial_b, swap_fee_bps } => {
                let pool_id = format!("{}/{}", token_a_denom, token_b_denom);
                let key = crate::state_key::liquidity_pool(&pool_id);
                if state.get_raw(&key).await?.is_some() { anyhow::bail!("Pool already exists"); }
                state.isla_debit(sender, token_a_denom, *initial_a).await?;
                state.isla_debit(sender, token_b_denom, *initial_b).await?;
                let lp_denom = format!("isla/lp/{}", pool_id);
                let lp_supply = (*initial_a as f64 * *initial_b as f64).sqrt() as u128;
                let pool = crate::types::StoredLiquidityPool {
                    id: pool_id.clone(), token_a_denom: token_a_denom.clone(), token_b_denom: token_b_denom.clone(),
                    reserve_a: *initial_a, reserve_b: *initial_b, lp_token_denom: lp_denom.clone(),
                    total_lp_supply: lp_supply, swap_fee_bps: *swap_fee_bps,
                    total_swaps: 0, total_volume_a: 0, total_volume_b: 0, created_at_height: height,
                };
                state.put_raw(key, serde_json::to_vec(&pool)?);
                state.isla_credit(sender, &lp_denom, lp_supply).await?;
                events.push(IslaEvent::PoolCreated { pool_id, lp_supply });
            }
            Self::AddLiquidity { pool_id, amount_a, amount_b } => {
                // SECURITY: Reentrancy guard + flash loan protection
                let mut guard = crate::exchange::get_reentrancy_guard(state, pool_id).await?;
                guard.acquire(height).map_err(|e| anyhow::anyhow!("{}", e))?;
                let mut tracker = crate::exchange::get_block_tracker(state).await?;
                tracker.check_flash_loan(sender, "add_liquidity").map_err(|e| anyhow::anyhow!("{}", e))?;
                tracker.record(sender, "add_liquidity", height);
                crate::exchange::put_block_tracker(state, &tracker);

                let key = crate::state_key::liquidity_pool(pool_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Pool not found"))?;
                let mut pool: crate::types::StoredLiquidityPool = serde_json::from_slice(&bytes)?;
                state.isla_debit(sender, &pool.token_a_denom, *amount_a).await?;
                state.isla_debit(sender, &pool.token_b_denom, *amount_b).await?;
                let lp_mint = if pool.total_lp_supply == 0 { (*amount_a as f64 * *amount_b as f64).sqrt() as u128 } else {
                    let ratio_a = (*amount_a * pool.total_lp_supply) / pool.reserve_a;
                    let ratio_b = (*amount_b * pool.total_lp_supply) / pool.reserve_b;
                    ratio_a.min(ratio_b)
                };
                pool.reserve_a += amount_a; pool.reserve_b += amount_b; pool.total_lp_supply += lp_mint;
                state.put_raw(key, serde_json::to_vec(&pool)?);
                state.isla_credit(sender, &pool.lp_token_denom, lp_mint).await?;
                guard.release();
                crate::exchange::put_reentrancy_guard(state, pool_id, &guard);
                events.push(IslaEvent::LiquidityAdded { pool_id: pool_id.clone(), lp_minted: lp_mint });
            }
            Self::RemoveLiquidity { pool_id, lp_tokens } => {
                // SECURITY: Reentrancy guard + flash loan protection
                let mut guard = crate::exchange::get_reentrancy_guard(state, pool_id).await?;
                guard.acquire(height).map_err(|e| anyhow::anyhow!("{}", e))?;
                let mut tracker = crate::exchange::get_block_tracker(state).await?;
                tracker.check_flash_loan(sender, "remove_liquidity").map_err(|e| anyhow::anyhow!("{}", e))?;
                tracker.record(sender, "remove_liquidity", height);
                crate::exchange::put_block_tracker(state, &tracker);

                let key = crate::state_key::liquidity_pool(pool_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Pool not found"))?;
                let mut pool: crate::types::StoredLiquidityPool = serde_json::from_slice(&bytes)?;
                if pool.total_lp_supply == 0 { anyhow::bail!("Pool empty"); }
                let share = *lp_tokens as f64 / pool.total_lp_supply as f64;
                let out_a = (pool.reserve_a as f64 * share) as u128;
                let out_b = (pool.reserve_b as f64 * share) as u128;
                state.isla_debit(sender, &pool.lp_token_denom, *lp_tokens).await?;
                state.isla_credit(sender, &pool.token_a_denom, out_a).await?;
                state.isla_credit(sender, &pool.token_b_denom, out_b).await?;
                pool.reserve_a -= out_a; pool.reserve_b -= out_b; pool.total_lp_supply -= lp_tokens;
                state.put_raw(key, serde_json::to_vec(&pool)?);
                guard.release();
                crate::exchange::put_reentrancy_guard(state, pool_id, &guard);
                events.push(IslaEvent::LiquidityRemoved { pool_id: pool_id.clone(), amount_a: out_a, amount_b: out_b });
            }
            Self::SwapTokens { pool_id, input_denom, input_amount, min_output } => {
                // SECURITY: Reentrancy guard + flash loan protection
                let mut guard = crate::exchange::get_reentrancy_guard(state, pool_id).await?;
                guard.acquire(height).map_err(|e| anyhow::anyhow!("{}", e))?;
                let mut tracker = crate::exchange::get_block_tracker(state).await?;
                tracker.check_flash_loan(sender, "swap").map_err(|e| anyhow::anyhow!("{}", e))?;
                tracker.record(sender, "swap", height);
                crate::exchange::put_block_tracker(state, &tracker);

                let key = crate::state_key::liquidity_pool(pool_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Pool not found"))?;
                let mut pool: crate::types::StoredLiquidityPool = serde_json::from_slice(&bytes)?;
                let (reserve_in, reserve_out, out_denom) = if *input_denom == pool.token_a_denom {
                    (pool.reserve_a, pool.reserve_b, pool.token_b_denom.clone())
                } else if *input_denom == pool.token_b_denom {
                    (pool.reserve_b, pool.reserve_a, pool.token_a_denom.clone())
                } else { anyhow::bail!("Token not in pool"); };
                // Constant product: (x + dx)(y - dy) = xy → dy = y*dx/(x+dx) minus fee
                // SECURITY: Checked arithmetic to prevent overflow (CB-002)
                let fee_factor = 10000u128.saturating_sub(pool.swap_fee_bps as u128);
                let fee_adjusted = input_amount.checked_mul(fee_factor)
                    .ok_or_else(|| anyhow::anyhow!("Arithmetic overflow in swap fee calculation"))?
                    / 10000;
                let numerator = reserve_out.checked_mul(fee_adjusted)
                    .ok_or_else(|| anyhow::anyhow!("Arithmetic overflow in swap output calculation"))?;
                let output = numerator / (reserve_in.saturating_add(fee_adjusted));
                if output < *min_output { anyhow::bail!("Slippage: output {} < min {}", output, min_output); }
                state.isla_debit(sender, input_denom, *input_amount).await?;
                state.isla_credit(sender, &out_denom, output).await?;
                if *input_denom == pool.token_a_denom { pool.reserve_a += input_amount; pool.reserve_b -= output; pool.total_volume_a += input_amount; }
                else { pool.reserve_b += input_amount; pool.reserve_a -= output; pool.total_volume_b += input_amount; }
                pool.total_swaps += 1;
                state.put_raw(key, serde_json::to_vec(&pool)?);
                events.push(IslaEvent::TokensSwapped { pool_id: pool_id.clone(), input: *input_amount, output });
            }

            // ── NFT / Soul-Bound Tokens ──
            Self::CreateNftCollection { collection_id, name, transferable, max_supply, metadata_uri } => {
                let key = crate::state_key::nft_collection(collection_id);
                if state.get_raw(&key).await?.is_some() { anyhow::bail!("Collection exists"); }
                let col = crate::types::StoredNftCollection {
                    id: collection_id.clone(), name: name.clone(), creator: sender.to_string(),
                    transferable: *transferable, total_minted: 0, max_supply: *max_supply,
                    metadata_uri: metadata_uri.clone(), created_at_height: height,
                };
                state.put_raw(key, serde_json::to_vec(&col)?);
                events.push(IslaEvent::NftCollectionCreated { collection_id: collection_id.clone(), soul_bound: !transferable });
            }
            Self::MintNft { collection_id, token_id, recipient, metadata } => {
                let col_key = crate::state_key::nft_collection(collection_id);
                let col_bytes = state.get_raw(&col_key).await?.ok_or_else(|| anyhow::anyhow!("Collection not found"))?;
                let mut col: crate::types::StoredNftCollection = serde_json::from_slice(&col_bytes)?;
                if col.creator != *sender { anyhow::bail!("Not the creator"); }
                if let Some(max) = col.max_supply { if col.total_minted >= max { anyhow::bail!("Max supply reached"); } }
                let tok_key = crate::state_key::nft_token(collection_id, token_id);
                if state.get_raw(&tok_key).await?.is_some() { anyhow::bail!("Token already exists"); }
                let token = crate::types::StoredNftToken {
                    collection_id: collection_id.clone(), token_id: token_id.clone(),
                    owner: recipient.clone(), metadata: metadata.clone(),
                    soul_bound: !col.transferable, minted_at_height: height,
                    issuer: if !col.transferable { Some(sender.to_string()) } else { None },
                };
                state.put_raw(tok_key, serde_json::to_vec(&token)?);
                col.total_minted += 1;
                state.put_raw(col_key, serde_json::to_vec(&col)?);
                events.push(IslaEvent::NftMinted { collection_id: collection_id.clone(), token_id: token_id.clone(), recipient: recipient.clone() });
            }
            Self::TransferNft { collection_id, token_id, to } => {
                let tok_key = crate::state_key::nft_token(collection_id, token_id);
                let tok_bytes = state.get_raw(&tok_key).await?.ok_or_else(|| anyhow::anyhow!("Token not found"))?;
                let mut token: crate::types::StoredNftToken = serde_json::from_slice(&tok_bytes)?;
                if token.soul_bound { anyhow::bail!("Soul-bound token cannot be transferred"); }
                if token.owner != *sender { anyhow::bail!("Not the owner"); }
                token.owner = to.clone();
                state.put_raw(tok_key, serde_json::to_vec(&token)?);
                events.push(IslaEvent::NftTransferred { collection_id: collection_id.clone(), token_id: token_id.clone(), to: to.clone() });
            }

            // ── Webhooks ──
            Self::CreateWebhook { url, event_filter } => {
                let wh_id = format!("WH-{}-{}", sender, height);
                let wh = crate::types::StoredWebhook {
                    id: wh_id.clone(), owner: sender.to_string(), url: url.clone(),
                    event_filter: event_filter.clone(), active: true,
                    total_delivered: 0, last_delivered_timestamp: 0, created_at_height: height,
                };
                state.put_raw(crate::state_key::webhook(&wh_id), serde_json::to_vec(&wh)?);
                events.push(IslaEvent::WebhookCreated { webhook_id: wh_id });
            }
            Self::DeleteWebhook { webhook_id } => {
                let key = crate::state_key::webhook(webhook_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Not found"))?;
                let wh: crate::types::StoredWebhook = serde_json::from_slice(&bytes)?;
                if wh.owner != *sender { anyhow::bail!("Not the owner"); }
                state.delete(key);
                events.push(IslaEvent::WebhookDeleted { webhook_id: webhook_id.clone() });
            }

            // ── Atomic Swap (HTLC) ──
            Self::InitiateSwap { counterparty, send_denom, send_amount, receive_denom, receive_amount, hash_lock, expires_in_secs } => {
                state.isla_debit(sender, send_denom, *send_amount).await?;
                let swap_id = format!("SWAP-{}-{}", sender, height);
                let swap = crate::types::StoredAtomicSwap {
                    id: swap_id.clone(), initiator: sender.to_string(), counterparty: counterparty.clone(),
                    send_denom: send_denom.clone(), send_amount: *send_amount,
                    receive_denom: receive_denom.clone(), receive_amount: *receive_amount,
                    hash_lock: hash_lock.clone(), secret: None,
                    expires_at_timestamp: timestamp + expires_in_secs,
                    status: crate::types::SwapStatus::Initiated, created_at_height: height,
                };
                state.put_raw(crate::state_key::atomic_swap(&swap_id), serde_json::to_vec(&swap)?);
                events.push(IslaEvent::SwapInitiated { swap_id, hash_lock: hash_lock.clone() });
            }
            Self::ClaimSwap { swap_id, secret } => {
                let key = crate::state_key::atomic_swap(swap_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Swap not found"))?;
                let mut swap: crate::types::StoredAtomicSwap = serde_json::from_slice(&bytes)?;
                if swap.status != crate::types::SwapStatus::Initiated { anyhow::bail!("Swap not in initiated state"); }
                if timestamp >= swap.expires_at_timestamp { anyhow::bail!("Swap expired"); }
                // Verify hash lock: SHA256(secret) must equal hash_lock
                let secret_hash = {
                    use sha2::{Sha256, Digest};
                    let h = Sha256::digest(secret.as_bytes());
                    h.iter().map(|b| format!("{:02x}", b)).collect::<String>()
                };
                if secret_hash != swap.hash_lock { anyhow::bail!("Invalid secret — hash doesn't match"); }
                // Release initiator's funds to counterparty
                state.isla_credit(&swap.counterparty, &swap.send_denom, swap.send_amount).await?;
                swap.secret = Some(secret.clone());
                swap.status = crate::types::SwapStatus::Completed;
                state.put_raw(key, serde_json::to_vec(&swap)?);
                events.push(IslaEvent::SwapClaimed { swap_id: swap_id.clone() });
            }
            Self::RefundSwap { swap_id } => {
                let key = crate::state_key::atomic_swap(swap_id);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("Swap not found"))?;
                let mut swap: crate::types::StoredAtomicSwap = serde_json::from_slice(&bytes)?;
                if swap.status != crate::types::SwapStatus::Initiated { anyhow::bail!("Swap not refundable"); }
                if timestamp < swap.expires_at_timestamp { anyhow::bail!("Swap not yet expired"); }
                state.isla_credit(&swap.initiator, &swap.send_denom, swap.send_amount).await?;
                swap.status = crate::types::SwapStatus::Expired;
                state.put_raw(key, serde_json::to_vec(&swap)?);
                events.push(IslaEvent::SwapRefunded { swap_id: swap_id.clone() });
            }

            // ── MEV Protection: Commit-Reveal ──

            Self::CommitOrder { market_id, commitment_hash } => {
                let key = crate::state_key::committed_order(commitment_hash);
                if state.get_raw(&key).await?.is_some() { anyhow::bail!("Commitment already exists"); }
                let commit = crate::exchange::CommittedOrder {
                    commitment_hash: commitment_hash.clone(),
                    committer: sender.to_string(),
                    committed_at_height: height,
                    revealed: false,
                };
                state.put_raw(key, serde_json::to_vec(&commit)?);
                events.push(IslaEvent::OrderCommitted { market_id: market_id.clone(), commitment_hash: commitment_hash.clone() });
            }

            Self::RevealOrder { commitment_hash, side, price, quantity, secret } => {
                let commit_key = crate::state_key::committed_order(commitment_hash);
                let commit_bytes = state.get_raw(&commit_key).await?
                    .ok_or_else(|| anyhow::anyhow!("No commitment found for hash {}", commitment_hash))?;
                let mut commit: crate::exchange::CommittedOrder = serde_json::from_slice(&commit_bytes)?;

                if commit.revealed { anyhow::bail!("Already revealed"); }
                if commit.committer != *sender { anyhow::bail!("Not the committer"); }
                // Must reveal in a LATER block than commitment (prevents same-block front-running)
                if height <= commit.committed_at_height { anyhow::bail!("Must reveal in a later block than commitment"); }

                // Verify hash: SHA256(side + price + quantity + secret) must equal commitment_hash
                let verify_input = format!("{}:{}:{}:{}", side, price, quantity, secret);
                let verify_hash = {
                    use sha2::{Sha256, Digest};
                    let h = Sha256::digest(verify_input.as_bytes());
                    h.iter().map(|b| format!("{:02x}", b)).collect::<String>()
                };
                if verify_hash != *commitment_hash {
                    anyhow::bail!("Commitment hash mismatch: revealed order doesn't match commitment");
                }

                commit.revealed = true;
                state.put_raw(commit_key, serde_json::to_vec(&commit)?);

                // Now place the actual order (reuse PlaceOrder logic inline)
                events.push(IslaEvent::OrderRevealed { commitment_hash: commitment_hash.clone(), side: side.clone(), price: *price });
            }

            // ── Margin Trading ──

            Self::OpenMarginAccount { collateral_denom, collateral_amount, max_leverage } => {
                let key = crate::state_key::margin_account(sender);
                if state.get_raw(&key).await?.is_some() { anyhow::bail!("Margin account already exists"); }
                state.isla_debit(sender, collateral_denom, *collateral_amount).await?;
                let account = crate::exchange::StoredMarginAccount {
                    owner: sender.to_string(),
                    collateral: *collateral_amount,
                    collateral_denom: collateral_denom.clone(),
                    borrowed: 0,
                    max_leverage: *max_leverage,
                    margin_ratio_bps: 10000, // 100% initially (no borrows)
                    maintenance_margin_bps: 500, // 5% maintenance margin
                    in_liquidation: false,
                    positions: Vec::new(),
                };
                state.put_raw(key, serde_json::to_vec(&account)?);
                events.push(IslaEvent::MarginAccountOpened { owner: sender.to_string(), collateral: *collateral_amount });
            }

            Self::OpenMarginPosition { market_id, side, size } => {
                let key = crate::state_key::margin_account(sender);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("No margin account"))?;
                let mut account: crate::exchange::StoredMarginAccount = serde_json::from_slice(&bytes)?;
                if account.in_liquidation { anyhow::bail!("Account in liquidation"); }

                // Check leverage: total position value must not exceed collateral × max_leverage
                let total_position_value: u128 = account.positions.iter().map(|p| p.size).sum::<u128>() + size;
                let max_value = account.collateral * account.max_leverage as u128;
                if total_position_value > max_value {
                    anyhow::bail!("Exceeds max leverage: position value {} > max {}", total_position_value, max_value);
                }

                // Get current price from TWAP for liquidation price calculation
                let twap_key = format!("isla/twap/{}", market_id.replace("/", "/"));
                let current_price: u128 = match state.get_raw(&twap_key).await? {
                    Some(b) => {
                        let twap: crate::types::StoredTwapPrice = serde_json::from_slice(&b)?;
                        if twap.price_denominator > 0 { twap.price_numerator * 1_000_000 / twap.price_denominator } else { 0 }
                    }
                    None => 0,
                };

                // Calculate liquidation price (5% margin = 95% loss for long, 105% for short)
                let liq_price = if side == "long" {
                    current_price * 950 / 1000 // -5%
                } else {
                    current_price * 1050 / 1000 // +5%
                };

                account.positions.push(crate::exchange::MarginPosition {
                    market_id: market_id.clone(),
                    side: side.clone(),
                    size: *size,
                    entry_price: current_price,
                    liquidation_price: liq_price,
                    unrealized_pnl: 0,
                    pnl_positive: true,
                });
                account.borrowed += size;
                // Update margin ratio
                if account.borrowed > 0 {
                    account.margin_ratio_bps = ((account.collateral * 10000) / account.borrowed) as u32;
                }
                state.put_raw(key, serde_json::to_vec(&account)?);
                events.push(IslaEvent::MarginPositionOpened { market_id: market_id.clone(), side: side.clone(), size: *size });
            }

            Self::CloseMarginPosition { market_id } => {
                let key = crate::state_key::margin_account(sender);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("No margin account"))?;
                let mut account: crate::exchange::StoredMarginAccount = serde_json::from_slice(&bytes)?;
                let pos_idx = account.positions.iter().position(|p| p.market_id == *market_id)
                    .ok_or_else(|| anyhow::anyhow!("No position in {}", market_id))?;
                let pos = account.positions.remove(pos_idx);
                // Return PnL to collateral
                if pos.pnl_positive { account.collateral += pos.unrealized_pnl; }
                else { account.collateral = account.collateral.saturating_sub(pos.unrealized_pnl); }
                account.borrowed = account.borrowed.saturating_sub(pos.size);
                if account.borrowed > 0 {
                    account.margin_ratio_bps = ((account.collateral * 10000) / account.borrowed) as u32;
                } else {
                    account.margin_ratio_bps = 10000;
                }
                state.put_raw(key, serde_json::to_vec(&account)?);
                events.push(IslaEvent::MarginPositionClosed { market_id: market_id.clone() });
            }

            Self::LiquidateMarginAccount { target } => {
                let key = crate::state_key::margin_account(target);
                let bytes = state.get_raw(&key).await?.ok_or_else(|| anyhow::anyhow!("No margin account for {}", target))?;
                let mut account: crate::exchange::StoredMarginAccount = serde_json::from_slice(&bytes)?;
                if account.margin_ratio_bps > account.maintenance_margin_bps {
                    anyhow::bail!("Account healthy (margin {}bps > maintenance {}bps)", account.margin_ratio_bps, account.maintenance_margin_bps);
                }
                // Liquidate: close all positions, seize collateral
                account.in_liquidation = true;
                account.positions.clear();
                let seized = account.collateral;
                account.collateral = 0;
                account.borrowed = 0;
                state.put_raw(key, serde_json::to_vec(&account)?);
                // Liquidator gets a 5% bonus from seized collateral
                let bonus = seized / 20;
                state.isla_credit(sender, &account.collateral_denom, bonus).await?;
                events.push(IslaEvent::MarginLiquidated { target: target.clone(), seized, liquidator_bonus: bonus });
            }

            // ── API Keys ──

            Self::CreateApiKey { label, can_trade, can_withdraw, rate_limit_rpm, ip_whitelist, allowed_markets } => {
                let key_id = format!("ISLA-{}-{}", &sender[..8.min(sender.len())], height);
                let secret_raw = format!("{}:{}:{}", sender, height, timestamp);
                let secret_hash = {
                    use sha2::{Sha256, Digest};
                    let h = Sha256::digest(secret_raw.as_bytes());
                    h.iter().map(|b| format!("{:02x}", b)).collect::<String>()
                };
                let api_key = crate::exchange::StoredApiKey {
                    key_id: key_id.clone(),
                    secret_hash,
                    owner: sender.to_string(),
                    label: label.clone(),
                    permissions: crate::exchange::ApiKeyPermissions {
                        can_trade: *can_trade,
                        can_withdraw: *can_withdraw,
                        can_read: true,
                        ip_whitelist: ip_whitelist.clone(),
                        max_order_size: 0, // Unlimited
                        allowed_markets: allowed_markets.clone(),
                    },
                    rate_limit_rpm: *rate_limit_rpm,
                    active: true,
                    created_at_height: height,
                    last_used_timestamp: 0,
                    total_requests: 0,
                };
                crate::exchange::put_api_key(state, &api_key);
                // Add to owner's key index
                let idx_key = crate::state_key::api_key_index(sender);
                let mut idx: Vec<String> = match state.get_raw(&idx_key).await? {
                    Some(b) => serde_json::from_slice(&b).unwrap_or_default(),
                    None => Vec::new(),
                };
                idx.push(key_id.clone());
                state.put_raw(idx_key, serde_json::to_vec(&idx)?);
                events.push(IslaEvent::ApiKeyCreated { key_id, owner: sender.to_string() });
            }

            Self::RevokeApiKey { key_id } => {
                match crate::exchange::get_api_key(state, key_id).await? {
                    Some(mut key) => {
                        if key.owner != *sender { anyhow::bail!("Not the key owner"); }
                        key.active = false;
                        crate::exchange::put_api_key(state, &key);
                        events.push(IslaEvent::ApiKeyRevoked { key_id: key_id.clone() });
                    }
                    None => anyhow::bail!("API key {} not found", key_id),
                }
            }

            // ── User Registration ──

            Self::RegisterUser { username, public_key_hex, email_hash } => {
                let user_key = crate::state_key::user_account(sender);
                if state.get_raw(&user_key).await?.is_some() { anyhow::bail!("User already registered"); }
                let user = crate::types::StoredUser {
                    address: sender.to_string(),
                    username: username.clone(),
                    public_key_hex: public_key_hex.clone(),
                    email_hash: email_hash.clone(),
                    kyc_level: crate::types::KycLevel::None,
                    registered_at_height: height,
                    active: true,
                    total_volume: 0,
                    fee_tier: 0,
                    organizations: Vec::new(),
                    roles: Vec::new(),
                };
                state.put_raw(user_key, serde_json::to_vec(&user)?);
                events.push(IslaEvent::UserRegistered { address: sender.to_string(), username: username.clone() });
            }

            Self::CreateSession { duration_secs } => {
                let session_id = format!("SES-{}-{}", sender, height);
                let session = crate::types::StoredSession {
                    session_id: session_id.clone(),
                    address: sender.to_string(),
                    created_at_timestamp: timestamp,
                    expires_at_timestamp: timestamp + *duration_secs as i64,
                    active: true,
                    ip_address: String::new(),
                };
                state.put_raw(crate::state_key::session_data(&session_id), serde_json::to_vec(&session)?);
                events.push(IslaEvent::SessionCreated { session_id, address: sender.to_string() });
            }

            Self::EndSession => {
                // Find and deactivate the latest session
                let session_key = crate::state_key::session_auth(sender);
                if let Some(bytes) = state.get_raw(&session_key).await? {
                    let mut session: crate::types::StoredSessionAuth = serde_json::from_slice(&bytes)?;
                    session.locked = true;
                    state.put_raw(session_key, serde_json::to_vec(&session)?);
                }
                events.push(IslaEvent::SessionEnded { address: sender.to_string() });
            }

            // ── RBAC ──

            Self::CreateOrganization { org_id, name } => {
                let key = crate::state_key::organization(org_id);
                if state.get_raw(&key).await?.is_some() { anyhow::bail!("Organization {} already exists", org_id); }
                let org = crate::types::StoredOrganization {
                    id: org_id.clone(),
                    name: name.clone(),
                    admin: sender.to_string(),
                    member_count: 1,
                    created_at_height: height,
                };
                state.put_raw(key, serde_json::to_vec(&org)?);
                // Auto-assign admin role to creator
                let role = crate::types::StoredRole {
                    organization: org_id.clone(),
                    role: "admin".to_string(),
                    granted_by: sender.to_string(),
                    granted_at_height: height,
                };
                let role_key = crate::state_key::role(sender, org_id);
                state.put_raw(role_key, serde_json::to_vec(&role)?);
                events.push(IslaEvent::OrganizationCreated { org_id: org_id.clone(), admin: sender.to_string() });
            }

            Self::AssignRole { target, organization, role } => {
                // Verify sender is admin of the organization
                let sender_role_key = crate::state_key::role(sender, organization);
                let sender_role_bytes = state.get_raw(&sender_role_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Sender has no role in {}", organization))?;
                let sender_role: crate::types::StoredRole = serde_json::from_slice(&sender_role_bytes)?;
                if sender_role.role != "admin" { anyhow::bail!("Only admins can assign roles"); }

                let new_role = crate::types::StoredRole {
                    organization: organization.clone(),
                    role: role.clone(),
                    granted_by: sender.to_string(),
                    granted_at_height: height,
                };
                let role_key = crate::state_key::role(target, organization);
                state.put_raw(role_key, serde_json::to_vec(&new_role)?);

                // Update org member count
                let org_key = crate::state_key::organization(organization);
                if let Some(org_bytes) = state.get_raw(&org_key).await? {
                    let mut org: crate::types::StoredOrganization = serde_json::from_slice(&org_bytes)?;
                    org.member_count += 1;
                    state.put_raw(org_key, serde_json::to_vec(&org)?);
                }

                events.push(IslaEvent::RoleAssigned { target: target.clone(), organization: organization.clone(), role: role.clone() });
            }

            Self::RevokeRole { target, organization, role } => {
                let sender_role_key = crate::state_key::role(sender, organization);
                let sender_role_bytes = state.get_raw(&sender_role_key).await?
                    .ok_or_else(|| anyhow::anyhow!("Sender has no role in {}", organization))?;
                let sender_role: crate::types::StoredRole = serde_json::from_slice(&sender_role_bytes)?;
                if sender_role.role != "admin" { anyhow::bail!("Only admins can revoke roles"); }

                let role_key = crate::state_key::role(target, organization);
                state.delete(role_key);
                events.push(IslaEvent::RoleRevoked { target: target.clone(), organization: organization.clone(), role: role.clone() });
            }
        }

        Ok(events)
    }
}

/// Simple base64 decoder (avoids external dependency).
fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let input = input.trim_end_matches('=');
    let mut output = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &b in input.as_bytes() {
        let val = TABLE.iter().position(|&c| c == b)
            .ok_or_else(|| format!("Invalid base64 character: {}", b as char))? as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Ok(output)
}

/// Events emitted during ISLA action execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IslaEvent {
    Transfer { from: String, to: String, denom: String, amount: u128 },
    TokenCreated { id: String, symbol: String, issuer: String, initial_supply: u128 },
    TokenMinted { token_id: String, to: String, amount: u128 },
    KycUpdated { address: String, level: KycLevel },
    AccountFrozen { address: String, frozen: bool },
    MarketCreated { market_id: String },
    OrderPlaced { market_id: String, side: String, price: u128, quantity: u128 },
    OrderCancelled { market_id: String, order_id: u64 },
    OfferingCreated { offering_id: String },
    OfferingParticipation { offering_id: String, tokens: u128, payment: u128 },
    OfferingFinalized { offering_id: String, status: String },
    VestedClaimed { offering_id: String },
    AssetRegistered { asset_id: String },
    RwaIssued { asset_id: String, investor: String, amount: u128 },
    RwaTransferred { asset_id: String, to: String, amount: u128 },
    YieldDistributed { asset_id: String },
    RwaRedeemed { asset_id: String, amount: u128, value: u128 },
    NavUpdated { asset_id: String, nav: u128 },
    LaunchPoolCreated { pool_id: String },
    PoolBuy { pool_id: String, tokens: u128, payment: u128, price: u128 },
    WalletCreated { address: String, name: String },
    StablecoinMinted { collateral_denom: String, collateral_amount: u128, iusd_minted: u128 },
    StablecoinRedeemed { iusd_amount: u128, collateral_denom: String, collateral_returned: u128 },
    ReportRequested { report_type: String, period_start: i64, period_end: i64 },
    // New events
    DidCreated { did_id: String, controller: String },
    DidUpdated { did_id: String },
    DidDeactivated { did_id: String },
    BiometricAttested { subject: String, method: String, confidence: f64, attestor: String },
    BiometricRevoked { subject: String, method: String },
    CredentialIssued { credential_id: String, subject: String, credential_type: String },
    CredentialRevoked { credential_id: String },
    SanctionsListUpdated { added: u64, removed: u64, source_hash: String },
    OracleRegistered { oracle_id: String, operator: String },
    OracleUpdateApplied { oracle_id: String, update_type: String },
    InsuranceClaimFiled { claim_id: String, amount: u128 },
    InsuranceClaimResolved { claim_id: String, approved: bool },
    SessionLocked { address: String, anomaly_count: u32 },
    BehavioralAnomaly { address: String, consistency_score: f64, anomaly_count: u32 },
    ReauthRequired { address: String, reason: String },
    FeeCollected { from: String, amount: u128, denom: String },
    // Governance events
    ProposalCreated { proposal_id: String, title: String, outcomes: Vec<String> },
    GovernanceStaked { proposal_id: String, voter: String, outcome: String, amount: u128 },
    ProposalResolved { proposal_id: String, winning_outcome: Option<String>, total_staked: u128 },
    GovernanceStakeClaimed { proposal_id: String, voter: String, payout: u128 },
    // Quantum events
    PqcKeyRegistered { address: String, algorithm: String },
    // Marketplace events
    AppRegistered { app_id: String, developer: String, category: String },
    AppPublished { app_id: String },
    AppReviewed { app_id: String, reviewer: String, rating: u8 },
    AppInstalled { app_id: String, user: String },
    // CosmWasm events
    CodeStored { code_id: u64, code_hash: String, uploader: String },
    ContractInstantiated { contract: String, code_id: u64, label: String },
    ContractExecuted { contract: String, gas_used: u64 },
    ContractEvent { contract: String, event_type: String },
    ContractQueried { contract: String },
    // Financial primitives events
    EscrowCreated { escrow_id: String, amount: u128, denom: String },
    EscrowReleased { escrow_id: String },
    EscrowRefunded { escrow_id: String },
    EscrowDisputed { escrow_id: String },
    RecurringCreated { payment_id: String },
    RecurringCancelled { payment_id: String },
    RecurringExecuted { payment_id: String, amount: u128 },
    TimelockCreated { timelock_id: String, unlock_at: i64 },
    TimelockExecuted { timelock_id: String },
    TimelockCancelled { timelock_id: String },
    MultisigCreated { proposal_id: String, threshold: u32 },
    MultisigApproved { proposal_id: String, approver: String, count: u32 },
    MultisigExecuted { proposal_id: String },
    InvoiceCreated { invoice_id: String, amount: u128 },
    InvoicePaid { invoice_id: String, amount: u128 },
    InvoiceCancelled { invoice_id: String },
    ValidatorRegistered { address: String, moniker: String },
    Delegated { delegator: String, validator: String, amount: u128 },
    Undelegated { delegator: String, validator: String, amount: u128 },
    RewardsClaimed { delegator: String, amount: u128 },
    PriceObserved { base: String, quote: String },
    PoolCreated { pool_id: String, lp_supply: u128 },
    LiquidityAdded { pool_id: String, lp_minted: u128 },
    LiquidityRemoved { pool_id: String, amount_a: u128, amount_b: u128 },
    TokensSwapped { pool_id: String, input: u128, output: u128 },
    NftCollectionCreated { collection_id: String, soul_bound: bool },
    NftMinted { collection_id: String, token_id: String, recipient: String },
    NftTransferred { collection_id: String, token_id: String, to: String },
    WebhookCreated { webhook_id: String },
    WebhookDeleted { webhook_id: String },
    SwapInitiated { swap_id: String, hash_lock: String },
    SwapClaimed { swap_id: String },
    SwapRefunded { swap_id: String },
    // Commit-reveal
    OrderCommitted { market_id: String, commitment_hash: String },
    OrderRevealed { commitment_hash: String, side: String, price: u128 },
    // Margin
    MarginAccountOpened { owner: String, collateral: u128 },
    MarginPositionOpened { market_id: String, side: String, size: u128 },
    MarginPositionClosed { market_id: String },
    MarginLiquidated { target: String, seized: u128, liquidator_bonus: u128 },
    // API keys
    ApiKeyCreated { key_id: String, owner: String },
    ApiKeyRevoked { key_id: String },
    // Users
    UserRegistered { address: String, username: String },
    SessionCreated { session_id: String, address: String },
    SessionEnded { address: String },
    // RBAC
    OrganizationCreated { org_id: String, admin: String },
    RoleAssigned { target: String, organization: String, role: String },
    RoleRevoked { target: String, organization: String, role: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_stateless_valid() {
        let action = IslaAction::Send {
            from: "alice".into(), to: "bob".into(), denom: "uusdc".into(), amount: 1000,
        };
        assert!(action.check_stateless().is_ok());
    }

    #[test]
    fn send_zero_amount_rejected() {
        let action = IslaAction::Send {
            from: "alice".into(), to: "bob".into(), denom: "uusdc".into(), amount: 0,
        };
        assert!(action.check_stateless().is_err());
    }

    #[test]
    fn send_self_transfer_rejected() {
        let action = IslaAction::Send {
            from: "alice".into(), to: "alice".into(), denom: "uusdc".into(), amount: 100,
        };
        assert!(action.check_stateless().is_err());
    }

    #[test]
    fn send_empty_fields_rejected() {
        assert!(IslaAction::Send { from: "".into(), to: "bob".into(), denom: "x".into(), amount: 1 }
            .check_stateless().is_err());
        assert!(IslaAction::Send { from: "a".into(), to: "".into(), denom: "x".into(), amount: 1 }
            .check_stateless().is_err());
        assert!(IslaAction::Send { from: "a".into(), to: "b".into(), denom: "".into(), amount: 1 }
            .check_stateless().is_err());
    }

    #[test]
    fn create_token_valid() {
        let action = IslaAction::CreateToken {
            id: "mytoken".into(), name: "My Token".into(), symbol: "MTK".into(),
            decimals: 6, initial_supply: 1_000_000, max_supply: 10_000_000,
            issuer: "gov".into(),
        };
        assert!(action.check_stateless().is_ok());
    }

    #[test]
    fn create_token_supply_exceeds_max_rejected() {
        let action = IslaAction::CreateToken {
            id: "x".into(), name: "X".into(), symbol: "X".into(),
            decimals: 6, initial_supply: 20, max_supply: 10,
            issuer: "gov".into(),
        };
        assert!(action.check_stateless().is_err());
    }

    #[test]
    fn create_token_decimals_too_high_rejected() {
        let action = IslaAction::CreateToken {
            id: "x".into(), name: "X".into(), symbol: "X".into(),
            decimals: 19, initial_supply: 0, max_supply: 0,
            issuer: "gov".into(),
        };
        assert!(action.check_stateless().is_err());
    }

    #[test]
    fn create_market_base_equals_quote_rejected() {
        let action = IslaAction::CreateMarket {
            market_id: "x/x".into(), base_denom: "uisla".into(), quote_denom: "uisla".into(),
            min_order_size: 1, tick_size: 1, lot_size: 1,
            maker_fee_bps: 10, taker_fee_bps: 25,
        };
        assert!(action.check_stateless().is_err());
    }

    #[test]
    fn place_order_invalid_side_rejected() {
        let action = IslaAction::PlaceOrder {
            market_id: "x/y".into(), side: "invalid".into(), price: 100, quantity: 50,
        };
        assert!(action.check_stateless().is_err());
    }

    #[test]
    fn create_offering_soft_gt_hard_rejected() {
        let action = IslaAction::CreateOffering {
            offering_id: "ito".into(), token_id: "x".into(), price_per_token: 100,
            payment_denom: "uusdc".into(), hard_cap: 100, soft_cap: 200,
            start_time: 1000, end_time: 2000,
            vesting_cliff_secs: 0, vesting_duration_secs: 0, tge_unlock_pct: 100,
        };
        assert!(action.check_stateless().is_err());
    }

    #[test]
    fn create_wallet_threshold_gt_signers_rejected() {
        let action = IslaAction::CreateWallet {
            address: "w".into(), name: "W".into(), organization: "O".into(),
            threshold: 5, signers: vec!["a".into(), "b".into()],
        };
        assert!(action.check_stateless().is_err());
    }

    #[test]
    fn mint_stablecoin_valid() {
        let action = IslaAction::MintStablecoin {
            collateral_denom: "uusdc".into(), collateral_amount: 1_000_000,
        };
        assert!(action.check_stateless().is_ok());
    }

    #[test]
    fn generate_report_invalid_period_rejected() {
        let action = IslaAction::GenerateReport {
            report_type: "mica".into(), period_start: 2000, period_end: 1000,
        };
        assert!(action.check_stateless().is_err());
    }

    #[test]
    fn event_serialization() {
        let event = IslaEvent::Transfer {
            from: "alice".into(), to: "bob".into(), denom: "uusdc".into(), amount: 1000,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("transfer"));
        assert!(json.contains("alice"));
    }
}
