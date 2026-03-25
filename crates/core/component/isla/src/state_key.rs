//! State key definitions for ISLA's cnidarium substore.
//!
//! All keys are prefixed with "isla/" to avoid collisions with
//! other Penumbra components.

/// Account balance: isla/balance/{address}/{denom}
pub fn balance(address: &str, denom: &str) -> String {
    format!("isla/balance/{}/{}", address, denom)
}

/// Account KYC level: isla/kyc/{address}
pub fn kyc_level(address: &str) -> String {
    format!("isla/kyc/{}", address)
}

/// Account nonce: isla/nonce/{address}
pub fn nonce(address: &str) -> String {
    format!("isla/nonce/{}", address)
}

/// Account frozen flag: isla/frozen/{address}
pub fn frozen(address: &str) -> String {
    format!("isla/frozen/{}", address)
}

/// Token class metadata: isla/token/{id}
pub fn token_class(id: &str) -> String {
    format!("isla/token/{}", id)
}

/// Exchange market: isla/market/{id}
pub fn market(id: &str) -> String {
    format!("isla/market/{}", id)
}

/// Exchange order: isla/order/{id}
pub fn order(id: u64) -> String {
    format!("isla/order/{}", id)
}

/// ITO/ICO offering: isla/offering/{id}
pub fn offering(id: &str) -> String {
    format!("isla/offering/{}", id)
}

/// RWA asset: isla/rwa/{id}
pub fn rwa_asset(id: &str) -> String {
    format!("isla/rwa/{}", id)
}

/// vAMM launch pool: isla/vamm/{id}
pub fn vamm_pool(id: &str) -> String {
    format!("isla/vamm/{}", id)
}

/// Chain parameters
pub fn params() -> &'static str {
    "isla/params"
}

/// Block transaction count (for end_block summary)
pub fn block_tx_count() -> &'static str {
    "isla/block/tx_count"
}

/// Block gas used
pub fn block_gas_used() -> &'static str {
    "isla/block/gas_used"
}

/// Block fees collected
pub fn block_fees() -> &'static str {
    "isla/block/fees"
}

// ── DID / Identity ──

/// DID document: isla/did/{address}
pub fn did_document(address: &str) -> String {
    format!("isla/did/{}", address)
}

/// Biometric attestation: isla/bio/{address}/{method}
pub fn biometric_attestation(address: &str, method: &str) -> String {
    format!("isla/bio/{}/{}", address, method)
}

/// Biometric attestation index: isla/bio_index/{address}
pub fn biometric_index(address: &str) -> String {
    format!("isla/bio_index/{}", address)
}

/// Verifiable credential: isla/vc/{credential_id}
pub fn verifiable_credential(credential_id: &str) -> String {
    format!("isla/vc/{}", credential_id)
}

// ── Sanctions ──

/// OFAC SDN entry: isla/sdn/{name_hash}
pub fn sdn_entry(name_hash: &str) -> String {
    format!("isla/sdn/{}", name_hash)
}

/// SDN list metadata (last update time, entry count)
pub fn sdn_metadata() -> &'static str {
    "isla/sdn/metadata"
}

// ── Fee Collection ──

/// Fee pool balance: isla/fee_pool/{denom}
pub fn fee_pool(denom: &str) -> String {
    format!("isla/fee_pool/{}", denom)
}

/// Accumulated fees this epoch
pub fn epoch_fees() -> &'static str {
    "isla/epoch_fees"
}

// ── Alias AGI Oracle ──

/// Oracle state: isla/oracle/{oracle_id}
pub fn oracle(oracle_id: &str) -> String {
    format!("isla/oracle/{}", oracle_id)
}

/// Oracle update log: isla/oracle_log/{height}
pub fn oracle_log(height: u64) -> String {
    format!("isla/oracle_log/{}", height)
}

// ── Insurance Pool ──

/// Insurance pool balance
pub fn insurance_pool() -> &'static str {
    "isla/insurance/pool"
}

/// Insurance claim: isla/insurance/claim/{claim_id}
pub fn insurance_claim(claim_id: &str) -> String {
    format!("isla/insurance/claim/{}", claim_id)
}

// ── Continuous Auth ──

/// Session auth state: isla/session/{address}
pub fn session_auth(address: &str) -> String {
    format!("isla/session/{}", address)
}

// ── Futarchy Governance ──

/// Governance proposal: isla/gov/proposal/{id}
pub fn governance_proposal(id: &str) -> String {
    format!("isla/gov/proposal/{}", id)
}

/// Prediction market for a proposal: isla/gov/market/{proposal_id}/{outcome}
pub fn governance_market(proposal_id: &str, outcome: &str) -> String {
    format!("isla/gov/market/{}/{}", proposal_id, outcome)
}

/// Governance stake: isla/gov/stake/{proposal_id}/{voter}
pub fn governance_stake(proposal_id: &str, voter: &str) -> String {
    format!("isla/gov/stake/{}/{}", proposal_id, voter)
}

/// Next proposal ID counter
pub fn governance_next_id() -> &'static str {
    "isla/gov/next_id"
}

// ── Developer Marketplace ──

/// Registered app/module: isla/marketplace/app/{app_id}
pub fn marketplace_app(app_id: &str) -> String {
    format!("isla/marketplace/app/{}", app_id)
}

/// App review: isla/marketplace/review/{app_id}/{reviewer}
pub fn marketplace_review(app_id: &str, reviewer: &str) -> String {
    format!("isla/marketplace/review/{}/{}", app_id, reviewer)
}

/// Marketplace stats
pub fn marketplace_stats() -> &'static str {
    "isla/marketplace/stats"
}

// ── Quantum-Resistant ──

/// Quantum-safe public key: isla/pqc/{address}
pub fn pqc_key(address: &str) -> String {
    format!("isla/pqc/{}", address)
}

// ── Commodities ──

/// Commodity: isla/commodity/{id}
pub fn commodity(id: &str) -> String {
    format!("isla/commodity/{}", id)
}

/// Commodity future: isla/future/{id}
pub fn commodity_future(id: &str) -> String {
    format!("isla/future/{}", id)
}

/// Commodity price: isla/commodity_price/{commodity_id}
pub fn commodity_price(commodity_id: &str) -> String {
    format!("isla/commodity_price/{}", commodity_id)
}

/// Commodity index: isla/commodity_index/{id}
pub fn commodity_index(id: &str) -> String {
    format!("isla/commodity_index/{}", id)
}

// ── Islamic Finance ──

/// Sukuk: isla/sukuk/{id}
pub fn sukuk(id: &str) -> String { format!("isla/sukuk/{}", id) }
/// Mudarabah: isla/mudarabah/{id}
pub fn mudarabah(id: &str) -> String { format!("isla/mudarabah/{}", id) }
/// Murabaha: isla/murabaha/{id}
pub fn murabaha(id: &str) -> String { format!("isla/murabaha/{}", id) }
/// Ijara: isla/ijara/{id}
pub fn ijara(id: &str) -> String { format!("isla/ijara/{}", id) }
/// Takaful pool: isla/takaful/{id}
pub fn takaful(id: &str) -> String { format!("isla/takaful/{}", id) }
/// Zakat record: isla/zakat/{address}
pub fn zakat(address: &str) -> String { format!("isla/zakat/{}", address) }
/// Islamic offering: isla/islamic_offering/{id}
pub fn islamic_offering(id: &str) -> String { format!("isla/islamic_offering/{}", id) }
/// Sharia screening: isla/sharia/{asset_id}
pub fn sharia_screening(asset_id: &str) -> String { format!("isla/sharia/{}", asset_id) }

// ── Escrow ──

/// Escrow: isla/escrow/{id}
pub fn escrow(id: &str) -> String {
    format!("isla/escrow/{}", id)
}

/// Next escrow ID counter
pub fn escrow_next_id() -> &'static str {
    "isla/escrow/next_id"
}

// ── Recurring Payments ──

/// Recurring payment schedule: isla/recurring/{id}
pub fn recurring_payment(id: &str) -> String {
    format!("isla/recurring/{}", id)
}

/// Next recurring ID
pub fn recurring_next_id() -> &'static str {
    "isla/recurring/next_id"
}

// ── Time-Lock ──

/// Time-locked transaction: isla/timelock/{id}
pub fn timelock(id: &str) -> String {
    format!("isla/timelock/{}", id)
}

// ── Multisig ──

/// Multisig proposal: isla/multisig/{id}
pub fn multisig_proposal(id: &str) -> String {
    format!("isla/multisig/{}", id)
}

// ── Invoice ──

/// Invoice: isla/invoice/{id}
pub fn invoice(id: &str) -> String {
    format!("isla/invoice/{}", id)
}

// ── Staking ──

/// Validator: isla/validator/{address}
pub fn validator(address: &str) -> String {
    format!("isla/validator/{}", address)
}

/// Delegation: isla/delegation/{delegator}/{validator}
pub fn delegation(delegator: &str, validator: &str) -> String {
    format!("isla/delegation/{}/{}", delegator, validator)
}

/// Staking pool stats
pub fn staking_pool() -> &'static str {
    "isla/staking/pool"
}

// ── TWAP Oracle ──

/// TWAP price: isla/twap/{base}/{quote}
pub fn twap_price(base: &str, quote: &str) -> String {
    format!("isla/twap/{}/{}", base, quote)
}

// ── Liquidity Pools ──

/// LP pool: isla/lp/{pool_id}
pub fn liquidity_pool(pool_id: &str) -> String {
    format!("isla/lp/{}", pool_id)
}

/// LP position: isla/lp_pos/{pool_id}/{provider}
pub fn lp_position(pool_id: &str, provider: &str) -> String {
    format!("isla/lp_pos/{}/{}", pool_id, provider)
}

// ── NFT / Soul-Bound Tokens ──

/// NFT collection: isla/nft/collection/{id}
pub fn nft_collection(id: &str) -> String {
    format!("isla/nft/collection/{}", id)
}

/// NFT token: isla/nft/token/{collection_id}/{token_id}
pub fn nft_token(collection_id: &str, token_id: &str) -> String {
    format!("isla/nft/token/{}/{}", collection_id, token_id)
}

// ── Webhook / Event Subscriptions ──

/// Webhook subscription: isla/webhook/{id}
pub fn webhook(id: &str) -> String {
    format!("isla/webhook/{}", id)
}

// ── Atomic Swap ──

/// Atomic swap: isla/swap/{id}
pub fn atomic_swap(id: &str) -> String {
    format!("isla/swap/{}", id)
}

// ── Commit-Reveal ──

/// Committed order: isla/commit/{hash}
pub fn committed_order(hash: &str) -> String {
    format!("isla/commit/{}", hash)
}

// ── User Accounts ──

/// User account: isla/user/{address}
pub fn user_account(address: &str) -> String {
    format!("isla/user/{}", address)
}

/// Session: isla/session_data/{session_id}
pub fn session_data(session_id: &str) -> String {
    format!("isla/session_data/{}", session_id)
}

// ── Organizations ──

/// Organization: isla/org/{id}
pub fn organization(id: &str) -> String {
    format!("isla/org/{}", id)
}

/// Role: isla/role/{address}/{org}
pub fn role(address: &str, org: &str) -> String {
    format!("isla/role/{}/{}", address, org)
}

// ── Margin Accounts ──

/// Margin account: isla/margin/{address}
pub fn margin_account(address: &str) -> String {
    format!("isla/margin/{}", address)
}

// ── API Keys ──

/// API key by owner index: isla/api_keys/{owner}
pub fn api_key_index(owner: &str) -> String {
    format!("isla/api_keys/{}", owner)
}
