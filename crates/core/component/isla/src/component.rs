//! ISLA Component — implements Penumbra's Component trait.
//!
//! This is the real integration point where ISLA's application logic
//! meets Penumbra's blockchain infrastructure.

use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use cnidarium::{StateRead, StateWrite};
use cnidarium_component::Component;
use tendermint::abci;
use tracing::instrument;

use crate::genesis::{IslaGenesis, GenesisMarket};
use crate::state_key;
use crate::types::*;

// ═══════════════════════════════════════════════════════════════
// State Read Extension
// ═══════════════════════════════════════════════════════════════

/// Read access to ISLA state stored in cnidarium's JMT.
#[async_trait]
pub trait StateReadExt: StateRead {
    /// Get an account balance.
    async fn isla_balance(&self, address: &str, denom: &str) -> Result<u128> {
        let key = state_key::balance(address, denom);
        let raw = self.get_raw(&key).await?;
        match raw {
            Some(bytes) => {
                let stored: StoredBalance = serde_json::from_slice(&bytes)?;
                Ok(stored.amount)
            }
            None => Ok(0),
        }
    }

    /// Get KYC level for an address.
    async fn isla_kyc_level(&self, address: &str) -> Result<KycLevel> {
        let key = state_key::kyc_level(address);
        let raw = self.get_raw(&key).await?;
        match raw {
            Some(bytes) => {
                let stored: StoredKyc = serde_json::from_slice(&bytes)?;
                Ok(stored.level)
            }
            None => Ok(KycLevel::None),
        }
    }

    /// Get nonce for an address.
    async fn isla_nonce(&self, address: &str) -> Result<u64> {
        let key = state_key::nonce(address);
        let raw = self.get_raw(&key).await?;
        match raw {
            Some(bytes) => {
                let stored: StoredNonce = serde_json::from_slice(&bytes)?;
                Ok(stored.value)
            }
            None => Ok(0),
        }
    }

    /// Check if an account is frozen.
    async fn isla_is_frozen(&self, address: &str) -> Result<bool> {
        let key = state_key::frozen(address);
        let raw = self.get_raw(&key).await?;
        match raw {
            Some(bytes) => {
                let stored: StoredFrozen = serde_json::from_slice(&bytes)?;
                Ok(stored.frozen)
            }
            None => Ok(false),
        }
    }

    /// Get a token class by ID.
    async fn isla_token_class(&self, id: &str) -> Result<Option<StoredTokenClass>> {
        let key = state_key::token_class(id);
        let raw = self.get_raw(&key).await?;
        match raw {
            Some(bytes) => {
                let stored: StoredTokenClass = serde_json::from_slice(&bytes)?;
                Ok(Some(stored))
            }
            None => Ok(None),
        }
    }

    /// Get ISLA chain parameters.
    async fn isla_params(&self) -> Result<IslaParams> {
        let raw = self.get_raw(state_key::params()).await?;
        match raw {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(IslaParams::default()),
        }
    }
}

// Blanket implementation: any type that implements StateRead gets StateReadExt.
impl<T: StateRead + ?Sized> StateReadExt for T {}

// ═══════════════════════════════════════════════════════════════
// State Write Extension
// ═══════════════════════════════════════════════════════════════

/// Write access to ISLA state stored in cnidarium's JMT.
#[async_trait]
pub trait StateWriteExt: StateWrite {
    /// Set an account balance.
    fn put_isla_balance(&mut self, address: &str, denom: &str, amount: u128) {
        let key = state_key::balance(address, denom);
        let stored = StoredBalance { amount };
        let bytes = serde_json::to_vec(&stored).expect("serialization cannot fail");
        self.put_raw(key, bytes);
    }

    /// Set KYC level for an address.
    fn put_isla_kyc_level(&mut self, address: &str, level: KycLevel) {
        let key = state_key::kyc_level(address);
        let stored = StoredKyc { level };
        let bytes = serde_json::to_vec(&stored).expect("serialization cannot fail");
        self.put_raw(key, bytes);
    }

    /// Set nonce for an address.
    fn put_isla_nonce(&mut self, address: &str, value: u64) {
        let key = state_key::nonce(address);
        let stored = StoredNonce { value };
        let bytes = serde_json::to_vec(&stored).expect("serialization cannot fail");
        self.put_raw(key, bytes);
    }

    /// Set frozen flag for an address.
    fn put_isla_frozen(&mut self, address: &str, frozen: bool) {
        let key = state_key::frozen(address);
        let stored = StoredFrozen { frozen };
        let bytes = serde_json::to_vec(&stored).expect("serialization cannot fail");
        self.put_raw(key, bytes);
    }

    /// Store a token class.
    fn put_isla_token_class(&mut self, class: &StoredTokenClass) {
        let key = state_key::token_class(&class.id);
        let bytes = serde_json::to_vec(class).expect("serialization cannot fail");
        self.put_raw(key, bytes);
    }

    /// Store ISLA chain parameters.
    fn put_isla_params(&mut self, params: &IslaParams) {
        let bytes = serde_json::to_vec(params).expect("serialization cannot fail");
        self.put_raw(state_key::params().to_string(), bytes);
    }

    /// Credit tokens to an address (reads current balance, adds amount).
    async fn isla_credit(&mut self, address: &str, denom: &str, amount: u128) -> Result<()>
    where
        Self: StateRead,
    {
        let current = self.isla_balance(address, denom).await?;
        self.put_isla_balance(address, denom, current + amount);
        Ok(())
    }

    /// Debit tokens from an address. Returns error if insufficient.
    async fn isla_debit(&mut self, address: &str, denom: &str, amount: u128) -> Result<()>
    where
        Self: StateRead,
    {
        let current = self.isla_balance(address, denom).await?;
        if current < amount {
            anyhow::bail!(
                "Insufficient {}: {} has {}, needs {}",
                denom, address, current, amount
            );
        }
        self.put_isla_balance(address, denom, current - amount);
        Ok(())
    }

    /// Transfer tokens between addresses.
    async fn isla_transfer(
        &mut self,
        from: &str,
        to: &str,
        denom: &str,
        amount: u128,
    ) -> Result<()>
    where
        Self: StateRead,
    {
        // Check frozen
        if self.isla_is_frozen(from).await? {
            anyhow::bail!("Sender {} is frozen", from);
        }
        if self.isla_is_frozen(to).await? {
            anyhow::bail!("Receiver {} is frozen", to);
        }

        self.isla_debit(from, denom, amount).await?;
        self.isla_credit(to, denom, amount).await?;
        Ok(())
    }

    /// Mint tokens (increase supply and credit to recipient).
    async fn isla_mint_token(
        &mut self,
        token_id: &str,
        to: &str,
        amount: u128,
        caller: &str,
    ) -> Result<()>
    where
        Self: StateRead,
    {
        let class = self.isla_token_class(token_id).await?
            .ok_or_else(|| anyhow::anyhow!("Token {} not found", token_id))?;

        if !class.mintable {
            anyhow::bail!("Token {} is not mintable", token_id);
        }
        if caller != class.issuer {
            anyhow::bail!("Only issuer {} can mint, not {}", class.issuer, caller);
        }
        let new_supply = class.total_supply + amount;
        if class.max_supply > 0 && new_supply > class.max_supply {
            anyhow::bail!(
                "Would exceed max supply: {} + {} > {}",
                class.total_supply, amount, class.max_supply
            );
        }

        // Update supply
        let mut updated = class;
        updated.total_supply = new_supply;
        self.put_isla_token_class(&updated);

        // Credit to recipient
        self.isla_credit(to, token_id, amount).await?;

        Ok(())
    }
}

// Blanket implementation.
impl<T: StateWrite + ?Sized> StateWriteExt for T {}

// ═══════════════════════════════════════════════════════════════
// Component Implementation
// ═══════════════════════════════════════════════════════════════

/// The ISLA component — manages all ISLA financial operations.
pub struct IslaComponent {}

#[async_trait]
impl Component for IslaComponent {
    type AppState = IslaGenesis;

    #[instrument(name = "isla", skip(state, app_state))]
    async fn init_chain<S: StateWrite>(mut state: S, app_state: Option<&Self::AppState>) {
        // FIPS 140-3: Run cryptographic self-tests before any operations
        if let Err(e) = crate::crypto_self_test::run_self_tests() {
            tracing::error!("FIPS 140-3 SELF-TEST FAILURE: {}. Module in error state.", e);
            panic!("FIPS 140-3 self-test failure — chain cannot start: {}", e);
        }

        // Use provided genesis or default
        let default_genesis = IslaGenesis::default();
        let genesis = app_state.unwrap_or(&default_genesis);

        tracing::info!(
            "ISLA Financial Cloud: initializing chain — {} tokens, {} accounts, {} markets",
            genesis.token_classes.len(),
            genesis.allocations.len(),
            genesis.markets.len(),
        );

        // Store chain parameters
        state.put_isla_params(&genesis.params);

        // Register token classes
        for class in &genesis.token_classes {
            tracing::info!("  Token: {} ({}) supply={}", class.name, class.symbol, class.total_supply);
            state.put_isla_token_class(&StoredTokenClass {
                id: class.id.clone(),
                name: class.name.clone(),
                symbol: class.symbol.clone(),
                decimals: class.decimals,
                total_supply: class.total_supply,
                max_supply: class.max_supply,
                issuer: class.issuer.clone(),
                mintable: class.mintable,
                burnable: class.burnable,
                pausable: true,
                paused: false,
            });
        }

        // Fund accounts
        for alloc in &genesis.allocations {
            tracing::info!("  Account: {} (KYC={:?})", alloc.address, alloc.kyc_level);
            state.put_isla_kyc_level(&alloc.address, alloc.kyc_level);
            for (denom, amount) in &alloc.balances {
                tracing::info!("    {} {}", amount, denom);
                state.put_isla_balance(&alloc.address, denom, *amount);
            }
        }

        // Create exchange markets
        for market in &genesis.markets {
            tracing::info!("  Market: {} ({}/{})", market.id, market.base_denom, market.quote_denom);
            let stored = StoredMarket {
                id: market.id.clone(),
                base_denom: market.base_denom.clone(),
                quote_denom: market.quote_denom.clone(),
                min_order_size: market.min_order_size,
                tick_size: market.tick_size,
                lot_size: market.lot_size,
                maker_fee_bps: market.maker_fee_bps,
                taker_fee_bps: market.taker_fee_bps,
                active: true,
                total_trades: 0,
                total_volume: 0,
            };
            let key = state_key::market(&market.id);
            let bytes = serde_json::to_vec(&stored).expect("market serialization");
            state.put_raw(key, bytes);
        }

        // Initialize insurance pool
        let insurance_pool = crate::types::StoredInsurancePool {
            balance: 0,
            total_claims_paid: 0,
            total_claims_filed: 0,
            total_claims_approved: 0,
            contribution_rate_bps: genesis.insurance_contribution_bps,
        };
        state.put_raw(
            crate::state_key::insurance_pool().to_string(),
            serde_json::to_vec(&insurance_pool).expect("insurance pool serialization"),
        );

        // Initialize staking pool
        let staking_pool = crate::types::StoredStakingPool {
            total_staked: 0,
            total_validators: 0,
            reward_rate_per_block: genesis.staking_reward_per_block,
            last_distribution_height: 0,
        };
        state.put_raw(
            crate::state_key::staking_pool().to_string(),
            serde_json::to_vec(&staking_pool).expect("staking pool serialization"),
        );

        // Initialize marketplace stats
        let marketplace_stats = crate::types::StoredMarketplaceStats::default();
        state.put_raw(
            crate::state_key::marketplace_stats().to_string(),
            serde_json::to_vec(&marketplace_stats).expect("marketplace stats serialization"),
        );

        // Initialize fee pool
        let fee_pool = crate::types::StoredFeePool::default();
        state.put_raw(
            crate::state_key::fee_pool(&genesis.params.fee_denom).to_string(),
            serde_json::to_vec(&fee_pool).expect("fee pool serialization"),
        );

        // Initialize SDN metadata
        let sdn_meta = crate::types::StoredSdnMetadata::default();
        state.put_raw(
            crate::state_key::sdn_metadata().to_string(),
            serde_json::to_vec(&sdn_meta).expect("sdn metadata serialization"),
        );

        // Store chain version (for upgrade detection)
        state.put_raw(
            "isla/chain_version".to_string(),
            serde_json::to_vec(&genesis.chain_version).expect("version serialization"),
        );

        tracing::info!(
            insurance_bps = genesis.insurance_contribution_bps,
            staking_reward = genesis.staking_reward_per_block,
            chain_version = genesis.chain_version,
            "ISLA Financial Cloud: genesis initialization complete"
        );
    }

    #[instrument(name = "isla", skip(state, begin_block))]
    async fn begin_block<S: StateWrite + 'static>(
        state: &mut Arc<S>,
        begin_block: &abci::request::BeginBlock,
    ) {
        let height = begin_block.header.height.value();
        let state_ref = Arc::get_mut(state).expect("unique ref in begin_block");

        // Store current block height and timestamp for use in actions
        let height_bytes = serde_json::to_vec(&height).expect("u64 serialization");
        state_ref.put_raw("isla/block/current_height".to_string(), height_bytes);

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        state_ref.put_raw(
            "isla/block/current_timestamp".to_string(),
            serde_json::to_vec(&timestamp).expect("timestamp serialization"),
        );

        // Chain upgrade detection
        const CURRENT_VERSION: u32 = 1;
        if let Ok(Some(version_bytes)) = state_ref.get_raw("isla/chain_version").await {
            if let Ok(stored_version) = serde_json::from_slice::<u32>(&version_bytes) {
                if stored_version < CURRENT_VERSION {
                    tracing::info!(
                        from = stored_version, to = CURRENT_VERSION,
                        "ISLA chain upgrade detected — running migrations"
                    );
                    // Run version-specific migrations here
                    state_ref.put_raw(
                        "isla/chain_version".to_string(),
                        serde_json::to_vec(&CURRENT_VERSION).expect("version"),
                    );
                }
            }
        }
    }

    #[instrument(name = "isla", skip(state, end_block))]
    async fn end_block<S: StateWrite + 'static>(
        state: &mut Arc<S>,
        end_block: &abci::request::EndBlock,
    ) {
        let height = end_block.height as u64;
        let state_ref = Arc::get_mut(state).expect("unique ref in end_block");

        // Run order matching sweep for all active markets
        let market_ids_key = "isla/exchange/market_ids";
        let market_ids: Vec<String> = match state_ref.get_raw(market_ids_key).await {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes).unwrap_or_default(),
            _ => Vec::new(),
        };

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        for market_id in &market_ids {
            match crate::exchange::match_orders_sweep(state_ref, market_id, height, timestamp).await {
                Ok(trades) => {
                    if !trades.is_empty() {
                        tracing::info!(
                            height = height,
                            market = %market_id,
                            trades = trades.len(),
                            "ISLA exchange: matched orders"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(height = height, market = %market_id, error = %e, "ISLA exchange: matching error");
                }
            }
        }
    }

    #[instrument(name = "isla", skip(_state))]
    async fn end_epoch<S: StateWrite + 'static>(_state: &mut Arc<S>) -> Result<()> {
        Ok(())
    }
}
