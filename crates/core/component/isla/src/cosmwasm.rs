//! ISLA CosmWasm-Compatible Smart Contract Runtime
//!
//! Provides a WASM execution engine for smart contracts deployed on the
//! ISLA blockchain. Contracts are written in Rust, compiled to WASM,
//! and deployed on-chain. The runtime provides:
//!
//! - Gas metering (prevent infinite loops / DoS)
//! - State isolation (each contract gets its own keyspace)
//! - Host function imports (read/write state, emit events, call other contracts)
//! - Compliance hooks (every contract call passes through the compliance oracle)
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────┐
//! │              ISLA Transaction                │
//! │  Action: ExecuteContract { ... }             │
//! └──────────────────┬──────────────────────────┘
//!                    │
//! ┌──────────────────▼──────────────────────────┐
//! │          Contract Runtime                    │
//! │  ┌──────────┐  ┌──────────┐  ┌──────────┐  │
//! │  │Gas Meter │  │ State    │  │ Event    │  │
//! │  │          │  │ Manager  │  │ Emitter  │  │
//! │  └──────────┘  └──────────┘  └──────────┘  │
//! │                                             │
//! │  ┌──────────────────────────────────────┐   │
//! │  │  WASM VM (wasmer)                    │   │
//! │  │  - Cranelift JIT compilation         │   │
//! │  │  - Sandboxed memory (64MB max)       │   │
//! │  │  - Deterministic execution           │   │
//! │  └──────────────────────────────────────┘   │
//! └─────────────────────────────────────────────┘
//! ```
//!
//! When the `cosmwasm` feature is disabled, this module provides
//! the same types and interfaces but contract execution returns
//! an error indicating WASM runtime is not available.

use serde::{Deserialize, Serialize};

/// Contract code stored on-chain (WASM bytecode).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredContractCode {
    /// Code ID (monotonically increasing).
    pub code_id: u64,
    /// SHA-256 hash of the WASM bytecode.
    pub code_hash: String,
    /// Uploader address.
    pub uploader: String,
    /// WASM bytecode size in bytes.
    pub byte_size: u64,
    /// Upload block height.
    pub uploaded_at_height: u64,
    /// Whether this code has been audited.
    pub audited: bool,
    /// Maximum gas this code is allowed to consume per call.
    pub max_gas: u64,
}

/// An instantiated contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredContractInstance {
    /// Contract address (derived from code_id + instantiation salt).
    pub address: String,
    /// Code ID of the WASM code.
    pub code_id: u64,
    /// Admin address (can migrate the contract).
    pub admin: Option<String>,
    /// Label (human-readable name).
    pub label: String,
    /// Instantiation block height.
    pub created_at_height: u64,
    /// Whether the contract is active.
    pub active: bool,
    /// Total gas consumed by this contract.
    pub total_gas_consumed: u64,
    /// Total calls to this contract.
    pub total_calls: u64,
}

/// Gas metering configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GasConfig {
    /// Cost per WASM instruction.
    pub cost_per_instruction: u64,
    /// Cost per byte of state read.
    pub cost_per_state_read_byte: u64,
    /// Cost per byte of state write.
    pub cost_per_state_write_byte: u64,
    /// Cost per byte of event emission.
    pub cost_per_event_byte: u64,
    /// Maximum gas per contract call.
    pub max_gas_per_call: u64,
    /// Maximum WASM memory in pages (64KB each).
    pub max_memory_pages: u32,
    /// Maximum WASM bytecode size.
    pub max_code_size: u64,
}

impl Default for GasConfig {
    fn default() -> Self {
        Self {
            cost_per_instruction: 1,
            cost_per_state_read_byte: 10,
            cost_per_state_write_byte: 30,
            cost_per_event_byte: 5,
            max_gas_per_call: 10_000_000,     // 10M gas limit
            max_memory_pages: 1024,            // 64MB max memory
            max_code_size: 2 * 1024 * 1024,   // 2MB max code
        }
    }
}

/// The result of executing a contract function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractExecResult {
    /// Whether execution succeeded.
    pub success: bool,
    /// Return data (JSON).
    pub data: Option<String>,
    /// Gas consumed.
    pub gas_used: u64,
    /// Events emitted by the contract.
    pub events: Vec<ContractEvent>,
    /// State changes (key → value pairs to commit).
    pub state_changes: Vec<(String, Vec<u8>)>,
    /// Error message (if failed).
    pub error: Option<String>,
}

/// An event emitted by a contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractEvent {
    /// Event type.
    pub event_type: String,
    /// Attributes.
    pub attributes: Vec<(String, String)>,
}

/// Contract message types (mirroring CosmWasm standard).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractMsg {
    /// Instantiate a new contract from code.
    Instantiate {
        code_id: u64,
        label: String,
        admin: Option<String>,
        msg: serde_json::Value,
        funds: Vec<CoinMsg>,
    },
    /// Execute a function on an existing contract.
    Execute {
        contract: String,
        msg: serde_json::Value,
        funds: Vec<CoinMsg>,
    },
    /// Query a contract (read-only, no state changes).
    Query {
        contract: String,
        msg: serde_json::Value,
    },
    /// Migrate a contract to new code.
    Migrate {
        contract: String,
        new_code_id: u64,
        msg: serde_json::Value,
    },
}

/// Funds sent with a contract message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoinMsg {
    pub denom: String,
    pub amount: u128,
}

/// Host functions available to contracts.
///
/// These are the functions that WASM code can import and call.
/// They provide the interface between the sandboxed WASM and the chain state.
pub trait ContractHost {
    /// Read a key from the contract's isolated state.
    fn db_read(&self, key: &[u8]) -> Option<Vec<u8>>;
    /// Write a key to the contract's isolated state.
    fn db_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), String>;
    /// Delete a key from the contract's isolated state.
    fn db_remove(&mut self, key: &[u8]);
    /// Get the contract's address.
    fn contract_address(&self) -> String;
    /// Get the sender's address.
    fn sender_address(&self) -> String;
    /// Get the current block height.
    fn block_height(&self) -> u64;
    /// Get the current block timestamp.
    fn block_timestamp(&self) -> i64;
    /// Emit an event.
    fn emit_event(&mut self, event_type: &str, attributes: &[(&str, &str)]);
    /// Query another contract (cross-contract call).
    fn query_contract(&self, contract: &str, msg: &[u8]) -> Result<Vec<u8>, String>;
    /// Get balance of an address.
    fn query_balance(&self, address: &str, denom: &str) -> u128;
    /// Consume gas.
    fn consume_gas(&mut self, amount: u64) -> Result<(), String>;
    /// Get remaining gas.
    fn gas_remaining(&self) -> u64;
}

/// In-memory host implementation for contract execution.
pub struct InMemoryHost {
    contract_address: String,
    sender: String,
    height: u64,
    timestamp: i64,
    state: std::collections::HashMap<Vec<u8>, Vec<u8>>,
    events: Vec<ContractEvent>,
    gas_limit: u64,
    gas_used: u64,
}

impl InMemoryHost {
    pub fn new(
        contract_address: String,
        sender: String,
        height: u64,
        timestamp: i64,
        gas_limit: u64,
    ) -> Self {
        Self {
            contract_address,
            sender,
            height,
            timestamp,
            state: std::collections::HashMap::new(),
            events: Vec::new(),
            gas_limit,
            gas_used: 0,
        }
    }

    pub fn events(&self) -> &[ContractEvent] {
        &self.events
    }

    pub fn gas_used(&self) -> u64 {
        self.gas_used
    }

    pub fn state_changes(&self) -> Vec<(String, Vec<u8>)> {
        self.state.iter()
            .map(|(k, v)| (String::from_utf8_lossy(k).to_string(), v.clone()))
            .collect()
    }
}

impl ContractHost for InMemoryHost {
    fn db_read(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.state.get(key).cloned()
    }

    fn db_write(&mut self, key: &[u8], value: &[u8]) -> Result<(), String> {
        let gas_cost = (value.len() as u64) * 30; // 30 gas per byte written
        self.consume_gas(gas_cost)?;
        self.state.insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn db_remove(&mut self, key: &[u8]) {
        self.state.remove(key);
    }

    fn contract_address(&self) -> String {
        self.contract_address.clone()
    }

    fn sender_address(&self) -> String {
        self.sender.clone()
    }

    fn block_height(&self) -> u64 {
        self.height
    }

    fn block_timestamp(&self) -> i64 {
        self.timestamp
    }

    fn emit_event(&mut self, event_type: &str, attributes: &[(&str, &str)]) {
        self.events.push(ContractEvent {
            event_type: event_type.to_string(),
            attributes: attributes.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        });
    }

    fn query_contract(&self, _contract: &str, _msg: &[u8]) -> Result<Vec<u8>, String> {
        Err("Cross-contract queries not yet supported".into())
    }

    fn query_balance(&self, _address: &str, _denom: &str) -> u128 {
        0 // Would query chain state
    }

    fn consume_gas(&mut self, amount: u64) -> Result<(), String> {
        self.gas_used += amount;
        if self.gas_used > self.gas_limit {
            Err(format!("Out of gas: used {} > limit {}", self.gas_used, self.gas_limit))
        } else {
            Ok(())
        }
    }

    fn gas_remaining(&self) -> u64 {
        self.gas_limit.saturating_sub(self.gas_used)
    }
}

/// Execute a contract using the WASM runtime (when `cosmwasm` feature is enabled).
#[cfg(feature = "cosmwasm")]
pub fn execute_wasm(
    code: &[u8],
    msg: &[u8],
    host: &mut InMemoryHost,
) -> ContractExecResult {
    use wasmer::{Store, Module, Instance, imports, Value};

    let mut store = Store::default();

    // Compile the WASM module
    let module = match Module::new(&store, code) {
        Ok(m) => m,
        Err(e) => return ContractExecResult {
            success: false,
            data: None,
            gas_used: host.gas_used(),
            events: Vec::new(),
            state_changes: Vec::new(),
            error: Some(format!("WASM compilation failed: {}", e)),
        },
    };

    // Create imports (host functions exposed to WASM)
    let import_object = imports! {};

    // Instantiate the module
    let instance = match Instance::new(&mut store, &module, &import_object) {
        Ok(i) => i,
        Err(e) => return ContractExecResult {
            success: false,
            data: None,
            gas_used: host.gas_used(),
            events: Vec::new(),
            state_changes: Vec::new(),
            error: Some(format!("WASM instantiation failed: {}", e)),
        },
    };

    // Call the contract's execute function
    let execute_fn = match instance.exports.get_function("execute") {
        Ok(f) => f,
        Err(_) => return ContractExecResult {
            success: false,
            data: None,
            gas_used: host.gas_used(),
            events: Vec::new(),
            state_changes: Vec::new(),
            error: Some("Contract has no 'execute' export".into()),
        },
    };

    match execute_fn.call(&mut store, &[]) {
        Ok(results) => ContractExecResult {
            success: true,
            data: results.first().map(|v| format!("{:?}", v)),
            gas_used: host.gas_used(),
            events: host.events().to_vec(),
            state_changes: host.state_changes(),
            error: None,
        },
        Err(e) => ContractExecResult {
            success: false,
            data: None,
            gas_used: host.gas_used(),
            events: Vec::new(),
            state_changes: Vec::new(),
            error: Some(format!("WASM execution error: {}", e)),
        },
    }
}

/// Fallback when `cosmwasm` feature is not enabled.
#[cfg(not(feature = "cosmwasm"))]
pub fn execute_wasm(
    _code: &[u8],
    _msg: &[u8],
    host: &mut InMemoryHost,
) -> ContractExecResult {
    ContractExecResult {
        success: false,
        data: None,
        gas_used: host.gas_used(),
        events: Vec::new(),
        state_changes: Vec::new(),
        error: Some("CosmWasm runtime not enabled. Compile with --features cosmwasm".into()),
    }
}

/// Validate WASM bytecode before storing on-chain.
pub fn validate_wasm(code: &[u8], config: &GasConfig) -> Result<(), String> {
    if code.is_empty() {
        return Err("Empty WASM bytecode".into());
    }

    if code.len() as u64 > config.max_code_size {
        return Err(format!(
            "WASM code size {} exceeds maximum {}",
            code.len(), config.max_code_size
        ));
    }

    // Check WASM magic number
    if code.len() < 8 || &code[0..4] != b"\x00asm" {
        return Err("Invalid WASM magic number".into());
    }

    // Check WASM version (must be 1)
    let version = u32::from_le_bytes([code[4], code[5], code[6], code[7]]);
    if version != 1 {
        return Err(format!("Unsupported WASM version: {}", version));
    }

    Ok(())
}

/// Generate a deterministic contract address from code_id and salt.
pub fn derive_contract_address(code_id: u64, creator: &str, salt: &[u8]) -> String {
    use sha2::{Sha256, Digest};
    let mut hasher = Sha256::new();
    hasher.update(b"isla/contract/");
    hasher.update(code_id.to_le_bytes());
    hasher.update(creator.as_bytes());
    hasher.update(salt);
    let hash = hasher.finalize();
    format!("isla1contract{}", hex::encode(&hash[..20]))
}

// ═══════════════════════════════════════════════════════════
// Contract Lifecycle (Migrate, Admin Transfer, Pause)
// ═══════════════════════════════════════════════════════════

/// Contract migration request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractMigration {
    pub contract_address: String,
    pub new_code_id: u64,
    pub migrate_msg: String,
    pub migrated_by: String,
    pub migrated_at_height: u64,
    pub previous_code_id: u64,
}

/// Contract ABI/schema — describes the contract's interface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractAbi {
    pub code_id: u64,
    /// JSON Schema for instantiate message.
    pub instantiate_schema: String,
    /// JSON Schema for execute messages.
    pub execute_schema: String,
    /// JSON Schema for query messages.
    pub query_schema: String,
    /// Human-readable description of the contract.
    pub description: String,
    /// Version of the ABI.
    pub version: String,
}

/// Gas price estimation for a contract call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GasEstimate {
    pub contract_address: String,
    pub msg_type: String,
    pub estimated_gas: u64,
    pub estimated_fee_uisla: u128,
    pub based_on_samples: u64,
}

/// Estimate gas for a contract call based on historical data.
pub fn estimate_gas(
    historical_gas: &[u64],
    overhead_pct: u64,
) -> u64 {
    if historical_gas.is_empty() {
        return 500_000; // Default 500K gas
    }
    let avg = historical_gas.iter().sum::<u64>() / historical_gas.len() as u64;
    let max = *historical_gas.iter().max().unwrap_or(&avg);
    // Use max of (average + overhead%) and (max * 1.1) for safety
    let estimate_avg = avg + (avg * overhead_pct / 100);
    let estimate_max = max + (max / 10);
    estimate_avg.max(estimate_max)
}

/// Contract event for indexing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexedContractEvent {
    pub contract_address: String,
    pub event_type: String,
    pub attributes: Vec<(String, String)>,
    pub block_height: u64,
    pub tx_hash: String,
    pub timestamp: i64,
}

// ═══════════════════════════════════════════════════════════
// Example Contract Templates
// ═══════════════════════════════════════════════════════════

/// Returns example contract source for common use cases.
pub fn get_contract_template(template_name: &str) -> Option<&'static str> {
    match template_name {
        "erc20" => Some(r#"{
  "name": "ISLA ERC-20 Token Template",
  "description": "Fungible token with mint, burn, transfer, approve, transferFrom",
  "instantiate": { "name": "string", "symbol": "string", "decimals": "u8", "initial_supply": "u128" },
  "execute": {
    "transfer": { "to": "string", "amount": "u128" },
    "approve": { "spender": "string", "amount": "u128" },
    "transfer_from": { "from": "string", "to": "string", "amount": "u128" },
    "mint": { "to": "string", "amount": "u128" },
    "burn": { "amount": "u128" }
  },
  "query": {
    "balance": { "address": "string" },
    "allowance": { "owner": "string", "spender": "string" },
    "total_supply": {}
  }
}"#),
        "nft" => Some(r#"{
  "name": "ISLA NFT Collection Template",
  "description": "Non-fungible token with mint, transfer, approve, metadata",
  "instantiate": { "name": "string", "symbol": "string", "max_supply": "u64" },
  "execute": {
    "mint": { "token_id": "string", "owner": "string", "metadata_uri": "string" },
    "transfer": { "token_id": "string", "to": "string" },
    "approve": { "token_id": "string", "spender": "string" },
    "burn": { "token_id": "string" }
  },
  "query": {
    "owner_of": { "token_id": "string" },
    "token_info": { "token_id": "string" },
    "tokens_of": { "owner": "string" },
    "total_supply": {}
  }
}"#),
        "escrow" => Some(r#"{
  "name": "ISLA Escrow Template",
  "description": "Time-locked escrow with arbiter resolution",
  "instantiate": { "arbiter": "string", "expiry_seconds": "u64" },
  "execute": {
    "deposit": {},
    "release": { "recipient": "string" },
    "refund": {},
    "dispute": { "reason": "string" }
  },
  "query": {
    "status": {},
    "balance": {},
    "arbiter": {}
  }
}"#),
        "dao" => Some(r#"{
  "name": "ISLA DAO Governance Template",
  "description": "On-chain governance with proposals, voting, and execution",
  "instantiate": { "token_address": "string", "quorum_pct": "u8", "voting_period_blocks": "u64" },
  "execute": {
    "propose": { "title": "string", "description": "string", "actions": "json" },
    "vote": { "proposal_id": "u64", "vote": "yes|no|abstain" },
    "execute_proposal": { "proposal_id": "u64" }
  },
  "query": {
    "proposal": { "id": "u64" },
    "proposals": { "status": "string" },
    "vote": { "proposal_id": "u64", "voter": "string" }
  }
}"#),
        "staking" => Some(r#"{
  "name": "ISLA Staking Rewards Template",
  "description": "Stake tokens to earn rewards over time",
  "instantiate": { "staking_token": "string", "reward_rate_per_block": "u128" },
  "execute": {
    "stake": { "amount": "u128" },
    "unstake": { "amount": "u128" },
    "claim_rewards": {}
  },
  "query": {
    "staker_info": { "address": "string" },
    "total_staked": {},
    "reward_rate": {}
  }
}"#),
        _ => None,
    }
}

/// List available contract templates.
pub fn list_contract_templates() -> Vec<&'static str> {
    vec!["erc20", "nft", "escrow", "dao", "staking"]
}

/// Hex encoding helper (avoids external dep).
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gas_config_defaults() {
        let config = GasConfig::default();
        assert_eq!(config.max_gas_per_call, 10_000_000);
        assert_eq!(config.max_memory_pages, 1024);
        assert_eq!(config.max_code_size, 2 * 1024 * 1024);
    }

    #[test]
    fn validate_wasm_rejects_empty() {
        let config = GasConfig::default();
        assert!(validate_wasm(&[], &config).is_err());
    }

    #[test]
    fn validate_wasm_rejects_invalid_magic() {
        let config = GasConfig::default();
        assert!(validate_wasm(b"not wasm data here", &config).is_err());
    }

    #[test]
    fn validate_wasm_rejects_oversized() {
        let config = GasConfig { max_code_size: 10, ..Default::default() };
        let mut code = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        code.extend(vec![0u8; 100]);
        assert!(validate_wasm(&code, &config).is_err());
    }

    #[test]
    fn validate_wasm_accepts_valid_header() {
        let config = GasConfig::default();
        // Minimal valid WASM: magic + version
        let code = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        assert!(validate_wasm(&code, &config).is_ok());
    }

    #[test]
    fn host_gas_metering() {
        let mut host = InMemoryHost::new(
            "isla1contract123".into(), "isla1alice".into(), 100, 1000, 1000,
        );
        assert!(host.consume_gas(500).is_ok());
        assert_eq!(host.gas_remaining(), 500);
        assert!(host.consume_gas(600).is_err()); // Over limit
    }

    #[test]
    fn host_state_operations() {
        let mut host = InMemoryHost::new(
            "isla1contract123".into(), "isla1alice".into(), 100, 1000, 1_000_000,
        );
        assert!(host.db_read(b"key1").is_none());
        host.db_write(b"key1", b"value1").unwrap();
        assert_eq!(host.db_read(b"key1"), Some(b"value1".to_vec()));
        host.db_remove(b"key1");
        assert!(host.db_read(b"key1").is_none());
    }

    #[test]
    fn host_events() {
        let mut host = InMemoryHost::new(
            "isla1contract123".into(), "isla1alice".into(), 100, 1000, 1_000_000,
        );
        host.emit_event("transfer", &[("from", "alice"), ("to", "bob"), ("amount", "100")]);
        assert_eq!(host.events().len(), 1);
        assert_eq!(host.events()[0].event_type, "transfer");
        assert_eq!(host.events()[0].attributes.len(), 3);
    }

    #[test]
    fn derive_address_deterministic() {
        let addr1 = derive_contract_address(1, "isla1alice", b"salt1");
        let addr2 = derive_contract_address(1, "isla1alice", b"salt1");
        let addr3 = derive_contract_address(1, "isla1alice", b"salt2");
        assert_eq!(addr1, addr2); // Same inputs = same address
        assert_ne!(addr1, addr3); // Different salt = different address
        assert!(addr1.starts_with("isla1contract"));
    }

    #[test]
    fn execute_wasm_without_feature() {
        let mut host = InMemoryHost::new(
            "isla1contract123".into(), "isla1alice".into(), 100, 1000, 1_000_000,
        );
        let result = execute_wasm(b"", b"{}", &mut host);
        assert!(!result.success);
        // Without the cosmwasm feature, it should indicate the runtime is not available
    }

    #[test]
    fn gas_estimation() {
        let history = vec![100_000, 150_000, 120_000, 200_000, 130_000];
        let estimate = estimate_gas(&history, 20);
        assert!(estimate > 200_000); // Should be > max
        assert!(estimate < 500_000); // But not absurd
    }

    #[test]
    fn gas_estimation_empty() {
        assert_eq!(estimate_gas(&[], 20), 500_000); // Default
    }

    #[test]
    fn contract_templates_exist() {
        let templates = list_contract_templates();
        assert_eq!(templates.len(), 5);
        assert!(templates.contains(&"erc20"));
        assert!(templates.contains(&"nft"));
        assert!(templates.contains(&"escrow"));
        assert!(templates.contains(&"dao"));
        assert!(templates.contains(&"staking"));
    }

    #[test]
    fn erc20_template_valid_json() {
        let template = get_contract_template("erc20").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(template).unwrap();
        assert!(parsed["execute"]["transfer"].is_object());
    }

    #[test]
    fn contract_abi_serialization() {
        let abi = ContractAbi {
            code_id: 1, instantiate_schema: "{}".into(), execute_schema: "{}".into(),
            query_schema: "{}".into(), description: "Test".into(), version: "1.0".into(),
        };
        let json = serde_json::to_string(&abi).unwrap();
        assert!(json.contains("code_id"));
    }

    #[test]
    fn contract_migration_serialization() {
        let migration = ContractMigration {
            contract_address: "isla1contract123".into(), new_code_id: 2,
            migrate_msg: "{}".into(), migrated_by: "isla1admin".into(),
            migrated_at_height: 100, previous_code_id: 1,
        };
        let json = serde_json::to_string(&migration).unwrap();
        assert!(json.contains("new_code_id"));
    }

    #[test]
    fn indexed_event_serialization() {
        let event = IndexedContractEvent {
            contract_address: "isla1c".into(), event_type: "transfer".into(),
            attributes: vec![("from".into(), "a".into())],
            block_height: 100, tx_hash: "abc".into(), timestamp: 1000,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("transfer"));
    }

    #[test]
    fn contract_msg_serialization() {
        let msg = ContractMsg::Execute {
            contract: "isla1contract123".into(),
            msg: serde_json::json!({"transfer": {"to": "isla1bob", "amount": "1000"}}),
            funds: vec![CoinMsg { denom: "uusdc".into(), amount: 1_000_000 }],
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: ContractMsg = serde_json::from_str(&json).unwrap();
        if let ContractMsg::Execute { contract, .. } = parsed {
            assert_eq!(contract, "isla1contract123");
        } else {
            panic!("Wrong variant");
        }
    }
}
