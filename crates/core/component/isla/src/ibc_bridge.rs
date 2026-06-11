//! ISLA IBC Bridge
//!
//! Enables ISLA tokens and operations to flow across IBC-connected chains.
//! Supports:
//! - Token transfers to/from Cosmos chains
//! - Cross-chain Sukuk settlement
//! - Multi-chain remittance routing
//! - Cross-chain compliance verification

use serde::{Deserialize, Serialize};

// ═══════════════════════════════════════════════════════════════
// Core Types
// ═══════════════════════════════════════════════════════════════

/// An IBC channel connecting two chains.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbcChannel {
    pub channel_id: String,
    pub counterparty_chain: String,
    pub port: String,
    pub state: ChannelState,
    pub supported_tokens: Vec<String>,
    pub compliance_required: bool,
}

/// State of an IBC channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelState {
    Init,
    TryOpen,
    Open,
    Closed,
}

/// An IBC transfer request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbcTransfer {
    pub transfer_id: String,
    pub source_chain: String,
    pub destination_chain: String,
    pub sender: String,
    pub receiver: String,
    pub token: String,
    pub amount: u128,
    pub channel: String,
    pub timeout_height: u64,
    pub timeout_timestamp: u64,
    pub memo: String,
    pub compliance_proof: Option<Vec<u8>>,
    pub status: IbcTransferStatus,
}

/// Status of an IBC transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IbcTransferStatus {
    Pending,
    Sent,
    Acknowledged,
    TimedOut,
    Refunded,
}

/// A multi-hop cross-chain route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossChainRoute {
    pub route_id: String,
    pub hops: Vec<IbcHop>,
    pub total_fee: u128,
    pub estimated_time_seconds: u64,
    pub compliance_verified: bool,
}

/// A single hop in a cross-chain route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbcHop {
    pub from_chain: String,
    pub to_chain: String,
    pub channel: String,
    pub token_in: String,
    pub token_out: String,
    pub fee: u128,
}

// ═══════════════════════════════════════════════════════════════
// Default Channels
// ═══════════════════════════════════════════════════════════════

/// Build the default set of IBC channels for ISLA.
///
/// Includes connections to:
/// - Cosmos Hub (ATOM)
/// - Osmosis (OSMO, swap routing)
/// - Noble (native USDC)
/// - Sei (high-perf trading)
/// - Injective (derivatives)
pub fn build_default_ibc_channels() -> Vec<IbcChannel> {
    vec![
        IbcChannel {
            channel_id: "channel-0".to_string(),
            counterparty_chain: "cosmoshub-4".to_string(),
            port: "transfer".to_string(),
            state: ChannelState::Open,
            supported_tokens: vec![
                "ATOM".to_string(),
                "ISLA".to_string(),
                "USDC".to_string(),
            ],
            compliance_required: false,
        },
        IbcChannel {
            channel_id: "channel-1".to_string(),
            counterparty_chain: "osmosis-1".to_string(),
            port: "transfer".to_string(),
            state: ChannelState::Open,
            supported_tokens: vec![
                "OSMO".to_string(),
                "ISLA".to_string(),
                "USDC".to_string(),
                "ATOM".to_string(),
            ],
            compliance_required: false,
        },
        IbcChannel {
            channel_id: "channel-2".to_string(),
            counterparty_chain: "noble-1".to_string(),
            port: "transfer".to_string(),
            state: ChannelState::Open,
            supported_tokens: vec!["USDC".to_string(), "ISLA".to_string()],
            compliance_required: true,
        },
        IbcChannel {
            channel_id: "channel-3".to_string(),
            counterparty_chain: "sei-1".to_string(),
            port: "transfer".to_string(),
            state: ChannelState::Open,
            supported_tokens: vec![
                "SEI".to_string(),
                "ISLA".to_string(),
                "USDC".to_string(),
            ],
            compliance_required: false,
        },
        IbcChannel {
            channel_id: "channel-4".to_string(),
            counterparty_chain: "injective-1".to_string(),
            port: "transfer".to_string(),
            state: ChannelState::Open,
            supported_tokens: vec![
                "INJ".to_string(),
                "ISLA".to_string(),
                "USDC".to_string(),
            ],
            compliance_required: true,
        },
    ]
}

// ═══════════════════════════════════════════════════════════════
// Transfer Creation
// ═══════════════════════════════════════════════════════════════

/// Create an IBC transfer to a destination chain.
///
/// Automatically selects the appropriate channel based on the
/// destination chain name.  The transfer starts in `Pending` status.
pub fn create_ibc_transfer(
    sender: &str,
    receiver: &str,
    token: &str,
    amount: u128,
    dest_chain: &str,
) -> IbcTransfer {
    let channel = match dest_chain {
        "cosmoshub-4" => "channel-0",
        "osmosis-1" => "channel-1",
        "noble-1" => "channel-2",
        "sei-1" => "channel-3",
        "injective-1" => "channel-4",
        _ => "channel-0",
    };

    let transfer_id = format!(
        "IBC-{:08x}",
        sender
            .as_bytes()
            .iter()
            .chain(receiver.as_bytes().iter())
            .fold(0u32, |acc, &b| acc.wrapping_mul(31).wrapping_add(b as u32))
    );

    IbcTransfer {
        transfer_id,
        source_chain: "isla-1".to_string(),
        destination_chain: dest_chain.to_string(),
        sender: sender.to_string(),
        receiver: receiver.to_string(),
        token: token.to_string(),
        amount,
        channel: channel.to_string(),
        timeout_height: 1_000_000,
        timeout_timestamp: 0,
        memo: String::new(),
        compliance_proof: None,
        status: IbcTransferStatus::Pending,
    }
}

// ═══════════════════════════════════════════════════════════════
// Route Finding
// ═══════════════════════════════════════════════════════════════

/// Find the optimal route from source to destination chain.
///
/// Returns `None` if no route exists.  For direct connections returns
/// a single-hop route.  For indirect connections routes through
/// Osmosis as the primary hub.
pub fn find_optimal_route(
    source: &str,
    dest: &str,
    amount: u128,
    channels: &[IbcChannel],
) -> Option<CrossChainRoute> {
    // Direct route?
    if let Some(ch) = channels
        .iter()
        .find(|c| c.counterparty_chain == dest && c.state == ChannelState::Open)
    {
        let fee = estimate_single_hop_fee(amount);
        let hop = IbcHop {
            from_chain: source.to_string(),
            to_chain: dest.to_string(),
            channel: ch.channel_id.clone(),
            token_in: "ISLA".to_string(),
            token_out: "ISLA".to_string(),
            fee,
        };
        let route_id = format!("ROUTE-{}-{}", source, dest);
        return Some(CrossChainRoute {
            route_id,
            hops: vec![hop],
            total_fee: fee,
            estimated_time_seconds: 15,
            compliance_verified: !ch.compliance_required,
        });
    }

    // Indirect route via Osmosis hub
    let osmosis_channel = channels
        .iter()
        .find(|c| c.counterparty_chain == "osmosis-1" && c.state == ChannelState::Open)?;

    // Check if Osmosis can reach the destination (we assume it can for known chains)
    let known_from_osmosis = [
        "cosmoshub-4",
        "noble-1",
        "sei-1",
        "injective-1",
    ];
    if !known_from_osmosis.contains(&dest) {
        return None;
    }

    let fee1 = estimate_single_hop_fee(amount);
    let fee2 = estimate_single_hop_fee(amount);
    let total_fee = fee1 + fee2;

    let hop1 = IbcHop {
        from_chain: source.to_string(),
        to_chain: "osmosis-1".to_string(),
        channel: osmosis_channel.channel_id.clone(),
        token_in: "ISLA".to_string(),
        token_out: "ISLA".to_string(),
        fee: fee1,
    };
    let hop2 = IbcHop {
        from_chain: "osmosis-1".to_string(),
        to_chain: dest.to_string(),
        channel: format!("osmosis-to-{}", dest),
        token_in: "ISLA".to_string(),
        token_out: "ISLA".to_string(),
        fee: fee2,
    };

    let route_id = format!("ROUTE-{}-osmosis-{}", source, dest);
    Some(CrossChainRoute {
        route_id,
        hops: vec![hop1, hop2],
        total_fee,
        estimated_time_seconds: 30,
        compliance_verified: false,
    })
}

/// Estimate the fee for a single IBC hop.
fn estimate_single_hop_fee(amount: u128) -> u128 {
    // 0.1% fee with a minimum of 1000 micro-units
    let fee = amount / 1000;
    fee.max(1000)
}

// ═══════════════════════════════════════════════════════════════
// Validation & Processing
// ═══════════════════════════════════════════════════════════════

/// Validate an IBC transfer against the available channels.
///
/// Checks:
/// 1. Channel exists and is open
/// 2. Token is supported on the channel
/// 3. Compliance proof present if required
pub fn validate_ibc_transfer(
    transfer: &IbcTransfer,
    channels: &[IbcChannel],
) -> Result<(), String> {
    let channel = channels
        .iter()
        .find(|c| c.channel_id == transfer.channel)
        .ok_or_else(|| format!("Channel {} not found", transfer.channel))?;

    if channel.state != ChannelState::Open {
        return Err(format!(
            "Channel {} is not open (state: {:?})",
            transfer.channel, channel.state
        ));
    }

    if !channel.supported_tokens.contains(&transfer.token) {
        return Err(format!(
            "Token {} not supported on channel {}",
            transfer.token, transfer.channel
        ));
    }

    if channel.compliance_required && transfer.compliance_proof.is_none() {
        return Err(format!(
            "Channel {} requires compliance proof",
            transfer.channel
        ));
    }

    if transfer.amount == 0 {
        return Err("Transfer amount must be > 0".to_string());
    }

    Ok(())
}

/// Process an IBC timeout by refunding the sender.
///
/// Transitions the transfer from `TimedOut` to `Refunded`.
pub fn process_ibc_timeout(transfer: &mut IbcTransfer) -> IbcTransfer {
    transfer.status = IbcTransferStatus::TimedOut;
    let mut refund = transfer.clone();
    refund.status = IbcTransferStatus::Refunded;
    refund.memo = format!("Refund for timed-out transfer {}", transfer.transfer_id);
    refund
}

/// Estimate the total IBC fee for a sequence of hops.
pub fn estimate_ibc_fee(hops: &[IbcHop]) -> u128 {
    hops.iter().map(|h| h.fee).sum()
}

/// Check IBC compliance — verifies that a compliance proof exists
/// for cross-chain transfers that require it.
pub fn check_ibc_compliance(transfer: &IbcTransfer) -> bool {
    // Transfers to regulated chains must have a compliance proof
    let regulated_chains = ["noble-1", "injective-1"];
    if regulated_chains.contains(&transfer.destination_chain.as_str()) {
        return transfer.compliance_proof.is_some();
    }
    // Non-regulated chains pass by default
    true
}

// ═══════════════════════════════════════════════════════════════
// Tests
// ═══════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_default_channels() {
        let channels = build_default_ibc_channels();
        assert_eq!(channels.len(), 5);
        assert_eq!(channels[0].counterparty_chain, "cosmoshub-4");
        assert_eq!(channels[1].counterparty_chain, "osmosis-1");
        assert_eq!(channels[2].counterparty_chain, "noble-1");
        assert_eq!(channels[3].counterparty_chain, "sei-1");
        assert_eq!(channels[4].counterparty_chain, "injective-1");
        // All should be open
        for ch in &channels {
            assert_eq!(ch.state, ChannelState::Open);
        }
    }

    #[test]
    fn test_create_ibc_transfer() {
        let tx = create_ibc_transfer("alice", "bob", "ISLA", 1_000_000, "cosmoshub-4");
        assert_eq!(tx.source_chain, "isla-1");
        assert_eq!(tx.destination_chain, "cosmoshub-4");
        assert_eq!(tx.channel, "channel-0");
        assert_eq!(tx.amount, 1_000_000);
        assert_eq!(tx.status, IbcTransferStatus::Pending);
        assert!(tx.transfer_id.starts_with("IBC-"));
    }

    #[test]
    fn test_create_transfer_osmosis() {
        let tx = create_ibc_transfer("alice", "bob", "OSMO", 500, "osmosis-1");
        assert_eq!(tx.channel, "channel-1");
    }

    #[test]
    fn test_create_transfer_noble() {
        let tx = create_ibc_transfer("alice", "bob", "USDC", 1000, "noble-1");
        assert_eq!(tx.channel, "channel-2");
    }

    #[test]
    fn test_validate_transfer_valid() {
        let channels = build_default_ibc_channels();
        let tx = create_ibc_transfer("alice", "bob", "ISLA", 1_000, "cosmoshub-4");
        assert!(validate_ibc_transfer(&tx, &channels).is_ok());
    }

    #[test]
    fn test_validate_transfer_unknown_channel() {
        let channels = build_default_ibc_channels();
        let mut tx = create_ibc_transfer("alice", "bob", "ISLA", 1_000, "cosmoshub-4");
        tx.channel = "channel-999".to_string();
        assert!(validate_ibc_transfer(&tx, &channels).is_err());
    }

    #[test]
    fn test_validate_transfer_unsupported_token() {
        let channels = build_default_ibc_channels();
        let mut tx = create_ibc_transfer("alice", "bob", "ISLA", 1_000, "cosmoshub-4");
        tx.token = "UNKNOWN_TOKEN".to_string();
        assert!(validate_ibc_transfer(&tx, &channels).is_err());
    }

    #[test]
    fn test_validate_transfer_compliance_required() {
        let channels = build_default_ibc_channels();
        let tx = create_ibc_transfer("alice", "bob", "USDC", 1_000, "noble-1");
        // Noble requires compliance proof
        let result = validate_ibc_transfer(&tx, &channels);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("compliance proof"));
    }

    #[test]
    fn test_validate_transfer_with_compliance() {
        let channels = build_default_ibc_channels();
        let mut tx = create_ibc_transfer("alice", "bob", "USDC", 1_000, "noble-1");
        tx.compliance_proof = Some(vec![1, 2, 3]);
        assert!(validate_ibc_transfer(&tx, &channels).is_ok());
    }

    #[test]
    fn test_validate_zero_amount() {
        let channels = build_default_ibc_channels();
        let mut tx = create_ibc_transfer("alice", "bob", "ISLA", 1_000, "cosmoshub-4");
        tx.amount = 0;
        assert!(validate_ibc_transfer(&tx, &channels).is_err());
    }

    #[test]
    fn test_find_direct_route() {
        let channels = build_default_ibc_channels();
        let route = find_optimal_route("isla-1", "cosmoshub-4", 1_000_000, &channels);
        assert!(route.is_some());
        let r = route.unwrap();
        assert_eq!(r.hops.len(), 1);
        assert_eq!(r.hops[0].to_chain, "cosmoshub-4");
        assert!(r.total_fee > 0);
        assert_eq!(r.estimated_time_seconds, 15);
    }

    #[test]
    fn test_find_no_route() {
        let channels = build_default_ibc_channels();
        let route = find_optimal_route("isla-1", "unknown-chain-99", 1_000_000, &channels);
        assert!(route.is_none());
    }

    #[test]
    fn test_process_ibc_timeout() {
        let mut tx = create_ibc_transfer("alice", "bob", "ISLA", 5_000, "cosmoshub-4");
        tx.status = IbcTransferStatus::Sent;
        let refund = process_ibc_timeout(&mut tx);
        assert_eq!(tx.status, IbcTransferStatus::TimedOut);
        assert_eq!(refund.status, IbcTransferStatus::Refunded);
        assert!(refund.memo.contains("Refund"));
    }

    #[test]
    fn test_estimate_ibc_fee() {
        let hops = vec![
            IbcHop {
                from_chain: "a".into(),
                to_chain: "b".into(),
                channel: "ch-0".into(),
                token_in: "T".into(),
                token_out: "T".into(),
                fee: 100,
            },
            IbcHop {
                from_chain: "b".into(),
                to_chain: "c".into(),
                channel: "ch-1".into(),
                token_in: "T".into(),
                token_out: "T".into(),
                fee: 200,
            },
        ];
        assert_eq!(estimate_ibc_fee(&hops), 300);
    }

    #[test]
    fn test_estimate_ibc_fee_empty() {
        assert_eq!(estimate_ibc_fee(&[]), 0);
    }

    #[test]
    fn test_check_ibc_compliance_regulated() {
        let mut tx = create_ibc_transfer("a", "b", "USDC", 1000, "noble-1");
        assert!(!check_ibc_compliance(&tx));
        tx.compliance_proof = Some(vec![1]);
        assert!(check_ibc_compliance(&tx));
    }

    #[test]
    fn test_check_ibc_compliance_unregulated() {
        let tx = create_ibc_transfer("a", "b", "ISLA", 1000, "cosmoshub-4");
        assert!(check_ibc_compliance(&tx));
    }
}
