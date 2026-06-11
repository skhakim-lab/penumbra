//! ISLA Component for Penumbra
//!
//! This crate integrates ISLA's financial application logic into
//! Penumbra's blockchain infrastructure via the Component trait.
//!

// Security: Deny unsafe code in the entire ISLA crate,
// EXCEPT for the FIPS-required key zeroization module which
// uses volatile writes to prevent compiler optimization.
// All cryptographic operations use safe Rust abstractions.
#![deny(unsafe_code)]
//! # Architecture
//!
//! ISLA operations are stored in cnidarium's JMT (Jellyfish Merkle Tree)
//! under the `isla/` prefix. All reads and writes go through the
//! `StateReadExt` / `StateWriteExt` traits that extend cnidarium's state.

pub mod amount;
#[cfg(feature = "component")]
pub mod action;
#[cfg(feature = "component")]
pub mod compliance;
#[cfg(feature = "component")]
pub mod component;
#[cfg(feature = "component")]
pub mod exchange;
pub mod genesis;
#[cfg(feature = "component")]
pub mod query;
pub mod reporting;
#[cfg(feature = "component")]
pub mod risk;
pub mod stablecoin;
#[cfg(feature = "component")]
pub mod tx_handler;
pub mod wallet;

pub mod cosmwasm;
pub mod crypto_self_test;
pub mod state_key;
pub mod types;

// Revolutionary ISLA subsystems
pub mod dag_consensus;
pub mod parallel_execution;
pub mod consensus_innovations;
pub mod high_performance;
pub mod integrated_pipeline;
pub mod islamic_exchange;
pub mod ibc_bridge;
pub mod shielded_integration;
pub mod production_pipeline;
pub mod advanced_infrastructure;
pub mod network_economics;
pub mod enterprise_hardening;

#[cfg(feature = "component")]
pub use component::{IslaComponent, StateReadExt, StateWriteExt};
#[cfg(feature = "component")]
pub use action::IslaAction;
#[cfg(feature = "component")]
pub use tx_handler::{
    is_isla_tx, decode_isla_tx, execute_isla_tx, encode_isla_tx,
    verify_transaction_signature, address_from_pubkey, signing_payload,
    IslaTransaction,
};
