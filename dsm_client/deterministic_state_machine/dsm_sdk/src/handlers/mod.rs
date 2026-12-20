// SPDX-License-Identifier: MIT OR Apache-2.0

//! # SDK Handler Implementations
//!
//! The core bridge's `AppRouter` implementation, which connects the JNI/FFI
//! boundary to the pure `dsm` core library, the recovery receipts behind the
//! router's `recovery.*` routes, installed during [`init_dsm_sdk`](crate::init::init_dsm_sdk),
//! and the BLE runtime slot the offline carrier is injected into.

pub mod app_router_impl;
pub mod bilateral_impl;
pub mod bilateral_settlement;
pub mod cert_resync_flow;
pub mod core_bridge_adapters;
pub mod recipient_accept;
pub mod recipient_dispatch;
pub use bilateral_settlement::DefaultBilateralSettlementDelegate;

pub use app_router_impl::AppRouterImpl;
pub use bilateral_impl::BiImpl;
pub use core_bridge_adapters::{install_app_router_adapter, is_app_router_installed};
pub mod anchor_routes;
pub mod artifact_republish; // the ONE generic sweep for frozen publication artifacts
pub mod authored_routes;
#[cfg(test)]
mod balance_list_tests;
#[cfg(test)]
mod bilateral_finality_tests;
pub mod bilateral_routes;
pub mod bitcoin_helpers;
pub mod bitcoin_invoke_routes;
pub mod bitcoin_query_routes;
#[cfg(test)]
mod carry_property_tests;
#[cfg(test)]
mod computed_escrow_e2e_tests;
#[cfg(test)]
mod connect_duel_e2e_tests;
#[cfg(test)]
mod connect_e2e_tests;
#[cfg(test)]
mod connect_escrow_e2e_tests;
#[cfg(test)]
mod connect_escrow_terms_e2e_tests;
#[cfg(test)]
mod connect_liquidity_e2e_tests;
pub mod connect_routes;
#[cfg(test)]
mod connect_token_add_e2e_tests;
pub mod contacts_routes;
#[cfg(test)]
mod counterfeit_acceptance_tests;
#[cfg(test)]
mod device_directory_e2e_tests;
#[cfg(test)]
mod escrow_e2e_tests;
pub mod escrow_routes;
#[cfg(test)]
mod faucet_flow_tests;
pub mod faucet_routes;
#[cfg(test)]
mod first_inbox_e2e_tests;
pub mod identity_routes;
pub mod inbox_routes;
pub mod mempool_api;
#[cfg(test)]
mod money_waiting_tests;
#[cfg(test)]
mod node_e2e_tests;
pub mod offline_boundary_notices;
#[cfg(test)]
mod offline_boundary_tests;
pub mod offline_cash_routes;
#[cfg(test)]
mod one_hop_verification_tests;
pub mod online_finalize;
pub mod prefs_routes;
pub mod receipt_routes;
#[cfg(test)]
mod recipient_admission_tests;
pub mod recipient_receipt;
pub mod recovery_impl;
pub mod recovery_routes;
pub mod relationship_finalized;
pub mod relationship_lifecycle;
#[cfg(test)]
mod relationship_lifecycle_tests;
pub mod relationship_status;
pub mod relationship_write_authorization;
#[cfg(test)]
mod relationship_write_authorization_tests;
#[cfg(test)]
mod reserve_head_e2e_tests;
pub mod response_helpers;
#[cfg(test)]
mod restore_from_phrase_tests;
#[cfg(test)]
mod second_spend_e2e_tests;
#[cfg(test)]
mod sender_admission_tests;
pub mod session_routes;
#[cfg(test)]
mod sofi_restore_e2e_tests;
#[cfg(all(test, feature = "econ-proof"))]
mod sofi_carry_e2e_tests;
pub mod sofi_routes;
pub mod storage_routes;
pub mod system_routes;
#[cfg(test)]
mod token_adoption_tests;
#[cfg(test)]
pub(crate) mod token_create_tests;
pub mod token_routes;
#[cfg(test)]
mod token_ticker_e2e_tests;
pub mod transfer_helpers;
pub mod wallet_routes;
pub use recovery_impl::RecoveryImpl;
pub(crate) use system_routes::{handle_create_genesis_v2, handle_generate_mnemonic_query};
