//! A peer credit's facts (research build).
//!
//! The portable carry proves a credit without the acceptance bundle's five signatures (the payer's kept request
//! signature, the two receipt signatures by the one-time keys and the two key certificates): both parties verify them
//! natively when the payment is made, and the carry establishes, in proof, every economic fact Core's check takes
//! from outside the bundle (the payer's debit step, its recipient, asset and amount, no authority policy on the
//! payer's transfer, single consumption). What stays here for the carry is the **source fact** ([`source`]): the
//! payer's carry, owing nothing, at its debit, holding the payer's debit statement.
use crate::reference::{D32, h};

pub const TAG_SOURCE_FACT: &[u8] = b"DSM/economic-proof/fact/source-carry/v1";

fn b3(parts: &[&[u8]]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    for p in parts {
        hasher.update(p);
    }
    *hasher.finalize().as_bytes()
}

/// A position as a fact names it: its cell (the carry's cell 1, `position_cell`), then a zero cell.
pub fn position_value(position: u64) -> D32 {
    let mut q = [0u8; 32];
    q[..8].copy_from_slice(&position.to_le_bytes());
    q
}

/// The payer's carry, owing nothing, on `network` for (`genesis`, `device`) at `position`, holds its step's terms
/// `terms` (cells 20-21: its debit's statement, which itself names that genesis, device and position).
pub fn source(network: &D32, genesis: &D32, device: &D32, position: u64, terms: &D32) -> D32 {
    b3(&[&h(TAG_SOURCE_FACT, &[]), network, genesis, device, &position_value(position), terms])
}

/// The payer's register at its debit's position: what names the carry the source fact is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayerCarry {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
}
