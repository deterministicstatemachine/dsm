//! Research build: what a receiving endpoint checks of a register's head, on the vault model (SoFi Amendments S39,
//! S41; DSM Amendment A46's "What a receiver checks"). LeanVM proves the progression valid; the endpoint itself
//! establishes which state DSM accepted, from the head's cell alone.

use crate::{AggregateProof, EconomicClaims, EconomicKind};
use vault_step::econ_final::{Finality, Head, Reading, head_accepted};

/// Why an endpoint refuses a head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadRefused {
    /// The proof states no economic chain, or a step rather than a carry: only a carry is a head.
    NotACarry,
    /// The carry still owes facts: whoever accepts a head verifies every signature it owes first (A46), and a carry
    /// whose owed facts are proven owes nothing.
    Owes,
    /// The proof does not verify against the statement.
    ProofInvalid,
    /// Core's reading of the head's cell, from the endpoint's own reads, does not hold the claim the carry names.
    NotAccepted(&'static str),
}

/// The endpoint's whole check of a head: a carry owing nothing, its proof verified once, and Core's reading of the
/// one cell `K_root(G, DevID, q)` on the route the carry's `ρ_{q−1}` seeds holding the carry's claim, Final. Nothing
/// before the head is read or verified.
pub fn accept_head(claims: &EconomicClaims, proof: &AggregateProof, reads: &Reading) -> Result<Finality, HeadRefused> {
    let s = claims.economic.as_ref().ok_or(HeadRefused::NotACarry)?;
    if s.kind != EconomicKind::Carry {
        return Err(HeadRefused::NotACarry);
    }
    if s.owed != [0; 32] {
        return Err(HeadRefused::Owes);
    }
    if !proof.verify_economic(claims) {
        return Err(HeadRefused::ProofInvalid);
    }
    let head = Head {
        storage_set_id: s.network,
        genesis: s.genesis,
        device: s.device,
        position: s.position,
        root_prev: s.root_prev,
        claim_id: s.claim,
    };
    head_accepted(&head, reads).map_err(|r| HeadRefused::NotAccepted(r.0))
}
