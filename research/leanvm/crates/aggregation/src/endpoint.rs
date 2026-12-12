//! Research build: what a receiving endpoint checks of a register's head, on the vault model (SoFi Amendments S39,
//! S41; DSM Amendment A46's "What a receiver checks"). LeanVM proves the progression valid; the endpoint itself
//! establishes which state DSM accepted, from the head's cell alone.

use crate::{AggregateProof, EconomicClaims, EconomicKind, EconomicStatement};
use vault_step::econ_final::{Finality, Head, Reading, head_accepted};
use vault_step::history::{Entry, FixedWitness, fixed_holds};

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
    /// The head is of another register than the payer's state the receiver kept.
    AnotherRegister,
    /// The head is at a position before the one the receiver kept.
    Behind,
    /// The head is at the kept position but is not the kept state.
    NotTheKeptHead,
    /// The head is past the kept position and came with no ancestry witness.
    NoAncestry,
    /// The kept state is not in the head's history by the witness given.
    NotAnAncestor,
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

/// The payer's state a receiver keeps once it accepted a head (the CLAUDE.md lock: "A receiver keeps each payer's
/// last proven state and checks the payer's steps from that state forward"): the carry's own fields.
pub fn kept_entry(kept: &EconomicStatement) -> Entry {
    Entry {
        network: kept.network,
        genesis: kept.genesis,
        device: kept.device,
        position: kept.position,
        claim: kept.claim,
        root: kept.root,
    }
}

/// A newer head of a payer whose state at an earlier head the receiver kept: [`accept_head`], then the head checked
/// forward from the kept state. Past the kept position, the kept state (its register, position, claim and root after)
/// must be a leaf of the head's history root by `ancestry`, its 32 siblings, which the payer gives. So the receiver
/// knows the head descends from what it kept without reading any position between. At the kept position the head
/// must be the kept state itself. A missing or wrong witness refuses the head: there is no other way in.
pub fn accept_head_from(
    kept: &EconomicStatement,
    claims: &EconomicClaims,
    proof: &AggregateProof,
    reads: &Reading,
    ancestry: Option<&FixedWitness>,
) -> Result<Finality, HeadRefused> {
    let finality = accept_head(claims, proof, reads)?;
    let s = claims.economic.as_ref().ok_or(HeadRefused::NotACarry)?;
    if (s.network, s.genesis, s.device) != (kept.network, kept.genesis, kept.device) {
        return Err(HeadRefused::AnotherRegister);
    }
    if s.position < kept.position {
        return Err(HeadRefused::Behind);
    }
    if s.position == kept.position {
        return if s == kept { Ok(finality) } else { Err(HeadRefused::NotTheKeptHead) };
    }
    let witness = ancestry.ok_or(HeadRefused::NoAncestry)?;
    if !fixed_holds(&s.history, &kept_entry(kept), witness) {
        return Err(HeadRefused::NotAnAncestor);
    }
    Ok(finality)
}
