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
/// must be a leaf of the head's history root by `ancestry`, its siblings (32 while the head is below 2^32, 64 from
/// 2^32 on), which the payer gives. So the receiver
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

// ── The reserve's head ──────────────────────────────────────────────────────

/// A successor cell of a reserve state as Core's `resolve_successor` reads it (`SuccessorRead`), from the wallet's
/// own reads: the SDK maps Core's reading into this. `Final` and `LeaderHeld` carry the child state's root and the
/// release's address Core's reading names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveCell {
    /// A release holds the cell, final.
    Final { child_root: [u8; 32], release_addr: [u8; 32] },
    /// A release holds the cell at the leader, not final yet: no other release will ever be final there.
    LeaderHeld { child_root: [u8; 32], release_addr: [u8; 32] },
    /// No release holds the cell.
    Open,
    /// The cell could not be read: a network status, never an answer.
    Unavailable,
}

/// The two reserve states whose successor cells the wallet reads for a carry at generation g, each as Core builds it
/// with `NativeReserveState::at_generation(generation, predecessor)` from the reserve's genesis: R_{g-1} (generation
/// g − 1, predecessor step_{g−1}) and R_g (generation g, predecessor step_g).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReserveCellsToRead {
    pub parent: (u64, [u8; 32]),
    pub head: (u64, [u8; 32]),
}

/// What the wallet reads for a carry; None at generation 0, which is R_0 itself and never a carry (no proven carry
/// has it, and `accept_reserve_head` refuses it), so it has no parent cell to read.
pub fn reserve_cells_to_read(c: &vault_step::reserve::Carry) -> Option<ReserveCellsToRead> {
    let parent = c.generation.checked_sub(1)?;
    Some(ReserveCellsToRead { parent: (parent, c.step_prev), head: (c.generation, c.step) })
}

/// Why an endpoint refuses a reserve carry as a head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReserveHeadRefused {
    /// The proof states no reserve-lineage carry.
    NotAReserveCarry,
    /// The carry still owes its release's entry's authority fact.
    Owes,
    /// The proof does not verify against the statement.
    ProofInvalid,
    /// The carry is of a reserve under another set than the wallet's committed one.
    AnotherSet,
    /// The carry's root is not the reserve's state at its generation and step (Core's `at_generation`).
    NotTheState,
    /// The parent's successor cell holds another release (final or at the leader) than the carry's: DSM's reserve
    /// never had this state.
    ParentHoldsAnother,
    /// The parent's successor cell holds no release: DSM's reserve never had this state.
    ParentOpen,
    /// The carry is at a generation before the one the wallet kept.
    KeptIsLater,
    /// The carry is at the kept generation but is not the kept carry.
    NotTheKeptHead,
    /// The carry is past the kept generation and came with no history witness.
    NoAncestry,
    /// The kept carry's leaf is not in the carry's history by the witness given.
    NotAnAncestor,
}

/// What the head cell says of a carry that is DSM's: each of Core's four readings its own outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveHead {
    /// The head's cell is `Open`: the carry's state is DSM's current reserve state. A claimant signs on it.
    Current(vault_step::reserve::Carry),
    /// The head's cell is `Final`: a later release is final, and the carry is behind. Take RC_{g+1} and start again.
    Behind(vault_step::reserve::Carry),
    /// A cell read is `LeaderHeld` by the carry's release (the parent's) or by a later one (the head's): not final
    /// yet; read again.
    Pending,
    /// A cell could not be read: read again.
    Unavailable,
}

/// The endpoint's whole check of a reserve carry: a reserve-lineage carry owing nothing, its proof verified once, of
/// the wallet's committed set, its root the state at its generation and step; then Core's readings of two cells, from
/// the wallet's own reads ([`reserve_cells_to_read`]): the parent's successor cell `Final` with the carry's child root
/// and release, and the head's own, whose reading decides [`ReserveHead`]. Nothing before the parent is read.
pub fn accept_reserve_head(
    claims: &EconomicClaims,
    proof: &AggregateProof,
    committed_set: &[u8; 32],
    parent: ReserveCell,
    head: ReserveCell,
) -> Result<ReserveHead, ReserveHeadRefused> {
    let s = claims.economic.as_ref().ok_or(ReserveHeadRefused::NotAReserveCarry)?;
    let c = crate::reserve::carry_of(s).ok_or(ReserveHeadRefused::NotAReserveCarry)?;
    if c.owed != [0; 32] {
        return Err(ReserveHeadRefused::Owes);
    }
    if !proof.verify_economic(claims) {
        return Err(ReserveHeadRefused::ProofInvalid);
    }
    if c.storage_set_id != *committed_set {
        return Err(ReserveHeadRefused::AnotherSet);
    }
    if vault_step::reserve::root_at(&c.storage_set_id, c.generation, &c.step) != Some(c.root) || c.generation == 0 {
        return Err(ReserveHeadRefused::NotTheState);
    }
    match parent {
        ReserveCell::Final { child_root, release_addr } if (child_root, release_addr) == (c.root, c.step) => {}
        ReserveCell::LeaderHeld { child_root, release_addr } if (child_root, release_addr) == (c.root, c.step) => {
            return Ok(ReserveHead::Pending);
        }
        ReserveCell::Final { .. } | ReserveCell::LeaderHeld { .. } => return Err(ReserveHeadRefused::ParentHoldsAnother),
        ReserveCell::Open => return Err(ReserveHeadRefused::ParentOpen),
        ReserveCell::Unavailable => return Ok(ReserveHead::Unavailable),
    }
    Ok(match head {
        ReserveCell::Open => ReserveHead::Current(c),
        ReserveCell::Final { .. } => ReserveHead::Behind(c),
        ReserveCell::LeaderHeld { .. } => ReserveHead::Pending,
        ReserveCell::Unavailable => ReserveHead::Unavailable,
    })
}

/// A later reserve carry, the wallet having kept one it authenticated before: the carry must contain the kept one.
/// Past the kept generation, the kept carry's leaf (its set, X, step, generation and d) must be a leaf of the carry's
/// history root by `ancestry`, its 32 siblings; at the kept generation the carry must be the kept one. Then
/// [`accept_reserve_head`].
pub fn accept_reserve_head_from(
    kept: &vault_step::reserve::Carry,
    claims: &EconomicClaims,
    proof: &AggregateProof,
    committed_set: &[u8; 32],
    parent: ReserveCell,
    head: ReserveCell,
    ancestry: Option<&FixedWitness>,
) -> Result<ReserveHead, ReserveHeadRefused> {
    let s = claims.economic.as_ref().ok_or(ReserveHeadRefused::NotAReserveCarry)?;
    let c = crate::reserve::carry_of(s).ok_or(ReserveHeadRefused::NotAReserveCarry)?;
    if c.generation < kept.generation {
        return Err(ReserveHeadRefused::KeptIsLater);
    }
    if c.generation == kept.generation {
        if (c.storage_set_id, c.root, c.digest, c.step) != (kept.storage_set_id, kept.root, kept.digest, kept.step) {
            return Err(ReserveHeadRefused::NotTheKeptHead);
        }
    } else {
        let witness = ancestry.ok_or(ReserveHeadRefused::NoAncestry)?;
        if !fixed_holds(&c.history, &kept.entry(), witness) {
            return Err(ReserveHeadRefused::NotAnAncestor);
        }
    }
    accept_reserve_head(claims, proof, committed_set, parent, head)
}
