//! Research build (S2): a step of the second program whose parent is a conditional carry of the third (mark 18).
//!
//! The second program never verifies a proof of the third. It names the parent: it rebuilds the parent's statement
//! digest under the third program's seed (a constant of the second, `V3_SEED_*`), with an economic node's empty claim
//! lists and no DA, over the parent's economic cells and deferred cells it is hinted, and takes the parent's fields
//! (position, network, G, DevID, the root, the claim id, the authority fact, the history root) from those cells, as it
//! takes a carry child's. Acceptance verifies the named proof of the third program beside the step
//! ([`names_conditional_parent`]), as a credit names its payer's carry.
//!
//! A conditional parent is extended only once it owes nothing (cell 32, as a carry child of mark 3).
use super::deferred::DeferredClaim;
use super::proof::AggregateProof;
use super::statement::claim_list_digest;
use claims::{EconomicClaims, EconomicKind, GuestVersion};
use fiat_shamir_prover::merkle::hash_to_scalars;
use primitives::field::F128;
use std::cell::RefCell;

thread_local! {
    static PARENT: RefCell<Option<(EconomicClaims, AggregateProof)>> = const { RefCell::new(None) };
}

/// Runs `f` (a call that proves one economic step) with `parent`, a proof of the third program and what it proves, as
/// the conditional carry the step may extend: the step extends it when it is a conditional carry of the step's
/// register at the step's position and root before, owing nothing.
pub fn with_conditional_parent<T>(parent: (EconomicClaims, AggregateProof), f: impl FnOnce() -> T) -> T {
    PARENT.with(|p| *p.borrow_mut() = Some(parent));
    let out = f();
    PARENT.with(|p| p.borrow_mut().take());
    out
}

/// The conditional parent set by [`with_conditional_parent`], if any.
pub(super) fn parent() -> Option<(EconomicClaims, AggregateProof)> {
    PARENT.with(|p| p.borrow().clone())
}

/// The statement header cells the second program rebuilds a conditional parent's digest with: the third program's
/// seed, the empty leanXMSS and leanSPHINCS list digests, and the DA digest without a root.
pub(super) fn third_header() -> [F128; 6] {
    let [s0, s1] = super::guest::fs_seed(GuestVersion::V3);
    let [x0, x1] = claim_list_digest(std::iter::empty());
    let [d0, d1] = hash_to_scalars(&verifier::da::digest(None));
    [s0, s1, x0, x1, d0, d1]
}

/// The deferred cells of `proof`, a proof of the third program, as its statement absorbs them.
pub(super) fn defer_cells(proof: &AggregateProof) -> Vec<F128> {
    DeferredClaim::recompute(GuestVersion::V3, proof.bytecode_point.clone(), proof.matrix_point.clone()).cells()
}

/// Acceptance's check beside a step whose parent is a conditional carry: `parent` is a proof of the third program, of
/// a conditional carry with no claims, owing nothing, and its statement digest is the step's parent cell.
pub fn names_conditional_parent(step: &EconomicClaims, parent: &(EconomicClaims, AggregateProof)) -> bool {
    let (claims, proof) = parent;
    let (Some(s), Some(c)) = (step.economic.as_ref(), claims.economic.as_ref()) else {
        return false;
    };
    c.kind == EconomicKind::SofiCarry
        && c.owed == [0; 32]
        && claims.claims.lean_xmss.is_empty()
        && claims.claims.lean_sphincs.is_empty()
        && claims.claims.da_commitment.is_none()
        && claims.claims.vaults.is_empty()
        && proof.verify_sofi(claims)
        && proof.commitment_of(GuestVersion::V3, &claims.claims, Some(c)) == s.parent
}
