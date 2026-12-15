//! Research build: the SoFi conditional carry's refusals, each from a constraint of the program, never from the
//! node's own checks: the reference's comparisons are skipped (`sofi::CARRY_UNCHECKED`) and the hints are built from
//! the facts as they are, so a carry that the reference refuses is put to the guest, which must refuse it too.
//! Rows of `reserve_vectors/vectors/sofi_route.bin`, as `tests/sofi_carry.rs`.
#![allow(dead_code)]
use crate as aggregation;
use crate::AggregateError;
use crate::sofi::{CARRY_UNCHECKED, CarryFactsWork, CarryWork, SofiWork, aggregate_sofi_work};

include!("../tests/common/sofi_carry_rows.rs");

/// The carry of `fw`'s facts node over `kids` and the setups' run, the reference's comparisons skipped: `Ok` only if
/// the program proves it.
fn unchecked<T>(f: impl FnOnce() -> Result<T, AggregateError>) -> Result<T, AggregateError> {
    CARRY_UNCHECKED.set(true);
    let out = f();
    CARRY_UNCHECKED.set(false);
    out
}

#[test]
fn a_carry_the_reference_refuses_is_refused_by_the_program() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let (cr, xr, sr, parent, [c_run, x_run, s_run], _) = runs(&f, "m_route");
    let (cr2, xr2, sr2, parent2, [c_run2, x_run2, s_run2], _) = runs(&f, "m_shared_setup");
    let facts = |c: &cp::Resolved, x: &xp::Resolved, kids: [Proven; 2]| {
        let fw = CarryFactsWork { claim: c, exercise: x, children: [0, 1] };
        let (claims, proof, _) = unchecked(|| aggregate_sofi_work::<StableProver>(&kids, SofiWork::CarryFacts(&fw)))?;
        Ok::<Proven, AggregateError>((claims, proof))
    };
    let mut refused = vec![];

    // F_claim of one position, the exercise of another: the exercise's F is not the claim's.
    assert_eq!(ca::check_pair(&cr, &xr2), Err("the exercise's F or P is not the claim's"));
    assert!(matches!(facts(&cr, &xr2, [c_run.clone(), x_run2.clone()]), Err(AggregateError::ProvingFailed)), "mixed facts");
    refused.push("the exercise's F or P is not the claim's");

    let pair = facts(&cr, &xr, [c_run.clone(), x_run.clone()]).expect("m_route's facts prove");
    let pair2 = facts(&cr2, &xr2, [c_run2.clone(), x_run2.clone()]).expect("m_shared_setup's facts prove");
    let carry = |c: &cp::Resolved, x: &xp::Resolved, s: &sp::Resolved, p: &Parent, kids: [Proven; 2]| {
        let w = CarryWork { claim: c, exercise: x, setups: s, parent: p, realized: true, children: [0, 1] };
        unchecked(|| aggregate_sofi_work::<StableProver>(&kids, SofiWork::Carry(&w)))
    };

    // An Invalid position (conformance Invalid by item 7, Core's m_shared_setup): no carry.
    assert_eq!(ca::check(&cr2, &xr2, &sr2, &parent2, true), Err("an Invalid position has no carry"));
    assert!(matches!(carry(&cr2, &xr2, &sr2, &parent2, [pair2.clone(), s_run2.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("an Invalid position has no carry");

    // The setups of another position beside this one's facts.
    let why = ca::check(&cr, &xr, &sr2, &parent, true).unwrap_err();
    assert!(matches!(carry(&cr, &xr, &sr2, &parent, [pair.clone(), s_run2.clone()]), Err(AggregateError::ProvingFailed)));
    eprintln!("CAF another position's setups: {why}");
    refused.push(why);

    // A parent whose history is not the one the setups were read under.
    let mut other = parent.clone();
    other.history = [0x77; 32];
    assert_eq!(ca::check(&cr, &xr, &sr, &other, true), Err("the parent's history is not the one the setups were read under"));
    assert!(matches!(carry(&cr, &xr, &sr, &other, [pair.clone(), s_run.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("the parent's history is not the one the setups were read under");

    // An authority fact of another key.
    let mut other = parent.clone();
    other.authority.key[0] ^= 1;
    assert_eq!(ca::check(&cr, &xr, &sr, &other, true), Err("the authority fact is not of F's key for this register"));
    assert!(matches!(carry(&cr, &xr, &sr, &other, [pair.clone(), s_run.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("the authority fact is not of F's key for this register");

    // Leaf q already written under the parent's history (the siblings of another position).
    let mut other = parent.clone();
    other.siblings[0] = [0x55; 32];
    assert_eq!(ca::check(&cr, &xr, &sr, &other, true), Err("leaf q is not empty under the parent's history"));
    assert!(matches!(carry(&cr, &xr, &sr, &other, [pair.clone(), s_run.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("leaf q is not empty under the parent's history");

    // And the honest carry over the same children proves.
    assert!(carry(&cr, &xr, &sr, &parent, [pair, s_run]).is_ok(), "m_route's carry proves");
    assert_eq!(
        refused,
        [
            "the exercise's F or P is not the claim's",
            "an Invalid position has no carry",
            "the setups are not the ones P's legs name",
            "the parent's history is not the one the setups were read under",
            "the authority fact is not of F's key for this register",
            "leaf q is not empty under the parent's history",
        ]
    );
}
