//! Research build: a step of the second program verifies its conditional parent (mark 18) as a recursion child of the
//! third program (`conditional.rs`, `cross.rs`). The vectors hold no conditional carry owing nothing that a step of
//! theirs extends (the ladder that discharges one is not built), so the refusals are shown here over A's carry K_1 (a
//! proof of the second program, mark 3), each from a constraint of the program with forged hints; the cost of a step
//! over a child of the third program is measured in tests/sofi_carry.rs.
#![cfg(not(feature = "econ-unify"))]
use super::cross::{bytes_without_cross, with_forged_child_x, with_forged_xseed, with_moved_cross_point, with_x_off};
use super::hints::Hints;
use super::tests::{REPEATED_VECTOR, e_faucet, e_forged, e_made, e_step};
use super::*;
use isa::Prover;
use lean_vm_core::StableProver;
use primitives::field::F128;

#[test]
fn a_step_verifies_its_conditional_parent_as_a_child_of_the_third_program() {
    use vault_step::econ_program::{Side, vector_debit, vector_faucet};
    StableProver::init();
    let f = vault_step::econ::vector_fields(REPEATED_VECTOR).expect("the repeated vector");
    let (first, release) = vector_faucet(&f, Side::A).expect("A's faucet claim");
    let a1 = e_faucet(&first, release);
    let ai = vector_debit(&f, Side::A, 2).expect("A's debit inputs");
    let d = vault_step::econ::debit_step(&ai).expect("A's debit");
    let es = EconomicStep { step: EconomicStepKind::Debit(d), position_prev: ai.position_prev, root_prev: ai.root_prev };
    let kids = std::slice::from_ref(&a1);
    let (claims, proof) = e_made("A's debit step over K_1", e_step(kids, &es));
    // Both claims recomputed at the root: the proof's own program's and the other's.
    assert!(proof.verify_economic(&claims), "the step verifies");
    assert!(!proof.verify_sofi(&claims), "the third program's verifier refuses a proof of the second");
    assert!(!with_moved_cross_point(&proof).verify_economic(&claims), "another claim on the third program's bytecode");
    assert!(AggregateProof::from_bytes_of(GuestVersion::V2, &bytes_without_cross(&proof)).is_none(), "no claim on it");
    let read_as_conditional = |hints: &mut Hints| {
        *hints.entry_mut("ec_cond", 0) = vec![F128::ONE];
        hints.push("ec_cextends", vec![F128::ONE]);
    };
    let mut refused = vec![];
    let what = "K_1, a proof of this program, read as the step's conditional parent";
    e_forged(what, read_as_conditional, || e_step(kids, &es));
    refused.push(what);
    let what = "K_1 hinted as a proof of the third program and read as the conditional parent";
    with_forged_child_x(0, true, || e_forged(what, read_as_conditional, || e_step(kids, &es)));
    refused.push(what);
    let what = "K_1 hinted as a proof of the third program";
    with_forged_child_x(0, true, || super::tests::e_refused(what, e_step(kids, &es)));
    refused.push(what);
    let what = "the third program's seed hinted as the first program's";
    with_forged_xseed(GuestVersion::V1, || super::tests::e_refused(what, e_step(kids, &es)));
    refused.push(what);
    // With no child of the other program the other batch is off, and turning it off changes nothing.
    let (c2, p2) = with_x_off(|| e_made("the step with the other batch forced off", e_step(kids, &es)));
    assert!(p2.verify_economic(&c2));
    assert_eq!(
        refused,
        [
            "K_1, a proof of this program, read as the step's conditional parent",
            "K_1 hinted as a proof of the third program and read as the conditional parent",
            "K_1 hinted as a proof of the third program",
            "the third program's seed hinted as the first program's",
        ]
    );
}
