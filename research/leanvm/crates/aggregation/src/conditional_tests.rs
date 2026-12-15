//! Research build (S2): a step of the second program extending a conditional carry of the third (mark 18), which
//! it names by the parent's statement digest under the third program's seed and does not verify. The parent here is
//! a statement made for the test (the ladder that discharges a carry to owing nothing is not built), so acceptance's
//! check beside the step, [`super::conditional::names_conditional_parent`], refuses it: it is no proof of the third
//! program. The refusals are the program's: each forged parent cell is put to the guest with the node's own checks
//! passed.
use super::conditional::{names_conditional_parent, with_conditional_parent};
use super::error::AggregateError;
use super::hints::{FORGE, Hints};
use super::*;
use isa::Prover;
use lean_vm_core::StableProver;
use primitives::field::F128;

const ECONOMIC_VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");

#[test]
fn a_step_names_a_conditional_parent_by_its_digest_under_the_third_program() {
    StableProver::init();
    let fields = vault_step::econ::vector_fields(ECONOMIC_VECTOR).expect("the vector");
    let [a, _] = vault_step::econ::vector_steps(&fields).expect("two steps");
    let debit = vault_step::econ::debit_step(&a).expect("Core's step at 2");
    let c = &debit.claim;
    let step = EconomicStep { step: EconomicStepKind::Debit(debit.clone()), position_prev: a.position_prev, root_prev: a.root_prev };
    assert_eq!(a.position_prev, 1);
    // A proof whose deferred points stand in for a proof of the third program's (both programs are 2^19 long).
    let steps = vault_step::fixture::chain(11, 2);
    let vs = VaultStep { witness: steps[0].witness.clone(), r_prev: steps[0].r_prev };
    let (_, stand, _) = aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, std::slice::from_ref(&vs), None)
        .expect("a vault step");
    let parent = EconomicStatement {
        kind: EconomicKind::SofiCarry,
        position: 1,
        network: c.storage_set_id,
        genesis: c.genesis,
        device: c.device,
        root_prev: [0x08; 32],
        root: a.root_prev,
        claim_prev: [0x12; 32],
        operation: [0x16; 32],
        anchors: [0x20; 32],
        manifest: [0x22; 32],
        authority: [0x24; 32],
        claim: [0x30; 32],
        history: [0x34; 32],
        ..EconomicStatement::default()
    };
    let named = EconomicClaims { claims: AggregateClaims::default(), economic: Some(parent) };
    let node = || {
        with_conditional_parent((named.clone(), stand.clone()), || {
            aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step))
                .map(|(claims, proof, _)| (claims, proof))
        })
    };
    let t = std::time::Instant::now();
    let (claims, proof) = node().expect("a step extending a conditional carry");
    eprintln!("S2 the step over a conditional parent: {} ms", t.elapsed().as_millis());
    assert!(proof.verify_economic(&claims), "the step verifies");
    let s = claims.economic.expect("the step");
    assert_eq!(s.parent, stand.commitment_of(GuestVersion::V3, &named.claims, Some(&parent)), "the parent's digest under the third program");
    assert_ne!(s.parent, stand.commitment_of(GuestVersion::V2, &named.claims, Some(&parent)), "not under the second's");
    assert_eq!((s.kind, s.position, s.claim_prev, s.anchors, s.history), (EconomicKind::Step, 2, parent.claim, parent.authority, parent.history));
    assert!(!names_conditional_parent(&claims, &(named.clone(), stand.clone())), "acceptance: no proof of the third program");

    // Still owing, another mark, another root or position, another register: refused by the program.
    let mut refused = vec![];
    for (what, cell, value) in [
        ("a parent still owing", 32, F128::from(1u128)),
        ("a parent of mark 3 named as conditional", 0, F128::from(3u128)),
        ("a parent at another root", 10, F128::from(5u128)),
        ("a parent at another position", 1, F128::from(7u128)),
        ("a parent of another register", 4, F128::from(9u128)),
    ] {
        FORGE.with(|forge| {
            *forge.borrow_mut() = Some(Box::new(move |hints: &mut Hints| {
                hints.entry_mut("ec_cparent", 0)[cell] = value;
            }))
        });
        assert_eq!(node().err(), Some(AggregateError::ProvingFailed), "{what}");
        refused.push(what);
    }
    // Told there is no conditional parent: the step has no carry child and is refused.
    FORGE.with(|forge| {
        *forge.borrow_mut() = Some(Box::new(|hints: &mut Hints| {
            *hints.entry_mut("ec_cond", 0) = vec![F128::from(0u128)];
            hints.push("ec_extends", vec![F128::from(1u128)]);
        }))
    });
    assert!(node().is_err(), "a conditional parent read as a carry child");
    refused.push("a conditional parent read as a carry child");
    assert_eq!(
        refused,
        [
            "a parent still owing",
            "a parent of mark 3 named as conditional",
            "a parent at another root",
            "a parent at another position",
            "a parent of another register",
            "a conditional parent read as a carry child",
        ]
    );
    // Owing something, it is not offered at all: the step has no parent and is refused.
    let owing = EconomicClaims { economic: Some(EconomicStatement { owed: [1; 32], ..parent }), ..named.clone() };
    let r = with_conditional_parent((owing, stand.clone()), || {
        aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step))
    });
    assert_eq!(r.err(), Some(AggregateError::ProvingFailed), "a conditional parent owing facts");
}
