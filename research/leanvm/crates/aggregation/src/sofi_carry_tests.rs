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
    let vs = vaults(&cr);
    let vs2 = vaults(&cr2);
    // The legs' creations chain, every node's reference checks skipped: the chain's end, or the first refusal.
    let chain_of = |s: &sp::Resolved, v: &ca::Vaults, run: Proven| {
        let mut at = run;
        for leg in 0..v.creations.len() {
            for statement in [false, true] {
                at = unchecked(|| chain_node(s, v, leg, statement, at.clone()))?.0;
            }
        }
        Ok::<Proven, AggregateError>(at)
    };
    let vn = chain_of(&sr, &vs, s_run.clone()).expect("m_route's chain proves");
    let vn2 = chain_of(&sr2, &vs2, s_run2.clone()).expect("m_shared_setup's chain proves");
    let carry_with = |c: &cp::Resolved, x: &xp::Resolved, s: &sp::Resolved, v: &ca::Vaults, p: &Parent, kids: [Proven; 2]| {
        let w = CarryWork { claim: c, exercise: x, setups: s, vaults: v, parent: p, realized: true, children: [0, 1] };
        unchecked(|| aggregate_sofi_work::<StableProver>(&kids, SofiWork::Carry(&w)))
    };
    let carry = |c: &cp::Resolved, x: &xp::Resolved, s: &sp::Resolved, p: &Parent, kids: [Proven; 2]| {
        let v = if std::ptr::eq(s, &sr2) { &vs2 } else { &vs };
        carry_with(c, x, s, v, p, kids)
    };

    // An Invalid position (conformance Invalid by item 7, Core's m_shared_setup): no carry.
    assert_eq!(ca::check(&cr2, &xr2, &sr2, &vs2, &parent2, true), Err("an Invalid position has no carry"));
    assert!(matches!(carry(&cr2, &xr2, &sr2, &parent2, [pair2.clone(), vn2.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("an Invalid position has no carry");

    // The setups of another position beside this one's facts.
    let why = ca::check(&cr, &xr, &sr2, &vs, &parent, true).unwrap_err();
    assert!(matches!(carry(&cr, &xr, &sr2, &parent, [pair.clone(), vn2.clone()]), Err(AggregateError::ProvingFailed)));
    eprintln!("CAF another position's setups: {why}");
    refused.push(why);

    // A parent whose history is not the one the setups were read under.
    let mut other = parent.clone();
    other.history = [0x77; 32];
    assert_eq!(ca::check(&cr, &xr, &sr, &vs, &other, true), Err("the parent's history is not the one the setups were read under"));
    assert!(matches!(carry(&cr, &xr, &sr, &other, [pair.clone(), vn.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("the parent's history is not the one the setups were read under");

    // An authority fact of another key.
    let mut other = parent.clone();
    other.authority.key[0] ^= 1;
    assert_eq!(ca::check(&cr, &xr, &sr, &vs, &other, true), Err("the authority fact is not of F's key for this register"));
    assert!(matches!(carry(&cr, &xr, &sr, &other, [pair.clone(), vn.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("the authority fact is not of F's key for this register");

    // Leaf q already written under the parent's history (the siblings of another position).
    let mut other = parent.clone();
    other.siblings[0] = [0x55; 32];
    assert_eq!(ca::check(&cr, &xr, &sr, &vs, &other, true), Err("leaf q is not empty under the parent's history"));
    assert!(matches!(carry(&cr, &xr, &sr, &other, [pair.clone(), vn.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("leaf q is not empty under the parent's history");

    // A leg's vault bound to a creation Core refuses at genesis acceptance (the creation step proves each: it does not
    // check generation, status or storage set): the leg's values node is refused. The creation of the leg on the routes
    // vector's vault 0 replaced.
    let j0 = vs.creations.iter().position(|c| c.vault_id() == creation("c_route0").0.vault_id()).expect("a leg on vault 0");
    for (row, why) in [
        ("c_generation", "the vault's genesis is not generation zero (Core: NotGenerationZero)"),
        ("c_paused", "the vault's genesis is not active (Core: NotActive)"),
        ("c_other_set", "the vault's genesis is not pinned to the network's set (Core: NotThePinnedSet)"),
    ] {
        let (bad, verdict) = creation(row);
        eprintln!("CAF {row}: Core's genesis verdict {verdict}");
        let mut v = vs.clone();
        v.creations[j0] = bad;
        assert_eq!(ca::check(&cr, &xr, &sr, &v, &parent, true), Err(why), "{row}");
        assert_eq!(ca::check_creation(&v.creations[j0], &v.pinned), Err(why), "{row}");
        assert!(matches!(chain_of(&sr, &v, s_run.clone()), Err(AggregateError::ProvingFailed)), "{row}");
        refused.push(why);
    }
    // Another vault's creation at the leg: the chain proves (it is a creation Core accepted), and the carry, comparing
    // P's legs with the chain's vaults, is refused.
    let (other, _) = creation("c_route1");
    let mut v = vs.clone();
    v.creations[j0] = other;
    assert_eq!(ca::check(&cr, &xr, &sr, &v, &parent, true), Err("a leg's vault is not its creation's"));
    let wrong = chain_of(&sr, &v, s_run.clone()).expect("a chain of creations Core accepted proves");
    assert!(matches!(carry_with(&cr, &xr, &sr, &v, &parent, [pair.clone(), wrong]), Err(AggregateError::ProvingFailed)));
    refused.push("a leg's vault is not its creation's");
    // A creation whose X is not laid out as the creation step lays it (its state's owner not X's): the program takes
    // the state's owner from X's own cells, so the T it opens is not this one's; the reference refuses it by name.
    let mut v = vs.clone();
    v.creations[j0].body[220] ^= 1;
    assert_eq!(ca::check(&cr, &xr, &sr, &v, &parent, true), Err("X is not laid out as a creation's values"));

    // And the honest carry over the same children proves.
    assert!(carry(&cr, &xr, &sr, &parent, [pair, vn]).is_ok(), "m_route's carry proves");
    assert_eq!(
        refused,
        [
            "the exercise's F or P is not the claim's",
            "an Invalid position has no carry",
            "the setups are not the ones P's legs name",
            "the parent's history is not the one the setups were read under",
            "the authority fact is not of F's key for this register",
            "leaf q is not empty under the parent's history",
            "the vault's genesis is not generation zero (Core: NotGenerationZero)",
            "the vault's genesis is not active (Core: NotActive)",
            "the vault's genesis is not pinned to the network's set (Core: NotThePinnedSet)",
            "a leg's vault is not its creation's",
        ]
    );
}
