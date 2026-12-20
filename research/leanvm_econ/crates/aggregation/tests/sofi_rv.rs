//! Research build: SoFi route validation (`reserve_vectors/vectors/sofi_rv.bin`, each row built with Core's `Swap` and
//! `Route` builders and given Core's `route_validation`), proven through the third program's node
//! (`aggregation::sofi::rv`, mark 40) to F_rv: F's identity, Core's verdict, conformance item 6, item 5's cell (zero,
//! AttemptLive pending) and FP_in over the facts taken. Each row's facts are the other pieces' references over its
//! bytes (piece 4's F_val, mark 21's setups' fact, the closure's membership). Every row with a verdict proves, with all
//! its facts and, for an Invalid, with each source of it alone; every row without one has no proof. Each proof is held
//! under 2^24 committed words (no signature in it).
//!
//! `RV_ROWS=a,b` proves only those rows.
use aggregation::AggregateError;
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_rv_program::{self as rv, rule, RvIn};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_rv.bin");
const GATE: usize = 1 << 24;

/// One case proven: (proofs, worst committed words).
fn prove(tag: &str, x: &RvIn, fid: &[u8; 32]) -> (usize, usize) {
    let (r, out) = aggregation::sofi::rv::<StableProver>(x, fid).unwrap_or_else(|e| panic!("{tag}: {e:?}"));
    assert_eq!(Some(r.valid), rule(x), "{tag}: the proof states the rule's verdict");
    assert_eq!(r.item6, rv::item6(x), "{tag}: the proof states item 6 as the facts give it");
    for (claims, proof) in &out.proofs {
        assert!(proof.verify_sofi(claims), "{tag} verifies");
        assert!(!proof.verify_economic(claims), "{tag}: the second program's verifier refuses it");
    }
    let mut worst = 0;
    for (s, _) in &out.stats {
        assert!(s.total_committed < GATE, "{tag}: {} committed words", s.total_committed);
        worst = worst.max(s.total_committed);
    }
    let run = out.run().0.economic.expect("a statement");
    assert_eq!(run.kind, aggregation::EconomicKind::SofiRvSegment);
    assert_eq!((run.device[0], run.device[16]), (1, 1), "{tag}: one segment, the whole piece");
    assert_eq!(run.genesis, r.fact(), "{tag}: the proof states F_rv");
    (out.proofs.len(), worst)
}

#[test]
fn every_route_validation_row_with_a_verdict_proves_to_cores_and_none_without() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("RV_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(names.len(), 22);
    let (mut worst_all, mut proved, mut refused) = (0, 0, vec![]);
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let r = rv::row(&f, name).unwrap_or_else(|e| panic!("{name}: {e}"));
        let x = r.input;
        let Some(verdict) = rule(&x) else {
            let e = aggregation::sofi::rv::<StableProver>(&x, &r.fid).err();
            assert!(matches!(e, Some(AggregateError::InvalidInput(_))), "{name}: no proof without a verdict");
            eprintln!("RV {name:22} no verdict: refused before proving; Core: {}", r.verdict);
            refused.push(name.clone());
            continue;
        };
        assert_eq!(r.verdict, if verdict { "valid" } else { "invalid" }, "{name}: the rule is Core's");
        if x.member == Some(false) {
            // Piece 4 takes the parent bit too: its F_val notes ParentReferenceNotInClosure (code 5) when nothing before
            // it fires.
            assert_eq!(x.val, Some((false, vault_step::sofi_val_program::code::PARENT_NOT_IN_CLOSURE)), "{name}: F_val's reason");
        }
        let mut cases = vec![("all", x)];
        if !verdict {
            if x.val.is_some_and(|(v, _)| !v) {
                cases.push(("F_val alone", RvIn { val: x.val, ..Default::default() }));
            }
            if x.setups.is_some_and(|s| s.validation_invalid) {
                cases.push(("setups alone", RvIn { setups: x.setups, ..Default::default() }));
            }
            if x.member == Some(false) {
                cases.push(("member alone", RvIn { member: x.member, ..Default::default() }));
            }
        }
        for (what, c) in cases {
            let tag = format!("{name}/{what}");
            let started = std::time::Instant::now();
            let (proofs, worst) = prove(&tag, &c, &r.fid);
            proved += 1;
            worst_all = worst_all.max(worst);
            eprintln!(
                "RV {tag:34} verdict={} item6={} proofs={proofs} worst={worst} margin={} ms={} Core={} ({})",
                if verdict { "valid" } else { "invalid" },
                rv::item6(&c),
                GATE - worst,
                started.elapsed().as_millis(),
                r.verdict,
                r.reason
            );
        }
    }
    if only.is_none() {
        // rv_parent_ref's F_val is invalid too (piece 4 takes the parent bit), so it proves alone as well.
        assert_eq!(proved, 28);
        assert_eq!(refused, ["rv_late", "rv_no_setup", "rv_setup_sig", "rv_no_lineage", "rv_no_pb"]);
    }
    eprintln!("RV proved={proved} refused={refused:?} worst={worst_all} margin={}", GATE - worst_all);
}
