//! Research build: the SoFi conditional carry (mark 18, `guests/sofi_carry.py`) over Core-built two-leg routes
//! (`reserve_vectors/vectors/sofi_route.bin`), proven through the third program's node from three whole runs: F_claim
//! (mark 16), the exercise at the first leg's attempt cell (mark 20) and the setups the validation fetches (mark 21).
//!
//! Rows: `m_route` and `m_route_closure` (Core realized): each run proves, and the carry proves over them, stating
//! what `sofi_carry_program::check` states (the root after C_q's realize root, the history root with q's leaf, owed
//! never zero). `m_shared_setup` (Core: conformance Invalid by item 7, resolution Invalid): an Invalid position
//! installs nothing, so no carry is made; the reference refuses it by name and nothing is proven. Every proof is held
//! under 2^24 committed words, each that verifies a signature at Core's signature bound (16,830 WOTS chain steps).
//!
//! Each leg's vault is bound to its creation (S1b): the creations Core accepted of the route's two vaults
//! (`reserve_vectors/vectors/sofi_creation.bin`), T and X opened in the setups and legs' vaults node (mark 32, over the
//! setups' run), which the carry takes in the setups' run's place; W is the carry's witness.
//!
//! `CA_ROWS=a,b` proves only those rows.
use aggregation::EconomicKind;
use aggregation::sofi::{CarryFactsWork, CarryVaultsWork, CarryWork, SofiWork, aggregate_sofi_work};

include!("common/sofi_carry_rows.rs");

#[test]
fn a_realized_route_proves_its_carry_and_an_invalid_one_has_none() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("CA_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(names, ["m_route", "m_route_closure", "m_shared_setup"]);
    let mut worst_all = 0;
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let verdict = String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]).to_lowercase();
        let (cr, xr, sr, parent, kids, worst) = runs(&f, name);
        worst_all = worst_all.max(worst);
        let realized = verdict.contains("realized");
        // The carry's facts: F_claim's run and the exercise's.
        let [claim_run, exercise_run, setups_run] = kids;
        let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
        let t = std::time::Instant::now();
        let (fclaims, fproof, fs) = aggregate_sofi_work::<StableProver>(&[claim_run, exercise_run], SofiWork::CarryFacts(&fw))
            .unwrap_or_else(|err| panic!("{name}: the carry's facts: {err}"));
        let fms = t.elapsed().as_millis();
        assert!(fproof.verify_sofi(&fclaims), "{name}: the carry's facts verify");
        assert_eq!(fclaims.economic.map(|e| e.kind), Some(EconomicKind::SofiCarryFacts), "{name}");
        assert!(fs.total_committed < GATE, "{name}: the facts node's words {}", fs.total_committed);
        worst_all = worst_all.max(fs.total_committed);
        eprintln!("CA {name:16} facts: committed={} prove_ms={fms} memory={} margin={}", fs.total_committed, fs.memory_used, GATE - fs.total_committed);
        // The setups and the legs' vaults (mark 32): the setups' run, each leg's vault bound to its creation.
        let vs = vaults(&cr);
        let vw = CarryVaultsWork { claim: &cr, setups: &sr, vaults: &vs, child: 0 };
        let t = std::time::Instant::now();
        let (vclaims, vproof, vst) = aggregate_sofi_work::<StableProver>(&[setups_run], SofiWork::CarryVaults(&vw))
            .unwrap_or_else(|err| panic!("{name}: the setups and legs' vaults: {err}"));
        let vms = t.elapsed().as_millis();
        assert!(vproof.verify_sofi(&vclaims), "{name}: the vaults node verifies");
        // W at cells 26 and 27: the statement's `parent` field in the carry layout.
        assert_eq!(vclaims.economic.map(|e| (e.kind, e.parent)), Some((EconomicKind::SofiCarryVaults, ca::creations_digest(&vs))), "{name}");
        assert!(vst.total_committed < GATE, "{name}: the vaults node's words {}", vst.total_committed);
        worst_all = worst_all.max(vst.total_committed);
        eprintln!("CA {name:16} vaults: committed={} prove_ms={vms} memory={} margin={}", vst.total_committed, vst.memory_used, GATE - vst.total_committed);
        let pair_and_setups = [(fclaims, fproof), (vclaims, vproof)];
        let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized, children: [0, 1] };
        if name == "m_shared_setup" {
            assert!(verdict.contains("invalid"), "{name}: Core's verdict {verdict}");
            assert_eq!(ca::check(&cr, &xr, &sr, &vs, &parent, false), Err("an Invalid position has no carry"), "{name}");
            assert!(aggregate_sofi_work::<StableProver>(&pair_and_setups, SofiWork::Carry(&work)).is_err(), "{name}: no carry is made");
            eprintln!("CA {name:16} carry refused, no proof ({verdict})");
            continue;
        }
        assert!(realized, "{name}: Core's verdict {verdict}");
        let want = ca::check(&cr, &xr, &sr, &vs, &parent, true).unwrap_or_else(|why| panic!("{name}: {why}"));
        let t = std::time::Instant::now();
        let (claims, proof, s) = aggregate_sofi_work::<StableProver>(&pair_and_setups, SofiWork::Carry(&work)).unwrap_or_else(|err| panic!("{name}: the carry: {err}"));
        let ms = t.elapsed().as_millis();
        assert!(proof.verify_sofi(&claims), "{name}: the carry verifies");
        assert!(!proof.verify_economic(&claims), "{name}: the second program's verifier refuses it");
        let st = claims.economic.expect("the carry's statement");
        assert_eq!(st.kind, EconomicKind::SofiCarry);
        assert_eq!(
            (st.position, st.network, st.genesis, st.device, st.root_prev, st.root, st.claim_prev, st.operation),
            (want.position, want.network, want.genesis, want.device, want.root_prev, want.root, want.claim_prev, want.operation),
            "{name}"
        );
        assert_eq!(
            (st.anchors, st.manifest, st.authority, st.claim, st.owed, st.history),
            (want.anchors, want.manifest, want.authority, want.claim, want.owed, want.history),
            "{name}"
        );
        assert_eq!(st.root, cr.realize_root, "{name}: the root after is C_q's realize root");
        assert_eq!(st.witness, want.witness, "{name}: W");
        assert_eq!(st.witness, ca::creations_digest(&vs), "{name}: W names each leg's creation");
        assert_ne!(st.owed, [0; 32], "{name}: the ladder's facts are owed");
        assert_eq!((st.parent, st.proof, st.keys, st.proof_prev), ([0; 32], [0; 32], [0; 32], [0; 32]), "{name}");
        eprintln!("CA {name:16} carry: committed={} memory={} rows={:?}", s.total_committed, s.memory_used, s.table_heights);
        assert!(s.total_committed < GATE, "{name}: the carry's words");
        worst_all = worst_all.max(s.total_committed);
        eprintln!("CA {name:16} carry: committed={} prove_ms={ms} memory={} margin={}", s.total_committed, s.memory_used, GATE - s.total_committed);
    }
    eprintln!("CA worst at the bound: {worst_all}, under 2^24 by {}", GATE.saturating_sub(worst_all));
}
