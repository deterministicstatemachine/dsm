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
//! (`reserve_vectors/vectors/sofi_creation.bin`), opened in the legs' creations chain over the setups' run, one child a
//! node: each leg's values node (mark 32, X) then its statement node (mark 33, T). The carry takes the chain's end in
//! the setups' run's place, opens the setups' fact and P's legs, and names W as its witness. Each chain node is held at
//! least about 10% under 2^19 memory cells and 1.5M words under 2^24; `the_legs_creations_chain_at_cores_worst_case`
//! measures the chain at ROUTE_MAX_LEGS escrow legs (`reserve_vectors/vectors/sofi_creation_escrow.bin`).
//!
//! `CA_ROWS=a,b` proves only those rows.
use aggregation::EconomicKind;
use aggregation::sofi::{CarryFactsWork, CarryWork, SofiWork, aggregate_sofi_work};

include!("common/sofi_carry_rows.rs");

/// The keyed owner's register (`reserve_vectors/vectors/sofi_route_owner.bin`) proven by the economic engine.
#[allow(dead_code, unused_imports)]
mod register {
    include!("common/sofi_register.rs");
}

const OWNER: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_owner.bin");
const KEYED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_keyed.bin");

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
        // The legs' creations chain over the setups' run: each leg's values (mark 32), then its statement (mark 33).
        let vs = vaults(&cr);
        let end = chain(name, &sr, &vs, setups_run);
        let pair_and_setups = [(fclaims, fproof), end];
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

/// The legs' creations chain at Core's worst case: ROUTE_MAX_LEGS legs, each an escrow vault (signed terms at Core's
/// largest, computed terms), over the setups' whole run of `m_route`. The chain's nodes read no object: X holds the
/// terms' first 68 bytes (class, token, Y) whatever their length (the successor read and the terms' run read the rest,
/// up to the 1 MiB cap), so the escrow legs are the chain's largest work. Every node is held at least about 10% under
/// 2^19 memory cells and 1.5M words under 2^24, and reported. A computed leg's values node proves, owing its consumer,
/// and its statement node is refused until a consumer clears it.
#[test]
fn the_legs_creations_chain_at_cores_worst_case() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let (_cr, _xr, sr, _parent, [_, _, setups_run], _) = runs(&f, "m_route");
    let [s0, s1, c0, c1] = ["e_signed0", "e_signed1", "e_computed0", "e_computed1"].map(|row| {
        let (c, verdict) = escrow_creation(row);
        assert_eq!(verdict, "accepted", "{row}");
        c
    });
    assert!(!s0.market && !s0.computed() && c0.computed() && c1.computed());
    // Two escrow legs of signed terms: the whole chain.
    let signed = ca::Vaults { pinned: pinned_set(), creations: vec![s0.clone(), s1.clone()] };
    let end = chain("worst signed", &sr, &signed, setups_run.clone());
    assert_eq!(end.0.economic.map(|e| e.kind), Some(EconomicKind::SofiCarryStatement));
    // Computed legs: each values node, first and second (the second over the first leg's statement node), proves and
    // owes its consumer; the statement node over it is refused.
    for (what, v, leg, child) in [
        ("worst computed", ca::Vaults { pinned: pinned_set(), creations: vec![c0.clone(), s1.clone()] }, 0, setups_run.clone()),
        ("worst computed", ca::Vaults { pinned: pinned_set(), creations: vec![s0.clone(), c1.clone()] }, 1, {
            let v = ca::Vaults { pinned: pinned_set(), creations: vec![s0.clone(), c1.clone()] };
            let (x, _, _) = chain_node(&sr, &v, 0, false, setups_run.clone()).expect("leg 0's values");
            chain_node(&sr, &v, 0, true, x).expect("leg 0's statement").0
        }),
    ] {
        let (x, st, ms) = chain_node(&sr, &v, leg, false, child).unwrap_or_else(|err| panic!("{what} values {leg}: {err}"));
        assert!(x.1.verify_sofi(&x.0));
        chain_gate(what, &format!("values {leg}"), &st, ms);
        assert!(chain_node(&sr, &v, leg, true, x).is_err(), "{what}: no statement node while the consumer is owed");
    }
}

/// Item 1 of the carry's creations: routes over a keyed owner's vaults (`reserve_vectors/vectors/sofi_route_keyed.bin`,
/// Core-realized), each leg's vault created by register O (`sofi_route_owner.bin`), whose steps the economic engine
/// proves from its faucet claim through both creations to carries owing nothing. Each leg's T is the real creation
/// step's statement: T's ten other fields are the step's own (`econ::sofi_step`), and T equals the anchors of the
/// owner's carry after the creation, as acceptance checks beside the carry. The chain and the carry prove over those
/// creations, and the carry's witness is W of the real T's.
#[test]
fn a_route_over_a_keyed_owners_vaults_binds_each_leg_to_its_proven_creation() {
    StableProver::init();
    let o = vector_fields(OWNER).expect("the owner's vector");
    let rows = ["o1", "o2", "o3", "o4", "o5"];
    assert_eq!(std::str::from_utf8(o["rows"]).unwrap(), rows.join(","));
    let carries: std::collections::BTreeMap<String, Proven> = register::carried_in(&o, &["o1"], &rows, &[]).into_iter().collect();
    let real = |row: &str, head: &[u8]| -> ca::Creation {
        let i = register::inputs(&o, row);
        let step = vault_step::econ::sofi_step(&i).unwrap_or_else(|e| panic!("{row}: the step: {}", e.0));
        let (m, sc) = (&step.manifest, &step.successor);
        let rest = [
            i.root_prev,
            step.witness.root,
            m.addr,
            sc.operation_digest,
            sc.c_dsm_plus,
            step.sign_digest,
            m.successor_addr,
            m.authority_position,
            m.authority_addr,
            m.witness_addr,
        ];
        let cr = ca::Creation::of_head(head, rest);
        assert_eq!(cr.values(), step.step_values, "{row}: X is the step's");
        assert_eq!(cr.statement(), vault_step::econ_sofi_program::sofi_statement(&step, &i.root_prev), "{row}: T is the step's");
        let k = carries[row].0.economic.expect("the owner's carry");
        assert_eq!((k.kind, k.owed), (EconomicKind::Carry, [0; 32]), "{row}: a carry owing nothing");
        assert_eq!(k.anchors, cr.statement(), "{row}: T is the anchors of the owner's carry after the creation");
        cr
    };
    let f = vector_fields(KEYED).expect("the keyed routes vector");
    assert_eq!(std::str::from_utf8(f["rows"]).unwrap(), "k_route,k_route_closure");
    let pinned: D32 = o["storage_set_id"].try_into().expect("32");
    assert_eq!(pinned, pinned_set(), "the network's pinned set");
    for name in ["k_route", "k_route_closure"] {
        let verdict = String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]).into_owned();
        assert_eq!(verdict, "realized", "{name}: Core's verdict");
        let (cr, xr, sr, parent, [claim_run, exercise_run, setups_run], _) = runs(&f, name);
        let creations = (0..cr.legs.len())
            .map(|i| {
                let row = std::str::from_utf8(f[format!("{name}_creation_row{i}").as_str()]).unwrap();
                real(row, f[format!("{name}_creation_head{i}").as_str()])
            })
            .collect();
        let vs = ca::Vaults { pinned, creations };
        let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
        let (fclaims, fproof, fs) = aggregate_sofi_work::<StableProver>(&[claim_run, exercise_run], SofiWork::CarryFacts(&fw))
            .unwrap_or_else(|err| panic!("{name}: the carry's facts: {err}"));
        eprintln!("CA {name:16} facts: committed={} memory={} margin={}", fs.total_committed, fs.memory_used, GATE - fs.total_committed);
        #[cfg(feature = "econ-unify")]
        let setups_kept = setups_run.clone();
        let end = chain(name, &sr, &vs, setups_run);
        #[cfg(feature = "econ-unify")]
        let (fclaims_kept, fproof_kept, end_kept) = (fclaims.clone(), fproof.clone(), end.clone());
        let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized: true, children: [0, 1] };
        let want = ca::check(&cr, &xr, &sr, &vs, &parent, true).unwrap_or_else(|why| panic!("{name}: {why}"));
        let t = std::time::Instant::now();
        let (claims, proof, s) = aggregate_sofi_work::<StableProver>(&[(fclaims, fproof), end], SofiWork::Carry(&work))
            .unwrap_or_else(|err| panic!("{name}: the carry: {err}"));
        assert!(proof.verify_sofi(&claims), "{name}: the carry verifies");
        let st = claims.economic.expect("the carry's statement");
        assert_eq!(st.witness, want.witness, "{name}: W");
        assert_eq!(st.witness, ca::creations_digest(&vs), "{name}: W names each leg's real T");
        assert_eq!((st.root, st.history, st.owed), (want.root, want.history, want.owed), "{name}");
        assert!(s.total_committed < GATE, "{name}: the carry's words");
        eprintln!(
            "CA {name:16} carry: committed={} prove_ms={} memory={} margin={}",
            s.total_committed,
            t.elapsed().as_millis(),
            s.memory_used,
            GATE - s.total_committed
        );
        // Measurement only (econ-unify): the carry verifying the trader's parent carry as a third recursion child of
        // the one bytecode. The route's trader has no proven register in these vectors, so the child here is a real V2
        // carry of another register (O's K_1): its verification costs what the trader's would (the node verifies every
        // child; the slot's comparisons are a few dozen instructions). Named as the trader's parent (ca_pchild), it is
        // refused by the program's comparisons: another register, root and history.
        #[cfg(feature = "econ-unify")]
        {
            let pf = &(fclaims_kept.clone(), fproof_kept.clone());
            let kids = [pf.clone(), end_kept.clone(), carries["o1"].clone()];
            let t = std::time::Instant::now();
            let (c3, p3, s3) = aggregate_sofi_work::<StableProver>(&kids, SofiWork::Carry(&work))
                .unwrap_or_else(|err| panic!("{name}: the carry with a third child: {err}"));
            assert!(p3.verify_sofi(&c3), "{name}: the carry with a third child verifies");
            assert_eq!(c3.economic, Some(st), "{name}: the same statement");
            eprintln!(
                "UNIFY {name:16} carry + parent child (unread): committed={} prove_ms={} memory={} margin={} cells_margin_2^20={}",
                s3.total_committed,
                t.elapsed().as_millis(),
                s3.memory_used,
                GATE as i64 - s3.total_committed as i64,
                (1i64 << 20) - s3.memory_used as i64
            );
            // Where the parent child fits instead: the first leg's values node (one child, the setups' run, whose fact
            // it opens: the history, network, G, DevID and p the parent is held to) with the parent as a second child.
            let w = aggregation::sofi::CarryChainWork { setups: &sr, vaults: &vs, leg: 0, child: 0 };
            let t = std::time::Instant::now();
            let (_, _, sx) = aggregate_sofi_work::<StableProver>(&[setups_kept.clone(), carries["o1"].clone()], SofiWork::CarryValues(&w))
                .unwrap_or_else(|err| panic!("{name}: values 0 with a second child: {err}"));
            eprintln!(
                "UNIFY {name:16} values 0 + parent child (unread): committed={} prove_ms={} memory={} margin={} cells_margin_2^20={}",
                sx.total_committed,
                t.elapsed().as_millis(),
                sx.memory_used,
                GATE as i64 - sx.total_committed as i64,
                (1i64 << 20) - sx.memory_used as i64
            );
            let named = aggregation::sofi::with_trader_parent(2, || aggregate_sofi_work::<StableProver>(&kids, SofiWork::Carry(&work)));
            assert_eq!(named.err(), Some(aggregation::AggregateError::ProvingFailed), "{name}: another register's carry named as the trader's parent is refused");
            eprintln!("UNIFY {name:16} another register's carry named as the trader's parent: refused (ProvingFailed)");
        }
    }
}
