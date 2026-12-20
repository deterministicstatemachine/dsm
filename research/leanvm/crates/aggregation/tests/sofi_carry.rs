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
        // Cells 26-27: the chain's link products (S1c); a route of market legs has no computed leg, so 1 and 1.
        let one = primitives::field::F128::new(1, 0);
        assert_eq!(st.parent, want.links, "{name}: the link products");
        assert_eq!(st.parent, ca::d32_of(one, one), "{name}: no computed leg, no link");
        assert_eq!((st.proof, st.keys), ([0; 32], [0; 32]), "{name}");
        assert_eq!(st.proof_prev, want.anchor, "{name}: the ladder's anchor at cells 14-15");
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
        let (cr, xr, sr, parent, [claim_run, exercise_run, setups_run], worst_runs) = runs(&f, name);
        eprintln!("CA {name:16} runs: worst {worst_runs} committed words at the bound, margin {}", GATE - worst_runs);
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
        let setups_kept = setups_run.clone();
        let end = chain(name, &sr, &vs, setups_run);
        #[cfg(feature = "econ-unify")]
        let (fclaims_kept, fproof_kept, end_kept) = (fclaims.clone(), fproof.clone(), end.clone());
        #[cfg(not(feature = "econ-unify"))]
        let facts_kept = (fclaims.clone(), fproof.clone());
        let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized: true, children: [0, 1] };
        let want = ca::check(&cr, &xr, &sr, &vs, &parent, true).unwrap_or_else(|why| panic!("{name}: {why}"));
        let t = std::time::Instant::now();
        let (claims, proof, s) = aggregate_sofi_work::<StableProver>(&[(fclaims, fproof), end], SofiWork::Carry(&work))
            .unwrap_or_else(|err| panic!("{name}: the carry: {err}"));
        assert!(proof.verify_sofi(&claims), "{name}: the carry verifies");
        #[cfg(not(feature = "econ-unify"))]
        let v3_carry = (claims.clone(), proof.clone());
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
        #[cfg(not(feature = "econ-unify"))]
        cross::measure(name, &o, &carries, &sr, &vs, &cr, &xr, &parent, setups_kept, facts_kept, v3_carry);
    }
}

/// Each economic program keeps its own bytecode; a node verifies a child of the other program inside the recursion,
/// batching its claims on the other bytecode in a second claim the root checks natively. Each case a forged prover
/// could try is refused by a constraint of the program (forged hints) or by the root.
#[cfg(not(feature = "econ-unify"))]
mod cross {
    use super::*;
    use aggregation::cross::{with_forced_conditional, with_forged_child_cross, with_forged_child_x, with_pcheck_forged_off, with_forged_xseed, with_moved_cross_point, with_x_off, bytes_without_cross};
    use aggregation::sofi::{CarryChainWork, with_trader_parent};
    use aggregation::{AggregateError, AggregateProof, EconomicStep, EconomicStepKind, GuestVersion, OutputClaims, aggregate_economic};

    type Kept = std::collections::BTreeMap<String, Proven>;

    fn report(what: &str, s: &isa::Stats, ms: u128) {
        eprintln!(
            "CROSS {what:60} committed={:>9} margin={:>9} memory={:>7} ({:.1}% under 2^19 cells) prove_ms={ms}",
            s.total_committed,
            GATE as i64 - s.total_committed as i64,
            s.memory_used,
            100.0 * ((1usize << 19) as f64 - s.memory_used as f64) / (1usize << 19) as f64,
        );
    }

    fn refused<T>(what: &str, out: Result<T, AggregateError>) {
        assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{what}: refused by the program's constraints");
        eprintln!("CROSS refused by constraint: {what}");
    }

    /// The register O's step after its faucet claim (o2), from its carry K_1: today's shape, and with the route's
    /// conditional carry (a proof of the third program) as a second child the step verifies inside its recursion.
    fn step_o2(o: &Fields, kids: &[Proven]) -> Result<(Proven, isa::Stats, u128), AggregateError> {
        let i = super::register::inputs(o, "o2");
        let kind = std::str::from_utf8(super::register::field(o, "o2", "kind")).unwrap();
        let t = std::time::Instant::now();
        let out = match kind {
            "create" => {
                let policy = super::register::field(o, "o2", "policy");
                let step = vault_step::econ::create_step(&i, policy).expect("o2's creation");
                let node = EconomicStep { step: EconomicStepKind::Create(step, i.witness), position_prev: i.position_prev, root_prev: i.root_prev };
                aggregate_economic::<StableProver>(kids, vec![], vec![], None, OutputClaims::All, 1, &[], Some(&node))
            }
            _ => {
                let step = vault_step::econ::sofi_step(&i).expect("o2's SoFi step");
                let node = EconomicStep { step: EconomicStepKind::Sofi(step, i.witness), position_prev: i.position_prev, root_prev: i.root_prev };
                aggregate_economic::<StableProver>(kids, vec![], vec![], None, OutputClaims::All, 1, &[], Some(&node))
            }
        }?;
        Ok(((out.0, out.1), out.2, t.elapsed().as_millis()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn measure(
        name: &str,
        o: &Fields,
        carries: &Kept,
        sr: &sp::Resolved,
        vs: &ca::Vaults,
        cr: &cp::Resolved,
        xr: &xp::Resolved,
        parent: &Parent,
        setups_run: Proven,
        facts: Proven,
        v3_carry: Proven,
    ) {
        let k1 = carries["o1"].clone();
        let k1s = k1.0.economic.expect("O's K_1");
        // ---- the second program: a step verifying a child of the third ----
        let ((c, p), s, ms) = step_o2(o, std::slice::from_ref(&k1)).expect("o2 over K_1");
        assert!(p.verify_economic(&c));
        report(&format!("{name} V2 o2 step over K_1 (today's shape)"), &s, ms);
        let both = [k1.clone(), v3_carry.clone()];
        let ((c2, p2), s2, ms2) = step_o2(o, &both).expect("o2 over K_1 with the V3 carry as a child");
        assert!(p2.verify_economic(&c2), "{name}: a V2 proof with a V3 child verifies at the root, both claims checked");
        assert_eq!(c2.economic, c.economic, "{name}: the same step");
        report(&format!("{name} V2 o2 step over K_1 + V3 carry child (other batch on)"), &s2, ms2);
        // A V2 proof whose other claim is moved, or left out, is no proof.
        assert!(!with_moved_cross_point(&p2).verify_economic(&c2), "{name}: a moved other claim is refused at the root");
        assert!(AggregateProof::from_bytes_of(GuestVersion::V2, &bytes_without_cross(&p2)).is_none(), "{name}: no other claim, no proof");
        assert!(AggregateProof::from_bytes_of(GuestVersion::V2, &p2.to_bytes()).is_some_and(|q| q.verify_economic(&c2)));
        assert!(!p2.verify_sofi(&c2), "{name}: the third program's verifier refuses a V2 proof");
        // Forged children, each refused by the program's own constraints.
        refused(&format!("{name}: the V3 carry hinted as a proof of this program"), with_forged_child_x(1, false, || step_o2(o, &both)));
        refused(&format!("{name}: K_1 (a V2 carry) hinted as a proof of the other program"), with_forged_child_x(0, true, || step_o2(o, &both)));
        refused(&format!("{name}: a child of the other program with the other batch off"), with_x_off(|| step_o2(o, &both)));
        refused(
            &format!("{name}: the other program's seed hinted as a third program's (V1's)"),
            with_forged_xseed(GuestVersion::V1, || step_o2(o, &both)),
        );
        refused(
            &format!("{name}: a V3 carry of another register, position and root as the step's conditional parent"),
            with_forced_conditional(1, || step_o2(o, &both)),
        );
        let moved = (v3_carry.0.clone(), with_moved_cross_point(&v3_carry.1));
        assert_eq!(step_o2(o, &[k1.clone(), moved]).err(), Some(AggregateError::InvalidChild), "{name}: a moved other claim is no child");
        refused(
            &format!("{name}: a V3 child's other claim hinted moved"),
            with_forged_child_cross(1, || step_o2(o, &both)),
        );
        // The cost of a step's parent being of the other program: O's faucet step (position 0, no parent) alone, with
        // one child of this program, and with one of the other (the V3 carry). A step over a conditional parent is a
        // step over one child of the other program: its cost is a step over its carry's, less the first delta, plus
        // the second.
        let i1 = super::register::inputs(o, "o1");
        let faucet = vault_step::econ::faucet_step(&i1, super::register::field(o, "o1", "release")).expect("O's faucet claim");
        let fnode = EconomicStep { step: EconomicStepKind::Faucet(faucet), position_prev: 0, root_prev: i1.root_prev };
        for (what, kids) in [("no child", vec![]), ("one V2 child (K_1)", vec![k1.clone()]), ("one V3 child (the carry)", vec![v3_carry.clone()])] {
            let t = std::time::Instant::now();
            let (fc, fp, fs) = aggregate_economic::<StableProver>(&kids, vec![], vec![], None, OutputClaims::All, 1, &[], Some(&fnode))
                .unwrap_or_else(|e| panic!("{name}: the faucet step with {what}: {e}"));
            assert!(fp.verify_economic(&fc));
            report(&format!("{name} V2 faucet step, {what}"), &fs, t.elapsed().as_millis());
        }
        // ---- the third program: the first leg's values node verifying the trader's parent, a V2 carry ----
        let w = CarryChainWork { setups: sr, vaults: vs, leg: 0, child: 0 };
        let kids = [setups_run.clone(), k1.clone()];
        let t = std::time::Instant::now();
        let x0 = with_trader_parent(1, k1s, || aggregate_sofi_work::<StableProver>(&kids, SofiWork::CarryValues(&w)))
            .unwrap_or_else(|e| panic!("{name}: values 0 over the parent: {e}"));
        report(&format!("{name} V3 values 0 + trader's parent (V2 K_1) child"), &x0.2, t.elapsed().as_millis());
        assert!(x0.1.verify_sofi(&x0.0), "{name}: a V3 proof with a V2 child verifies at the root");
        let t = std::time::Instant::now();
        let plain = aggregate_sofi_work::<StableProver>(std::slice::from_ref(&setups_run), SofiWork::CarryValues(&w)).expect("values 0");
        report(&format!("{name} V3 values 0 (today's shape)"), &plain.2, t.elapsed().as_millis());
        refused(
            &format!("{name}: the trader's parent (V2) hinted as a proof of this program"),
            with_forged_child_x(1, false, || with_trader_parent(1, k1s, || aggregate_sofi_work::<StableProver>(&kids, SofiWork::CarryValues(&w)))),
        );
        // The rest of the chain carries the parent's cells; the carry holds them to its own.
        let end = with_trader_parent(1, k1s, || {
            let mut at = (x0.0.clone(), x0.1.clone());
            for leg in 0..vs.creations.len() {
                for statement in [false, true] {
                    if leg == 0 && !statement {
                        continue;
                    }
                    let (p, st, ms) = chain_node(sr, vs, leg, statement, at).unwrap_or_else(|e| panic!("{name}: leg {leg}: {e}"));
                    assert!(p.1.verify_sofi(&p.0));
                    report(&format!("{name} V3 chain leg {leg} {} (parent cells)", if statement { "statement" } else { "values" }), &st, ms);
                    at = p;
                }
            }
            at
        });
        let work = CarryWork { claim: cr, exercise: xr, setups: sr, vaults: vs, parent, realized: true, children: [0, 1] };
        let pair = [facts.clone(), end.clone()];
        refused(
            &format!("{name}: another register's carry (O's K_1) held as the route trader's parent"),
            with_trader_parent(1, k1s, || aggregate_sofi_work::<StableProver>(&pair, SofiWork::Carry(&work))),
        );
        refused(
            &format!("{name}: the carry's parent check hinted off while its chain states a parent"),
            with_pcheck_forged_off(|| with_trader_parent(1, k1s, || aggregate_sofi_work::<StableProver>(&pair, SofiWork::Carry(&work)))),
        );
    }
}

/// The routes' trader with a register the economic engine proves (`reserve_vectors/vectors/sofi_route_trader.bin`): O
/// from its faucet claim through its two creations, its two vaults and its transfer to T (`o6`); T from its faucet
/// claim through its credit of `o6` (O's carry at the debit its source), and its two setups (`t3`, `t4`), each to a
/// carry owing nothing. The routes by T (`sofi_route_keyed_trader.bin`, Core-realized) read their setups under T's
/// real history and authority; the first leg's values node verifies T's carry at P's position (t4's, a V2 carry) as
/// the trader's parent child, the chain carries its position and block digest (that carry's
/// `sofi_carry_program::trader_parent_digest`, cells 15-16 of the last statement node), and the carry proves over it:
/// the setups' network is the pinned set (V2's carry's, Core's claim body's `root_register_storage_set_id`), the
/// authority fact names the network by its name's digest (V2's `authority_fact_of`, Core's
/// `AuthorityFacts::network_id`). Refused by constraint: T's carry hinted as a proof of the third program, the carry's
/// parent check hinted off, and O's carry at o6 in T's place.
#[test]
#[cfg(not(feature = "econ-unify"))]
fn a_route_by_a_trader_with_a_proven_register_proves_its_carry_over_its_parent() {
    use aggregation::cross::{with_forged_child_x, with_pcheck_forged_off};
    use aggregation::sofi::with_trader_parent;
    use aggregation::AggregateError;
    StableProver::init();
    let o = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_route_trader.bin")).expect("the trader's vector");
    let o_rows = ["o1", "o2", "o3", "o4", "o5", "o6"];
    let t_rows = ["t1", "t2", "t3", "t4"];
    assert_eq!(std::str::from_utf8(o["rows"]).unwrap(), [&o_rows[..], &t_rows[..]].concat().join(","));
    let oc = register::carried_with(&o, &["o1"], &o_rows, &[], &[]);
    let tc = register::carried_with(&o, &["o1", "t1"], &t_rows, &[], &oc);
    let carries: std::collections::BTreeMap<String, Proven> = oc.iter().chain(tc.iter()).cloned().collect();
    let k4 = carries["t4"].clone();
    let s4 = k4.0.economic.expect("T's carry at 4");
    assert_eq!((s4.kind, s4.position, s4.owed), (EconomicKind::Carry, 4, [0; 32]), "T's carry at P's position owes nothing");
    // T's history entries and authority fact, as its carries state them.
    let entries: Vec<Entry> = t_rows
        .iter()
        .map(|r| {
            let c = carries[*r].0.economic.expect("a carry");
            Entry { network: c.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim, root: c.root }
        })
        .collect();
    let i4 = register::inputs(&o, "t4");
    let position: D32 = register::field(&o, "t4", "authority_position").try_into().expect("32");
    let (a, _) = vault_step::econ::authority(i4.authority, &i4.genesis, &i4.device, &position).expect("T's authority");
    let authority = Authority {
        addr: a.addr,
        genesis: i4.genesis,
        device: i4.device,
        position,
        network: vault_step::facts::network(&a.network),
        key: a.key,
        root_key: a.root_key,
        delegated_key: a.delegated_key,
        dd: a.delegation_sign_digest,
        td: a.transition_sign_digest,
    };
    assert_eq!(Some(authority.fact()), vault_step::econ_final_program::authority_fact_of(i4.authority), "T's authority fact");
    // V2's carry states the pinned storage set as its network; its authority fact names the network by name
    // (`facts::network(facts::NETWORK)`), as Core does: the setups' network is the pinned set, which the parent check
    // holds to the parent's, and the authority fact's network is the named network's digest.
    assert_eq!(&s4.network[..], o["storage_set_id"], "V2's carry names the pinned set as its network");
    assert_eq!(authority.network, vault_step::facts::network(vault_step::facts::NETWORK), "the authority fact names the network");
    assert_ne!(s4.network, authority.network);
    let real_parent = RealParent { network: s4.network, entries, authority };
    // Each leg's T, from O's real creation step and O's carry after it.
    let real = |row: &str, head: &[u8]| -> ca::Creation {
        let i = register::inputs(&o, row);
        let step = vault_step::econ::sofi_step(&i).unwrap_or_else(|e| panic!("{row}: the step: {}", e.0));
        let (m, sc) = (&step.manifest, &step.successor);
        let rest = [i.root_prev, step.witness.root, m.addr, sc.operation_digest, sc.c_dsm_plus, step.sign_digest, m.successor_addr, m.authority_position, m.authority_addr, m.witness_addr];
        let cr = ca::Creation::of_head(head, rest);
        let k = carries[row].0.economic.expect("the owner's carry");
        assert_eq!((k.kind, k.owed), (EconomicKind::Carry, [0; 32]), "{row}");
        assert_eq!(k.anchors, cr.statement(), "{row}: T is the anchors of the owner's carry after the creation");
        cr
    };
    // The parent's cells as a child states them (`statement::econ_cells`), for its block's digest.
    let digits = |v: u64| (0..16).fold(primitives::field::F128::new(0, 0), |acc, k| {
        acc + primitives::field::F128::from(u128::from((v >> (4 * k)) & 15)) * primitives::field::F128::from(primitives::field::g_pow(4 * k))
    });
    let econ_cells = |e: &aggregation::EconomicStatement| -> Vec<primitives::field::F128> {
        [primitives::field::F128::from(u128::from(e.kind.mark())), digits(e.position)]
            .into_iter()
            .chain(e.digests().into_iter().flat_map(vault_step::program::cells))
            .collect()
    };
    let want_pd = vault_step::program::cells(&ca::trader_parent_digest(&econ_cells(&s4)));
    let f = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_route_keyed_trader.bin")).expect("the routes vector");
    assert_eq!(std::str::from_utf8(f["rows"]).unwrap(), "k_route,k_route_closure");
    let pinned: D32 = o["storage_set_id"].try_into().expect("32");
    for name in ["k_route", "k_route_closure"] {
        assert_eq!(String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]), "realized", "{name}: Core's verdict");
        let (cr, xr, sr, parent, [claim_run, exercise_run, setups_run], worst_runs) = runs_with(&f, name, Some(&real_parent));
        eprintln!("CA {name:16} runs: worst {worst_runs} committed words at the bound, margin {}", GATE - worst_runs);
        assert_eq!(parent.history, s4.history, "{name}: the setups are read under T's real history at P's position");
        assert_eq!(cr.precommit_position, 4, "{name}: P at T's position 4");
        let creations = (0..cr.legs.len())
            .map(|i| real(std::str::from_utf8(f[format!("{name}_creation_row{i}").as_str()]).unwrap(), f[format!("{name}_creation_head{i}").as_str()]))
            .collect();
        let vs = ca::Vaults { pinned, creations };
        let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
        let (fclaims, fproof, fs) = aggregate_sofi_work::<StableProver>(&[claim_run, exercise_run], SofiWork::CarryFacts(&fw))
            .unwrap_or_else(|err| panic!("{name}: the carry's facts: {err}"));
        assert!(fs.total_committed < GATE);
        eprintln!("CA {name:16} facts: committed={} memory={} margin={}", fs.total_committed, fs.memory_used, GATE - fs.total_committed);
        // The first leg's values node with T's carry at 4 as the parent child, then the rest of the chain.
        let chain_over = |parent_carry: &Proven| -> Proven {
            let ps = parent_carry.0.economic.expect("a carry");
            with_trader_parent(1, ps, || {
                let w = aggregation::sofi::CarryChainWork { setups: &sr, vaults: &vs, leg: 0, child: 0 };
                let t = std::time::Instant::now();
                let (c, p, st) = aggregate_sofi_work::<StableProver>(&[setups_run.clone(), parent_carry.clone()], SofiWork::CarryValues(&w))
                    .unwrap_or_else(|e| panic!("{name}: values 0 over the parent: {e}"));
                assert!(p.verify_sofi(&c), "{name}: values 0 with a V2 child verifies");
                // Two children: its memory is the carry's order (over 2^19, under 2^20, as measured at the merge);
                // its words are held 1.5M under 2^24.
                eprintln!(
                    "CA {name:16} values 0+P : memory={} (under 2^20 by {}) committed={} margin={} prove_ms={}",
                    st.memory_used,
                    (1usize << 20) - st.memory_used,
                    st.total_committed,
                    GATE - st.total_committed,
                    t.elapsed().as_millis()
                );
                assert!(st.memory_used < 1 << 20 && st.total_committed <= GATE - 1_500_000, "{name}: values 0 over the parent");
                let mut at = (c, p);
                for leg in 0..vs.creations.len() {
                    for statement in [false, true] {
                        if leg == 0 && !statement {
                            continue;
                        }
                        let (p, st, ms) = chain_node(&sr, &vs, leg, statement, at).unwrap_or_else(|e| panic!("{name}: leg {leg}: {e}"));
                        assert!(p.1.verify_sofi(&p.0));
                        chain_gate(name, &format!("{} {leg}", if statement { "statement" } else { "values" }), &st, ms);
                        at = p;
                    }
                }
                at
            })
        };
        let end = chain_over(&k4);
        let ec = econ_cells(&end.0.economic.expect("the chain's end"));
        assert_eq!((ec[1], ec[15], ec[16]), (digits(4), want_pd[0], want_pd[1]), "{name}: the chain states T's carry at 4: its position and its block's digest");
        // The carry over T's real parent: the setups read under T's history on the pinned set (V2's carry's network),
        // the authority fact naming the network by its name (V2's `authority_fact_of`, Core's authority evidence).
        let c = ca::check(&cr, &xr, &sr, &vs, &parent, true).unwrap_or_else(|why| panic!("{name}: the carry's reference over T's real parent: {why}"));
        assert_eq!((c.network, c.anchors, c.authority, c.root_prev), (s4.network, s4.history, s4.authority, s4.root), "{name}: the carry names T's carry at 4");
        let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized: true, children: [0, 1] };
        let pair = [(fclaims.clone(), fproof.clone()), end.clone()];
        let t = std::time::Instant::now();
        let (cc, cpf, cs) = with_trader_parent(1, s4, || aggregate_sofi_work::<StableProver>(&pair, SofiWork::Carry(&work)))
            .unwrap_or_else(|e| panic!("{name}: the carry over T's real parent: {e}"));
        assert!(cpf.verify_sofi(&cc), "{name}: the carry over T's real parent verifies");
        let st = cc.economic.expect("the carry's statement");
        assert_eq!((st.kind, st.position, st.network, st.authority), (EconomicKind::SofiCarry, cr.position, s4.network, s4.authority), "{name}");
        // Two children: the 2^20 memory bin; words 1.5M under 2^24.
        eprintln!(
            "CA {name:16} carry over T's parent: memory={} (under 2^20 by {}) committed={} margin={} prove_ms={}",
            cs.memory_used,
            (1usize << 20) - cs.memory_used,
            cs.total_committed,
            GATE - cs.total_committed,
            t.elapsed().as_millis()
        );
        assert!(cs.memory_used <= 1 << 20 && cs.total_committed <= GATE - 1_500_000, "{name}: the carry over T's parent");
        let refused = |what: &str, out: Result<(aggregation::EconomicClaims, aggregation::AggregateProof, isa::Stats), AggregateError>| {
            assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{name}: {what}: refused by the program's constraints");
            eprintln!("CA {name:16} refused by constraint: {what}");
        };
        let w = aggregation::sofi::CarryChainWork { setups: &sr, vaults: &vs, leg: 0, child: 0 };
        refused(
            "T's carry (V2) hinted as a proof of this program",
            with_forged_child_x(1, false, || with_trader_parent(1, s4, || aggregate_sofi_work::<StableProver>(&[setups_run.clone(), k4.clone()], SofiWork::CarryValues(&w)))),
        );
        refused(
            "the carry's parent check hinted off while its chain states T's carry at 4",
            with_pcheck_forged_off(|| with_trader_parent(1, s4, || aggregate_sofi_work::<StableProver>(&pair, SofiWork::Carry(&work)))),
        );
        // O's carry at o6 (owing nothing, of another register) in T's place: the chain verifies it and states it; the
        // carry, holding the stated parent to its own fields, refuses it.
        let o6 = carries["o6"].clone();
        let o6s = o6.0.economic.expect("O's carry at o6");
        assert_eq!((o6s.kind, o6s.owed), (EconomicKind::Carry, [0; 32]), "O's carry at o6 owes nothing");
        let wrong_end = chain_over(&o6);
        let wrong = [(fclaims.clone(), fproof.clone()), wrong_end];
        refused(
            "O's carry at o6 held as T's parent",
            with_trader_parent(1, o6s, || aggregate_sofi_work::<StableProver>(&wrong, SofiWork::Carry(&work))),
        );
    }
}
