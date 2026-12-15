//! Research build: the SoFi ladder (mark 41, `guests/sofi_ladder.py`) end to end. For each row Core realizes over a
//! keyed owner's vaults (`reserve_vectors/vectors/sofi_route_keyed.bin`: k_route, k_route_closure; and
//! `sofi_release_keyed.bin`: r_a_wins, r_b_wins, r_void, r_b_wins_x), the carry (mark 18) proves as `tests/sofi_carry.rs`
//! and `sofi_carry_tests` prove it, its anchor at cells 14-15; then the ladder: its head over the carry and F_val's
//! whole run, one ingest node for each fact (F_rv, each core's F_ws, each policy object and pre-balance's F_obj, each
//! token's F_tp or ERA's verdict, F_bal; each over the state before it and the fact's whole run), and the discharge over
//! the carry and the last state, which states the carry owing nothing. Each fact's run is the piece's own proof from
//! the Core-built inputs (`sofi_ladder.bin`), and every proof is held under 2^24 committed words and reported.
//!
//! The refusals, each by a constraint of the program (the reference's comparisons skipped, `sofi::CARRY_UNCHECKED`,
//! and the hints built from the facts as they are): a head over F_val of the operation with its parent bit clear
//! (Core: ParentReferenceNotInClosure, Invalid), F_rv or F_bal taken twice, an F_ws of a core the exercise does not
//! have, and a discharge with F_bal or an F_ws left out.
//!
//! `LD_ROWS=a,b` proves only those rows; `LD_REFUSALS=0` skips the refusals.
#![allow(dead_code)]
use crate as aggregation;
use crate::AggregateError;
use crate::sofi::{
    CARRY_UNCHECKED, CarryFactsWork, CarryWork, LadderDischargeWork, LadderHeadWork, LadderIngestWork, SofiWork, aggregate_sofi_work,
    carry_statement, ladder_statement,
};

include!("../tests/common/sofi_carry_rows.rs");

mod lr {
    include!("../../vault_step/tests/common/sofi_ladder_rows.rs");
}
use lr::Src;
use vault_step::sofi_ladder_program::{self as ld, Ingest};

const KEYED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_keyed.bin");
const RELEASE_KEYED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_release_keyed.bin");
const OWNER_COMPUTED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_owner_computed.bin");
const DUEL: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel.bin");
const DUEL_START: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel_start.bin");

fn unchecked<T>(f: impl FnOnce() -> Result<T, AggregateError>) -> Result<T, AggregateError> {
    CARRY_UNCHECKED.set(true);
    let out = f();
    CARRY_UNCHECKED.set(false);
    out
}

/// The proofs made and the worst words, for the report.
#[derive(Default)]
struct Tally {
    proofs: usize,
    worst: usize,
    ms: u128,
}

impl Tally {
    fn add(&mut self, name: &str, what: &str, s: &Stats, ms: u128) {
        assert!(s.total_committed < GATE, "{name} {what}: {} committed words", s.total_committed);
        self.proofs += 1;
        self.worst = self.worst.max(s.total_committed);
        self.ms += ms;
        eprintln!(
            "LD {name:16} {what:24}: committed={} margin={} memory={} prove_ms={ms}",
            s.total_committed,
            GATE - s.total_committed,
            s.memory_used
        );
    }

    fn runs(&mut self, name: &str, what: &str, p: &aggregation::sofi::Proofs) {
        for (k, (s, ms)) in p.stats.iter().enumerate() {
            self.add(name, &format!("{what} {k}"), s, *ms);
        }
    }
}

fn node(kids: Vec<Proven>, work: SofiWork<'_>, forged: bool) -> Result<(Proven, Stats, u128), AggregateError> {
    let t = std::time::Instant::now();
    let run = || aggregate_sofi_work::<StableProver>(&kids, work);
    let (claims, proof, st) = if forged { unchecked(run)? } else { run()? };
    assert!(proof.verify_sofi(&claims));
    Ok(((claims, proof), st, t.elapsed().as_millis()))
}

/// The row's carry, proven: the three runs, the carry's facts node, the legs' creations chain (through the computed
/// leg's consumer for a release) and the carry.
fn carry(name: &str, tally: &mut Tally) -> (ca::Carry, Proven) {
    let release = name.starts_with("r_");
    let f = vector_fields(if release { RELEASE_KEYED } else { KEYED }).expect("the routes vector");
    assert_eq!(String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]), "realized", "{name}: Core's verdict");
    let (cr, xr, sr, parent, [claim_run, exercise_run, setups_run], worst) = runs(&f, name);
    tally.worst = tally.worst.max(worst);
    let mut creations: Vec<ca::Creation> = (0..cr.legs.len())
        .map(|i| ca::Creation::of_head(f[format!("{name}_creation_head{i}").as_str()], creation_rest(&cr.legs[i].vault_id)))
        .collect();
    let end = if release {
        let o = vector_fields(OWNER_COMPUTED).expect("the owner's vector");
        let g = |k: &str| f[format!("{name}_{k}").as_str()];
        let vault_row = std::str::from_utf8(g("creation_row0")).unwrap();
        let label: &'static [u8] = match g("label") {
            b"a-wins" => ca::LABEL_A,
            b"b-wins" => ca::LABEL_B,
            b"void" => ca::LABEL_VOID,
            other => panic!("{name}: label {other:?}"),
        };
        let duel = vector_fields(DUEL).expect("sofi_duel.bin");
        let start = vector_fields(DUEL_START).expect("sofi_duel_start.bin");
        let occupant = |row: &str| -> &'static [u8] {
            duel.get(format!("{row}_bytes").as_str()).or_else(|| start.get(format!("{row}_bytes").as_str())).copied().expect("a duel row")
        };
        let duel_run = |row: &str| {
            let (r, _, p) = crate::sofi::duel::<StableProver>(occupant(row)).expect("the duel piece proves the occupant");
            (r, p.run().clone())
        };
        let (sres, srun) = duel_run(std::str::from_utf8(g("start_row")).unwrap());
        let mt = f.get(format!("{name}_match_row").as_str()).map(|m| std::str::from_utf8(m).unwrap());
        let mres = mt.map(duel_run);
        let m = vault_step::sofi_terms_program::read_bytes(o[format!("{vault_row}_terms").as_str()]);
        let (tres, _, tp) = crate::sofi::terms::<StableProver>(&m, label).expect("the terms piece proves");
        let consumer = ca::Consumer { start: sres, matched: mres.as_ref().map(|m| m.0.clone()), terms: tres };
        creations[0].consumer = Some(consumer.clone());
        let vs = ca::Vaults { pinned: pinned_set(), creations: creations.clone() };
        let mut kids = vec![srun];
        kids.extend(mres.map(|m| m.1));
        let pw = crate::sofi::DuelPairWork { consumer: &consumer, children: (0, mt.map(|_| 1)) };
        let (pair, s, ms) = node(kids, SofiWork::DuelPair(&pw), false).expect("the duel pair");
        tally.add(name, "duel pair", &s, ms);
        let cw = crate::sofi::ConsumerWork { consumer: &consumer, children: [0, 1] };
        let (cons, s, ms) = node(vec![pair, tp.run().clone()], SofiWork::Consumer(&cw), false).expect("the consumer");
        tally.add(name, "consumer", &s, ms);
        let (values, s, ms) = chain_node(&sr, &vs, 0, false, setups_run).expect("values 0");
        tally.add(name, "values 0", &s, ms);
        let bw = crate::sofi::CarryBindWork { setups: &sr, vaults: &vs, leg: 0, children: [0, 1] };
        let (bind, s, ms) = node(vec![values, cons], SofiWork::CarryBind(&bw), false).expect("the binding");
        tally.add(name, "binding", &s, ms);
        let (stmt, s, ms) = chain_node(&sr, &vs, 0, true, bind).expect("statement 0");
        tally.add(name, "statement 0", &s, ms);
        stmt
    } else {
        let vs = ca::Vaults { pinned: pinned_set(), creations: creations.clone() };
        chain(name, &sr, &vs, setups_run)
    };
    let vs = ca::Vaults { pinned: pinned_set(), creations };
    let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
    let (facts, s, ms) = node(vec![claim_run, exercise_run], SofiWork::CarryFacts(&fw), false).expect("the carry's facts");
    tally.add(name, "carry's facts", &s, ms);
    let want = ca::check(&cr, &xr, &sr, &vs, &parent, true).unwrap_or_else(|why| panic!("{name}: {why}"));
    let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized: true, children: [0, 1] };
    let (k, s, ms) = node(vec![facts, end], SofiWork::Carry(&work), false).unwrap_or_else(|e| panic!("{name}: the carry: {e}"));
    tally.add(name, "carry", &s, ms);
    let st = k.0.economic.expect("the carry's statement");
    assert_eq!(st, carry_statement(&want), "{name}: the carry states the reference's carry");
    assert_eq!(st.proof_prev, want.anchor, "{name}: the ladder's anchor at cells 14-15");
    assert_ne!(st.owed, [0; 32], "{name}: the ladder's facts are owed");
    (want, k)
}

/// One fact's whole run, proven by its piece from the Core-built input; the piece's fact checked against the
/// reference's.
fn fact_run(name: &str, fid: &D32, i: &Ingest, src: &Src, tally: &mut Tally) -> Option<Proven> {
    let fact = ld::fact_of(i);
    let (got, p) = match src {
        Src::Rv(x) => {
            let (r, p) = crate::sofi::rv::<StableProver>(x, fid).expect("F_rv");
            (r.fact(), p)
        }
        Src::Ws(x) => {
            let (r, p) = crate::sofi::ws::<StableProver>(x, fid).expect("F_ws");
            (r.fact(), p)
        }
        Src::Obj(m) => {
            let (r, _, p) = crate::sofi::object::<StableProver>(m).expect("F_obj");
            (r.fact(), p)
        }
        Src::Tp(b) => {
            let (r, _, p) = crate::sofi::token_policy::<StableProver>(b).expect("F_tp");
            (r.fact(), p)
        }
        Src::Bal(x) => {
            let (r, p) = crate::sofi::balances::<StableProver>(x).expect("F_bal");
            (r.fact(), p)
        }
        Src::Era => return None,
    };
    assert_eq!(Some(got), fact, "{name}: the piece's fact is the reference's");
    tally.runs(name, &format!("run {:?}", ld::fact_mark(i)), &p);
    Some(p.run().clone())
}

/// One ingest node over `state`'s node and the fact's run.
fn ingest(state: &ld::State, at: Proven, i: &Ingest, run: Option<Proven>, forged: bool) -> Result<(Proven, Stats, u128), AggregateError> {
    let w = LadderIngestWork { state, ingest: i, children: (0, run.as_ref().map(|_| 1)) };
    let mut kids = vec![at];
    kids.extend(run);
    node(kids, SofiWork::LadderIngest(&w), forged)
}

#[test]
fn each_realized_rows_ladder_discharges_its_carry_to_owing_nothing() {
    StableProver::init();
    let t0 = std::time::Instant::now();
    let only: Option<Vec<String>> = std::env::var("LD_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let refusals = std::env::var("LD_REFUSALS").map_or(true, |v| v != "0");
    let mut tally = Tally::default();
    let mut refused = vec![];
    for name in lr::LADDER_ROWS.iter().filter(|n| only.as_ref().is_none_or(|o| o.iter().any(|x| x == *n))) {
        let r = lr::row(name);
        let (k, kp) = carry(name, &mut tally);
        let fid = r.claim.fulfillment_id;
        let (vres, vp) = crate::sofi::val::<StableProver>(&r.op, &r.ev, &fid).expect("F_val");
        assert_eq!(vres, r.val, "{name}: F_val is the reference's");
        tally.runs(name, "run F_val", &vp);
        let head = LadderHeadWork { carry: &k, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), children: [0, 1] };
        let (mut at, s, ms) = node(vec![kp.clone(), vp.run().clone()], SofiWork::LadderHead(&head), false).unwrap_or_else(|e| panic!("{name}: the head: {e}"));
        tally.add(name, "head", &s, ms);
        let mut state = ld::head(&ld::Head { carry: &k, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref() }).expect("the head");
        assert_eq!(at.0.economic, Some(ladder_statement(&state)), "{name}: the head's state");
        let mut states = vec![(state.clone(), at.clone())];
        let mut fact_runs = vec![];
        for (j, (i, src)) in r.ingests.iter().enumerate() {
            let run = fact_run(name, &fid, i, src, &mut tally);
            fact_runs.push(run.clone());
            let (p, s, ms) = ingest(&state, at, i, run, false).unwrap_or_else(|e| panic!("{name}: ingest {j}: {e}"));
            tally.add(name, &format!("ingest {j}"), &s, ms);
            state = ld::apply(&state, i).expect("the reference");
            assert_eq!(p.0.economic, Some(ladder_statement(&state)), "{name}: ingest {j}'s state");
            at = p;
            states.push((state.clone(), at.clone()));
        }
        let dw = LadderDischargeWork { carry: &k, state: &state, children: [0, 1] };
        let (out, s, ms) = node(vec![kp.clone(), at.clone()], SofiWork::LadderDischarge(&dw), false).unwrap_or_else(|e| panic!("{name}: the discharge: {e}"));
        tally.add(name, "discharge", &s, ms);
        let st = out.0.economic.expect("the discharged carry");
        let mut want = carry_statement(&k);
        want.owed = [0; 32];
        assert_eq!(st, want, "{name}: the carry, owing nothing");
        assert_eq!(st.kind, crate::EconomicKind::SofiCarry);
        eprintln!("LD {name:16} the carry owes nothing ({} facts after the head)", r.ingests.len());

        if !refusals || *name != "r_void" {
            continue;
        }
        // The refusals, on r_void (its head, its ingests, its discharge), each by a constraint.
        // A head over F_val of the operation with its parent bit clear: Invalid (Core: ParentReferenceNotInClosure).
        let f = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_ladder.bin")).expect("the ladder vector");
        let op0 = vault_step::sofi_val_program::op_of(f[format!("{name}_in").as_str()], false).expect("the operation");
        let (v0, vp0) = crate::sofi::val::<StableProver>(&op0, &r.ev, &fid).expect("F_val of the bit clear");
        assert_eq!(v0.outcome, vault_step::sofi_val_program::Outcome::Invalid(5), "{name}: ParentReferenceNotInClosure");
        let h0 = ld::Head { carry: &k, claim: &r.claim, exercise: &r.exercise, val: &v0, dc_terms: r.dc_terms.as_ref() };
        let why = ld::head(&h0).expect_err("the reference refuses it");
        let w0 = LadderHeadWork { carry: &k, claim: &r.claim, exercise: &r.exercise, val: &v0, dc_terms: r.dc_terms.as_ref(), children: [0, 1] };
        let out = node(vec![kp.clone(), vp0.run().clone()], SofiWork::LadderHead(&w0), true);
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: a head over F_val Invalid: {:?}", out.err());
        refused.push(why);
        // F_rv taken twice, F_bal taken twice.
        let (s_end, p_end) = states.last().unwrap().clone();
        for want in [0usize, r.ingests.len() - 1] {
            let (i, _) = &r.ingests[want];
            let why = ld::apply(&s_end, i).expect_err("the reference refuses a fact taken twice");
            let out = ingest(&s_end, p_end.clone(), i, fact_runs[want].clone(), true);
            assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: fact {want} twice: {:?}", out.err());
            refused.push(why);
        }
        // An F_ws of a core the exercise does not have (core 1 of one).
        let (wi, (wsi, _)) = r.ingests.iter().enumerate().find(|(_, (i, _))| matches!(i, Ingest::Ws { .. })).expect("an F_ws");
        let Ingest::Ws { f: wf, escrow, market, .. } = wsi else { unreachable!() };
        let bad = Ingest::Ws { f: wf.clone(), k: 1, escrow: *escrow, market: *market };
        let (s_before, p_before) = states[wi].clone();
        let why = ld::apply(&s_before, &bad).expect_err("no such core");
        let out = ingest(&s_before, p_before, &bad, fact_runs[wi].clone(), true);
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: core 1: {:?}", out.err());
        refused.push(why);
        // A discharge with F_bal left out (the state before it), and with the F_ws left out.
        let (s_nobal, p_nobal) = states[states.len() - 2].clone();
        let why = ld::discharge(&k, &s_nobal).expect_err("F_bal left out");
        let dw = LadderDischargeWork { carry: &k, state: &s_nobal, children: [0, 1] };
        let out = node(vec![kp.clone(), p_nobal], SofiWork::LadderDischarge(&dw), true);
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: F_bal left out: {:?}", out.err());
        refused.push(why);
        let mut s_x = states[wi].clone();
        for (j, (i, _)) in r.ingests.iter().enumerate().skip(wi + 1) {
            let (p, _, _) = ingest(&s_x.0, s_x.1, i, fact_runs[j].clone(), false).unwrap_or_else(|e| panic!("{name}: without the F_ws, ingest {j}: {e}"));
            s_x = (ld::apply(&s_x.0, i).expect("the reference"), p);
        }
        let why = ld::discharge(&k, &s_x.0).expect_err("the F_ws left out");
        let dw = LadderDischargeWork { carry: &k, state: &s_x.0, children: [0, 1] };
        let out = node(vec![kp.clone(), s_x.1], SofiWork::LadderDischarge(&dw), true);
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: the F_ws left out: {:?}", out.err());
        refused.push(why);
        assert_eq!(
            refused,
            [
                "F_val is not Valid",
                "F_rv is not Valid with item 6 for F",
                "F_bal is not of P's trader over the exercise's balances",
                "no such core",
                "F_bal's facts are not facts the ladder took",
                "the facts taken are not F_val's evidence (FP_ev)",
            ]
        );
        eprintln!("LD {name:16} refusals by constraint: {refused:?}");
    }
    eprintln!(
        "LD {} proofs, worst {} (at the bound for signing proofs), under 2^24 by {}; proving {} s, {} s in all",
        tally.proofs,
        tally.worst,
        GATE.saturating_sub(tally.worst),
        tally.ms / 1000,
        t0.elapsed().as_secs()
    );
}
