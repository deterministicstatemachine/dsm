//! Research build: the SoFi ladder (mark 41, `guests/sofi_ladder.py`) over a fixture trader's rows. Since the trader's
//! parent is mandatory, these rows (their trader G [0x11; 32] has no register the economic engine proves) have no
//! carry and so no ladder; the ladder end to end, with the refusals below, runs over T's real routes and parent in
//! `sofi_trader_tests`. Formerly: for each row Core realizes over a keyed owner's vaults (`reserve_vectors/vectors/sofi_route_keyed.bin`: k_route, k_route_closure; and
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
    CARRY_UNCHECKED, CarryFactsWork, CarryWork, LadderIngestWork, SofiWork, aggregate_sofi_work,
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
/// A fixture trader's realized row (its trader G [0x11; 32] has no register the economic engine proves): the runs, the
/// chain (measured with T's carry at 4 as the first values node's parent child, which it must verify) and the carry's
/// facts prove; the carry, comparing that parent child with the fixture trader's parent, is refused by a constraint
/// (hints forged). No carry, so no ladder: the same rows by T prove their carries and discharge in `sofi_trader_tests`.
fn no_carry(name: &str, tally: &mut Tally, pk: &Proven) {
    let ps = pk.0.economic.expect("T's carry");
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
        crate::sofi::with_trader_parent(1, ps, || {
            let (values, s, ms) = values_over(name, &sr, &vs, setups_run, pk).expect("values 0 over the parent child");
            tally.add(name, "values 0", &s, ms);
            let bw = crate::sofi::CarryBindWork { setups: &sr, vaults: &vs, leg: 0, children: [0, 1] };
            let (bind, s, ms) = node(vec![values, cons], SofiWork::CarryBind(&bw), false).expect("the binding");
            tally.add(name, "binding", &s, ms);
            let (stmt, s, ms) = chain_node(&sr, &vs, 0, true, bind).expect("statement 0");
            tally.add(name, "statement 0", &s, ms);
            stmt
        })
    } else {
        let vs = ca::Vaults { pinned: pinned_set(), creations: creations.clone() };
        chain_over(name, &sr, &vs, setups_run, pk)
    };
    let vs = ca::Vaults { pinned: pinned_set(), creations };
    let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
    let (facts, s, ms) = node(vec![claim_run, exercise_run], SofiWork::CarryFacts(&fw), false).expect("the carry's facts");
    tally.add(name, "carry's facts", &s, ms);
    let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized: true, children: [0, 1] };
    let out = crate::sofi::with_trader_parent(1, ps, || node(vec![facts, end], SofiWork::Carry(&work), true));
    assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: a fixture trader's carry: {:?}", out.err());
    eprintln!("LD {name:16} no carry: a fixture trader, no proven register; the carry over another register's parent child is refused by constraint");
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
        Src::Terms(m, q) => {
            let (r, _, p) = crate::sofi::terms::<StableProver>(m, q).expect("F_terms");
            (r.fact(), p)
        }
        Src::Verdict(b, cell) => {
            let (r, _, p) = crate::sofi::verdict::<StableProver>(b, cell).expect("F_verdict");
            (r.fact(), p)
        }
        Src::Claim(b) => {
            let (_, p) = crate::sofi::claim::<StableProver>(b).expect("F_claim");
            (p.fact, p)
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
fn a_fixture_traders_realized_rows_have_no_carry_and_no_ladder() {
    StableProver::init();
    let t0 = std::time::Instant::now();
    let only: Option<Vec<String>> = std::env::var("LD_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let mut tally = Tally::default();
    // The fixture trader's rows get no carry, so no ladder (the ladder and its refusals over T's real routes and parent:
    // `sofi_trader_tests`).
    let pk = measuring_parent();
    let mut no = vec![];
    for name in lr::LADDER_ROWS.iter().filter(|n| only.as_ref().is_none_or(|o| o.iter().any(|x| x == *n))) {
        no_carry(name, &mut tally, &pk);
        no.push(*name);
    }
    if only.is_none() {
        assert_eq!(no, ["k_route", "k_route_closure", "r_a_wins", "r_b_wins", "r_void", "r_b_wins_x"]);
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

const OWNER_SIGNED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_owner_signed.bin");
const RELEASE_SIGNED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_release_signed.bin");

/// The keyed owner's register through its signed escrow vaults (`sofi_route_owner_signed.bin`), proven by the economic
/// engine.
#[allow(dead_code, unused_imports)]
mod register {
    use crate as aggregation;
    include!("../tests/common/sofi_register.rs");
}

/// The signed escrow leg by a fixture trader: Core-realized Releases over register O's signed escrow vault o6
/// (`sofi_release_signed.bin`: s_a_win, s_b_win; one leg). O is proven by V2 from its faucet claim through both signed
/// escrow creations (o6, o7) to carries owing nothing; the leg's T is o6's real creation step's and equals the anchors
/// of O's carry after it. Per row: the three runs, the legs' creations chain (values node of class 00 63 00 01 over T's
/// carry at 4 as the parent child, no consumer owed; statement node) and the carry's facts node prove; the carry, its
/// trader a fixture with no proven register, is refused by a constraint: no carry, so no ladder. The same releases by
/// T (`sofi_release_trader.bin`) carry over T's real parent and discharge through the terms arm, with the signed
/// refusals, in `sofi_trader_tests`. Core's own refusal of a verdict by the wrong signer (`s_wrong_signer`) installs
/// no position, so it has no carry to refuse.
#[test]
fn a_fixture_traders_signed_releases_have_no_carry() {
    StableProver::init();
    let t0 = std::time::Instant::now();
    let mut tally = Tally::default();
    let o = vector_fields(OWNER_SIGNED).expect("the owner's vector");
    let rows = ["o1", "o2", "o3", "o4", "o5", "o6", "o7"];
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
        assert_eq!((k.kind, k.owed), (crate::EconomicKind::Carry, [0; 32]), "{row}: a carry owing nothing");
        assert_eq!(k.anchors, cr.statement(), "{row}: T is the anchors of the owner's carry after the creation");
        assert!(!cr.computed(), "{row}: a signed escrow vault");
        assert_eq!(ca::check_creation(&cr, &pinned_set()), Ok(()), "{row}");
        cr
    };
    let f = vector_fields(RELEASE_SIGNED).expect("the signed release routes vector");
    assert_eq!(std::str::from_utf8(f["rows"]).unwrap(), "s_a_win,s_b_win,s_wrong_signer");
    for (name, verdict, occupying) in [
        ("s_a_win", "realized", "accepted: a-win"),
        ("s_b_win", "realized", "accepted: b-win"),
        ("s_wrong_signer", "invalid: FactsIncomplete(StorageNotFinal)", "refused: NotTheOutcomesSigners"),
    ] {
        assert_eq!(f[format!("{name}_verdict").as_str()], verdict.as_bytes(), "{name}: Core's verdict");
        assert_eq!(f[format!("{name}_verdict_occupying").as_str()], occupying.as_bytes(), "{name}: Core at o6's K_verdict");
    }
    let pinned: D32 = o["storage_set_id"].try_into().expect("32");
    assert_eq!(pinned, pinned_set(), "the network's pinned set");
    let pk = measuring_parent();
    let mut refused = vec![];
    for name in lr::SIGNED_ROWS {
        let g = |k: &str| f[format!("{name}_{k}").as_str()];
        assert_eq!(g("creation_row0"), b"o6");
        let (cr, xr, sr, parent, [claim_run, exercise_run, setups_run], worst) = runs(&f, name);
        tally.worst = tally.worst.max(worst);
        assert_eq!(cr.legs.len(), 1, "{name}: one leg");
        let vs = ca::Vaults { pinned, creations: vec![real("o6", g("creation_head0"))] };
        // Dv: the signed leg's verdict digest, K_verdict and the queried outcome of the terms the ladder takes.
        let r = lr::row(name);
        let dv = r.terms_verdict();
        assert_ne!(dv, [0; 32], "{name}: a signed leg's Dv");
        // These rows' trader is a fixture (no register the economic engine proves): no carry, so no ladder. The chain
        // and the carry's facts prove (the chain measured with T's carry at 4 as the parent child); the carry is refused
        // by a constraint (hints forged). The same signed releases by T carry and discharge, with this test's
        // refusals (another vault's terms, a carry stating its Dv, the other outcome's query), in `sofi_trader_tests`.
        let ps = pk.0.economic.expect("T's carry");
        let end = crate::sofi::with_signed_verdict(dv, || chain_over(name, &sr, &vs, setups_run, &pk));
        let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
        let (facts, s, ms) = node(vec![claim_run, exercise_run], SofiWork::CarryFacts(&fw), false).expect("the carry's facts");
        tally.add(name, "carry's facts", &s, ms);
        let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized: true, children: [0, 1] };
        let out = crate::sofi::with_trader_parent(1, ps, || crate::sofi::with_signed_verdict(dv, || node(vec![facts, end], SofiWork::Carry(&work), true)));
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: a fixture trader's carry: {:?}", out.err());
        eprintln!("LD {name:16} no carry: a fixture trader, no proven register; the carry over another register's parent child is refused by constraint");
        refused.push(name);
    }
    assert_eq!(refused, ["s_a_win", "s_b_win"]);
    eprintln!(
        "LD signed: {} carry and ladder proofs (beside the runs and the chain), worst {} (at the bound for signing proofs), under 2^24 by {}; proving {} s, {} s in all",
        tally.proofs,
        tally.worst,
        GATE.saturating_sub(tally.worst),
        tally.ms / 1000,
        t0.elapsed().as_secs()
    );
}
