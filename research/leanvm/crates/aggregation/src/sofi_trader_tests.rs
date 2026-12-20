//! Research build: every SoFi conditional carry and ladder row over the routes' trader T, a register Core admits and
//! the economic engine (V2) proves (`reserve_vectors/vectors/sofi_route_trader_escrow.bin`): O from its faucet claim
//! through its tokens, its two market vaults, its transfer to T and its four escrow vaults (o7..o10, each paying T);
//! T from its faucet claim through its credit of O's transfer and its five setups (t3, t4 with O's market vaults; t5,
//! t6, t7 with o7, o8, o9), each step to a carry owing nothing.
//!
//! Per row Core realizes by T (`sofi_route_keyed_trader.bin`: k_route, k_route_closure over o4, o5, P at T's position 4;
//! `sofi_release_trader.bin`: the computed releases over o7 and the signed ones over o8, P at T's position 7): the
//! three runs read the setups under T's real history and authority, the first leg's values node verifies T's carry at
//! P's position (a V2 carry) as the trader's parent child, the chain carries it, the carry proves over it, and the
//! ladder (head, one ingest node per fact, discharge) states the carry owing nothing. The refusals over the same real
//! routes, each by a constraint (the hints forged): x_cell at the other vault (o9), r_cell and w_cell at o7 (no
//! statement node, so no carry); o10's terms in o8's place, a carry stating o10's Dv over o8's terms, and o8's terms
//! queried at the other outcome (the ladder). Core's own refusal of a verdict by the wrong signer (s_wrong_signer:
//! NotTheOutcomesSigners at the cell, resolution `invalid: FactsIncomplete(StorageNotFinal)`) installs no position, so
//! it has no carry.
//!
//! T's payment after a resolved position (`sofi_after_resolved.bin`: for k_route, r_a_wins and s_a_win, T pays O 1,000
//! of O's token below ERA at q + 1, built and accepted by Core with q resolved by Core's own verdict): the second
//! program proves the debit with its parent the carry the ladder discharged (mark 18, owing nothing, a child of the
//! third program), over T's history through q, to a carry owing nothing at q + 1. Refused by the step's constraints
//! (forced as its conditional parent): the carry before the discharge (owing its facts), the ladder's last state (mark
//! 41), T's carry of the other release at the same q (another root), and, for O's step at 9 (o9), T's discharged carry
//! (another register's).
//!
//! `TR_ROWS=a,b` proves only those rows.
#![allow(dead_code)]
use crate as aggregation;
use crate::AggregateError;
use crate::sofi::{
    CARRY_UNCHECKED, CarryFactsWork, CarryWork, LadderDischargeWork, LadderHeadWork, LadderIngestWork, SofiWork, aggregate_sofi_work,
    carry_statement, ladder_statement, with_signed_verdict, with_trader_parent,
};

include!("../tests/common/sofi_carry_rows.rs");

mod lr {
    include!("../../vault_step/tests/common/sofi_ladder_rows.rs");
}
use lr::Src;
use vault_step::sofi_ladder_program::{self as ld, Ingest};
use vault_step::sofi_refusal_program as rf;

/// The registers O and T (`sofi_route_trader_escrow.bin`), proven by the economic engine.
#[allow(dead_code, unused_imports)]
mod register {
    use crate as aggregation;
    include!("../tests/common/sofi_register.rs");
}

const TRADER: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_trader_escrow.bin");
const KEYED_TRADER: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_keyed_trader.bin");
const RELEASE_TRADER: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_release_trader.bin");
const DUEL: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel.bin");
const DUEL_START: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel_start.bin");
/// T's payment after each resolved position, Core-built and Core-accepted (`sofi_after_resolved.bin`).
const CELLS_RELEASE_TRADER: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_release_trader.bin");
const AFTER: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_after_resolved.bin");
/// The rows whose resolved position T pays after.
const CELLS: &str = "the cells the position relies on are not those proven final (F_cell)";
const PAY_ROWS: [&str; 3] = ["k_route", "r_a_wins", "s_a_win"];

const O_ROWS: [&str; 10] = ["o1", "o2", "o3", "o4", "o5", "o6", "o7", "o8", "o9", "o10"];
const T_ROWS: [&str; 7] = ["t1", "t2", "t3", "t4", "t5", "t6", "t7"];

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
        eprintln!("TR {name:16} {what:24}: committed={} margin={} memory={} prove_ms={ms}", s.total_committed, GATE - s.total_committed, s.memory_used);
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

/// A two-child node: in the 2^20 memory bin, its words at least 1.5M under 2^24.
fn pair_gate(name: &str, what: &str, st: &Stats) {
    assert!(st.memory_used <= 1 << 20, "{name} {what}: {} memory cells, past 2^20", st.memory_used);
    assert!(st.total_committed <= WORDS_GATE, "{name} {what}: {} words, past 1.5M under 2^24", st.total_committed);
}

/// O and T proven by V2, each step's carry by row.
fn registers(o: &Fields) -> std::collections::BTreeMap<String, Proven> {
    assert_eq!(std::str::from_utf8(o["rows"]).unwrap(), ["o1", "o2", "o3", "o4", "o5", "o6", "t1", "t2", "t3", "t4", "o7", "o8", "o9", "o10", "t5", "t6", "t7"].join(","));
    let oc = register::carried_with(o, &["o1"], &O_ROWS, &[], &[]);
    let tc = register::carried_with(o, &["o1", "t1"], &T_ROWS, &[], &oc);
    let carries: std::collections::BTreeMap<String, Proven> = oc.iter().chain(tc.iter()).cloned().collect();
    for row in O_ROWS.iter().chain(T_ROWS.iter()) {
        let k = carries[*row].0.economic.expect("a carry");
        assert_eq!((k.kind, k.owed), (crate::EconomicKind::Carry, [0; 32]), "{row}: a carry owing nothing");
    }
    carries
}

/// T as the trader's parent at `last` (its carry there): its history entries over t1 ..= last and its authority fact.
fn real_parent(o: &Fields, carries: &std::collections::BTreeMap<String, Proven>, last: &str) -> RealParent {
    let rows: Vec<&str> = T_ROWS.iter().copied().take_while(|r| *r != last).chain([last]).collect();
    let entries: Vec<Entry> = rows
        .iter()
        .map(|r| {
            let c = carries[*r].0.economic.expect("a carry");
            Entry { network: c.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim, root: c.root }
        })
        .collect();
    let i = register::inputs(o, last);
    let position: D32 = register::field(o, last, "authority_position").try_into().expect("32");
    let (a, _) = vault_step::econ::authority(i.authority, &i.genesis, &i.device, &position).expect("T's authority");
    let authority = Authority {
        addr: a.addr,
        genesis: i.genesis,
        device: i.device,
        position,
        network: vault_step::facts::network(&a.network),
        key: a.key,
        root_key: a.root_key,
        delegated_key: a.delegated_key,
        dd: a.delegation_sign_digest,
        td: a.transition_sign_digest,
    };
    assert_eq!(Some(authority.fact()), vault_step::econ_final_program::authority_fact_of(i.authority), "T's authority fact");
    let k = carries[last].0.economic.expect("T's carry");
    assert_eq!(&k.network[..], o["storage_set_id"], "V2's carry names the pinned set as its network");
    RealParent { network: k.network, entries, authority }
}

/// The leg's T of O's creation `row` (its real step), equal to the anchors of O's carry after it.
fn real_creation(o: &Fields, carries: &std::collections::BTreeMap<String, Proven>, row: &str, head: &[u8]) -> ca::Creation {
    let i = register::inputs(o, row);
    let step = vault_step::econ::sofi_step(&i).unwrap_or_else(|e| panic!("{row}: the step: {}", e.0));
    let (m, sc) = (&step.manifest, &step.successor);
    let rest = [i.root_prev, step.witness.root, m.addr, sc.operation_digest, sc.c_dsm_plus, step.sign_digest, m.successor_addr, m.authority_position, m.authority_addr, m.witness_addr];
    let cr = ca::Creation::of_head(head, rest);
    assert_eq!(cr.values(), step.step_values, "{row}: X is the step's");
    assert_eq!(cr.statement(), vault_step::econ_sofi_program::sofi_statement(&step, &i.root_prev), "{row}: T is the step's");
    let k = carries[row].0.economic.expect("the owner's carry");
    assert_eq!(k.anchors, cr.statement(), "{row}: T is the anchors of O's carry after the creation");
    assert_eq!(ca::check_creation(&cr, &pinned_set()), Ok(()), "{row}");
    cr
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

fn ingest(state: &ld::State, at: Proven, i: &Ingest, run: Option<Proven>, forged: bool) -> Result<(Proven, Stats, u128), AggregateError> {
    let w = LadderIngestWork { state, ingest: i, children: (0, run.as_ref().map(|_| 1)) };
    let mut kids = vec![at];
    kids.extend(run);
    node(kids, SofiWork::LadderIngest(&w), forged)
}

/// Each cell's whole run, proven by the cell reader (mark 42) from its honest reading, its F_cell checked against
/// the reference's.
fn cell_runs(name: &str, r: &lr::Row, tally: &mut Tally) -> Vec<Proven> {
    r.cells
        .iter()
        .map(|(f, reading)| {
            let (fin, plan, p) = crate::sofi::cell::<StableProver>(reading).unwrap_or_else(|e| panic!("{name}: a cell: {e}"));
            assert_eq!(&fin, f, "{name}: the cell reader's F_cell is the reference's");
            assert_eq!(plan.fact(), ld::cell_fact(f), "{name}: F_cell's digest");
            tally.runs(name, "run F_cell", &p);
            p.run().clone()
        })
        .collect()
}

/// The ladder over the carry `kp` (the reference's `k`): head, every ingest, every cell, discharge; the carry owing
/// nothing. Returns the states after the head and after each ingest and cell, with their nodes, the facts' runs and
/// the cells' runs.
fn ladder(name: &str, r: &lr::Row, k: &ca::Carry, kp: &Proven, tally: &mut Tally) -> (Vec<(ld::State, Proven)>, Vec<Option<Proven>>, Proven, Vec<Proven>) {
    let fid = r.claim.fulfillment_id;
    let (vres, vp) = crate::sofi::val::<StableProver>(&r.op, &r.ev, &fid).expect("F_val");
    assert_eq!(vres, r.val, "{name}: F_val is the reference's");
    tally.runs(name, "run F_val", &vp);
    let head = LadderHeadWork { carry: k, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), needs: &r.needs, children: [0, 1] };
    let (mut at, s, ms) = node(vec![kp.clone(), vp.run().clone()], SofiWork::LadderHead(&head), false).unwrap_or_else(|e| panic!("{name}: the head: {e}"));
    tally.add(name, "head", &s, ms);
    let mut state = ld::head(&ld::Head { carry: k, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), needs: &r.needs }).expect("the head");
    assert_eq!(at.0.economic, Some(ladder_statement(&state)), "{name}: the head's state");
    let mut states = vec![(state.clone(), at.clone())];
    let mut runs = vec![];
    for (j, (i, src)) in r.ingests.iter().enumerate() {
        let run = fact_run(name, &fid, i, src, tally);
        runs.push(run.clone());
        let (p, s, ms) = ingest(&state, at, i, run, false).unwrap_or_else(|e| panic!("{name}: ingest {j}: {e}"));
        tally.add(name, &format!("ingest {j}"), &s, ms);
        state = ld::apply(&state, i).expect("the reference");
        assert_eq!(p.0.economic, Some(ladder_statement(&state)), "{name}: ingest {j}'s state");
        at = p;
        states.push((state.clone(), at.clone()));
    }
    let cruns = cell_runs(name, r, tally);
    for (j, (i, run)) in r.cell_ingests().iter().zip(&cruns).enumerate() {
        let (p, s, ms) = ingest(&state, at, i, Some(run.clone()), false).unwrap_or_else(|e| panic!("{name}: cell {j}: {e}"));
        tally.add(name, &format!("cell {j}"), &s, ms);
        state = ld::apply(&state, i).expect("the reference");
        assert_eq!(p.0.economic, Some(ladder_statement(&state)), "{name}: cell {j}'s state");
        at = p;
        states.push((state.clone(), at.clone()));
    }
    let dw = LadderDischargeWork { carry: k, state: &state, children: [0, 1] };
    let (out, s, ms) = node(vec![kp.clone(), at.clone()], SofiWork::LadderDischarge(&dw), false).unwrap_or_else(|e| panic!("{name}: the discharge: {e}"));
    tally.add(name, "discharge", &s, ms);
    let st = out.0.economic.expect("the discharged carry");
    let mut want = carry_statement(k);
    want.owed = [0; 32];
    assert_eq!(st, want, "{name}: the carry, owing nothing");
    assert_eq!(st.kind, crate::EconomicKind::SofiCarry);
    eprintln!("TR {name:16} the carry over T's real parent owes nothing ({} facts and {} cells after the head)", r.ingests.len(), cruns.len());
    (states, runs, out, cruns)
}

/// A discharge over `state` (its node `at`) whose hints the prover forges: refused by a constraint.
fn forged_discharge(name: &str, k: &ca::Carry, kp: &Proven, state: &ld::State, at: Proven, what: &str) -> &'static str {
    let why = ld::discharge(k, state).expect_err("the reference refuses it");
    let dw = LadderDischargeWork { carry: k, state, children: [0, 1] };
    let out = node(vec![kp.clone(), at], SofiWork::LadderDischarge(&dw), true);
    assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: {what}: {:?}", out.err());
    eprintln!("TR {name:16} refused by constraint: {what}");
    why
}

/// The ladder's state after the head and the facts (`states[n]`, n facts), then `cells` (each with its run) taken by
/// honest ingests: the last state and its node.
fn with_cells(name: &str, from: &(ld::State, Proven), cells: &[(Ingest, Proven)]) -> (ld::State, Proven) {
    let ingests: Vec<(Ingest, Option<Proven>)> = cells.iter().map(|(i, p)| (i.clone(), Some(p.clone()))).collect();
    with_ingests(name, from, &ingests)
}

/// As [`with_cells`], each ingest with its fact's run or none (a refusal).
fn with_ingests(name: &str, from: &(ld::State, Proven), ingests: &[(Ingest, Option<Proven>)]) -> (ld::State, Proven) {
    let (mut s, mut at) = from.clone();
    for (j, (i, run)) in ingests.iter().enumerate() {
        let (p, st, ms) = ingest(&s, at, i, run.clone(), false).unwrap_or_else(|e| panic!("{name}: ingest {j}: {e}"));
        if matches!(i, Ingest::Refusal(_)) {
            eprintln!("TR {name:16} refusal ingest: committed={} margin={} memory={} prove_ms={ms}", st.total_committed, GATE - st.total_committed, st.memory_used);
        }
        s = ld::apply(&s, i).expect("the reference takes the ingest");
        at = p;
    }
    (s, at)
}

/// Busy leaders over the ladder after its facts (`from`, the state before the cells):
/// - every cell's busy reading with its refused copy replaced by another seat's copy (`lr::busy_unowed`, owing nothing)
///   proven by the cell reader and taken: the carry discharges owing nothing;
/// - Core's own busy reading of every cell (each owing its refused copy, its id and head) proven by the cell reader,
///   each taken after the refusal ingest of that copy (no child; its head no head of the cell kind's): the carry
///   discharges owing nothing;
/// - the cell with the shortest value, refused by constraint: its busy reading taken without its refusal (`ld_cell`);
///   its refusal taken in place of the cell and the rest (the discharge: the cells still owed); its refusal with another head named
///   (refused at its kind too: the cell's ingest, `ld_cell`, the fold not F_cell's); its refusal naming a head of its
///   kind's, the head of the value Core accepts there, either byte named (`rf_refused`).
/// Returns the reference's refusal of the busy cell taken without its refusal.
fn busy_cells(name: &str, r: &lr::Row, k: &ca::Carry, kp: &Proven, from: &(ld::State, Proven), tally: &mut Tally) -> &'static str {
    let un: Vec<(Ingest, Proven)> = r
        .busy
        .iter()
        .zip(&r.cells)
        .enumerate()
        .map(|(j, (b, (honest, _)))| {
            let (fin, _, p) = crate::sofi::cell::<StableProver>(&lr::busy_unowed(b)).unwrap_or_else(|e| panic!("{name}: busy cell {j}: {e}"));
            assert_eq!(&fin, honest, "{name}: busy cell {j}, owing nothing, reads as the honest one");
            tally.runs(name, "run F_cell (busy, owing nothing)", &p);
            (Ingest::Cell(fin), p.run().clone())
        })
        .collect();
    let (st, at) = with_cells(name, from, &un);
    let dw = LadderDischargeWork { carry: k, state: &st, children: [0, 1] };
    let (out, s, ms) = node(vec![kp.clone(), at], SofiWork::LadderDischarge(&dw), false).unwrap_or_else(|e| panic!("{name}: the discharge over busy cells: {e}"));
    tally.add(name, "discharge (busy cells)", &s, ms);
    let mut want = carry_statement(k);
    want.owed = [0; 32];
    assert_eq!(out.0.economic, Some(want.clone()), "{name}: over busy cells owing nothing, the carry owes nothing");

    // Core's own busy readings, each taken after its refusal.
    let mut owing: Vec<(Ingest, Proven)> = Vec::new();
    let mut refusals: Vec<rf::Refusal> = Vec::new();
    for (j, b) in r.busy.iter().enumerate() {
        let (fin, _, p) = crate::sofi::cell::<StableProver>(b).unwrap_or_else(|e| panic!("{name}: Core's busy cell {j}: {e}"));
        assert_eq!(fin.refused_owed.len(), 1, "{name}: Core's busy cell {j} owes its refused copy");
        tally.runs(name, "run F_cell (busy, owing)", &p);
        let kind = ld::cell_kind(&fin.namespace).expect("a kind");
        let owed = rf::owed_values(b).expect("the leader's route");
        let refusal = rf::refused(kind, &owed[0]).unwrap_or_else(|e| panic!("{name}: busy cell {j}'s refusal: {e:?}"));
        assert_eq!(refusal.owed, fin.refused_owed[0], "{name}: busy cell {j}'s refusal is of the copy it owes");
        refusals.push(refusal);
        owing.push((Ingest::Cell(fin), p.run().clone()));
    }
    let mut taken: Vec<(Ingest, Option<Proven>)> = Vec::new();
    for (x, (c, p)) in refusals.iter().zip(&owing) {
        taken.push((Ingest::Refusal(x.clone()), None));
        taken.push((c.clone(), Some(p.clone())));
    }
    let (st, at) = with_ingests(name, from, &taken);
    let dw = LadderDischargeWork { carry: k, state: &st, children: [0, 1] };
    let (out, s, ms) = node(vec![kp.clone(), at], SofiWork::LadderDischarge(&dw), false).unwrap_or_else(|e| panic!("{name}: the discharge over Core's busy cells: {e}"));
    tally.add(name, "discharge (Core's busy cells, refusals taken)", &s, ms);
    assert_eq!(out.0.economic, Some(want), "{name}: over Core's busy cells, each refusal taken, the carry owes nothing");

    // The cell with the shortest value.
    let j = (0..r.busy.len()).min_by_key(|&j| r.busy[j].value.len()).expect("a cell");
    let (s0, a0) = with_cells(name, from, &un[..j]);
    let refused_at = |what: &str, out: Result<(Proven, Stats, u128), AggregateError>, place: &str| {
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: busy cell {j}, {what}: {:?}", out.err());
        let fault = crate::node::take_last_proving_error().expect("the prover's words");
        assert!(fault.contains(place), "{name}: busy cell {j}, {what}: refused in {place}: {fault}");
    };
    let _ = crate::node::take_last_proving_error();
    // Without its refusal.
    let bad = owing[j].0.clone();
    let why = ld::apply(&s0, &bad).expect_err("a refusal owed");
    refused_at("without its refusal", ingest(&s0, a0.clone(), &bad, Some(owing[j].1.clone()), true), "in ld_cell");
    // Its refusal in place of the cell: the cell still owed at the discharge.
    let mine = Ingest::Refusal(refusals[j].clone());
    let (s1, a1) = with_ingests(name, &(s0.clone(), a0.clone()), &[(mine, None)]);
    assert_eq!(forged_discharge(name, k, kp, &s1, a1, "a busy cell's refusal taken in place of the cell"), CELLS, "{name}: busy cell {j}'s refusal for the cell");
    // Another head named (refused at its kind too): the cell's ingest finds the fold not F_cell's.
    let mut named = refusals[j].clone();
    named.owed.head = vec![0x44, 0x44];
    let (s3, a3) = with_ingests(name, &(s0.clone(), a0.clone()), &[(Ingest::Refusal(named), None)]);
    assert_eq!(ld::apply(&s3, &bad).err(), Some("F_cell owes refusals"), "{name}: busy cell {j}, another head named");
    refused_at("another head named", ingest(&s3, a3, &bad, Some(owing[j].1.clone()), true), "in ld_cell");
    // A head of its kind's (the head of the value Core accepts there), either byte named: no refusal.
    let kind = refusals[j].kind;
    let core = vault_step::sofi_cell_program::Owed::of(&r.busy[j].value).head;
    assert!(rf::HEADS[usize::from(kind)].iter().any(|h| core.starts_with(h)), "{name}: Core's value at cell {j} begins with its kind's head");
    for h in rf::HEADS[usize::from(kind)] {
        let mut forged = refusals[j].clone();
        forged.owed.head = h.to_vec();
        let x = Ingest::Refusal(forged);
        assert_eq!(ld::apply(&s0, &x).err(), Some("the value begins with a head the kind's recognizer reads on"), "{name}: a head of its kind's");
        let names: &[Option<u64>] = if h.len() == 2 { &[Some(0), Some(1)] } else { &[None] };
        for d in names {
            crate::sofi::REFUSAL_BYTE_NAMED.set(*d);
            let out = ingest(&s0, a0.clone(), &x, None, true);
            crate::sofi::REFUSAL_BYTE_NAMED.set(None);
            refused_at(&format!("a refusal of its kind's head {h:02x?}, byte {d:?} named"), out, "in rf_refused");
        }
    }
    eprintln!(
        "TR {name:16} busy cells owing nothing discharge; Core's busy cells, each refusal taken, discharge; cell {j} without its refusal, its refusal in place of the cell, another head named, a head of its kind's (either byte named): refused by constraint"
    );
    why
}

/// The step of the second program for `f`'s row `row` (a debit or a SoFi step) over `kids`, the child at 0 forced as
/// the step's conditional parent (the hook makes the node read it as the parent whatever its fields): a refusal by the
/// step's own constraints.
fn forced_step(f: &Fields, row: &str, kids: &[Proven]) -> Result<Proven, AggregateError> {
    use crate::{EconomicStep, EconomicStepKind, OutputClaims, aggregate_economic};
    let i = register::inputs(f, row);
    let step = match register::field(f, row, "kind") {
        b"debit" => EconomicStepKind::Debit(vault_step::econ::debit_step(&i).unwrap_or_else(|e| panic!("{row}: {}", e.0))),
        _ => EconomicStepKind::Sofi(vault_step::econ::sofi_step(&i).unwrap_or_else(|e| panic!("{row}: {}", e.0)), i.witness),
    };
    let node = EconomicStep { step, position_prev: i.position_prev, root_prev: i.root_prev };
    crate::cross::with_forced_conditional(0, || aggregate_economic::<StableProver>(kids, vec![], vec![], None, OutputClaims::All, 1, &[], Some(&node)))
        .map(|(c, p, _)| (c, p))
}

/// T's history through q: t1 .. P from its V2 carries, then q's entry as the conditional carry `d` states it.
fn history_through(carries: &std::collections::BTreeMap<String, Proven>, d: &crate::EconomicStatement) -> Fixed {
    let mut history = Fixed::default();
    for r in &T_ROWS[..(d.position - 1) as usize] {
        let c = carries[*r].0.economic.expect("T's carry");
        history.append(&Entry { network: c.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim, root: c.root });
    }
    history.append(&Entry { network: d.network, genesis: d.genesis, device: d.device, position: d.position, claim: d.claim, root: d.root });
    history
}

/// T's payment after its resolved position `name` (`sofi_after_resolved.bin`'s `{name}_pay`, Core-accepted), proven
/// by the second program from the carry the ladder discharged (`discharged`, mark 18, owing nothing), a child of the
/// third program, as the step's conditional parent, over T's history through q: the step, the merge, the successor
/// fact, the discharge, to a carry owing nothing at q + 1. Refused by the step's constraints: the same step over the
/// carry before the ladder discharged it (`kp`, owing its facts), and over a statement of the third program that is not
/// mark 18 (the ladder's last state, mark 41).
fn pay_after(
    name: &str,
    carries: &std::collections::BTreeMap<String, Proven>,
    kp: &Proven,
    discharged: &Proven,
    ladder_state: &Proven,
    refused: &mut Vec<String>,
) -> Proven {
    let f = vector_fields(AFTER).expect("sofi_after_resolved.bin");
    let row: &'static str = Box::leak(format!("{name}_pay").into_boxed_str());
    assert_eq!(register::field(&f, row, "verdict"), b"accepted", "{row}: Core accepts the payment");
    assert_eq!(register::field(&f, row, "resolved_from"), name.as_bytes(), "{row}");
    let d = discharged.0.economic.expect("the discharged carry");
    assert_eq!((d.kind, d.owed), (crate::EconomicKind::SofiCarry, [0; 32]), "{row}: the parent is a conditional carry owing nothing");
    assert_eq!(discharged.1.program, crate::GuestVersion::V3, "{row}: the parent is a proof of the third program");
    let i = register::inputs(&f, row);
    assert_eq!((i.position_prev, i.root_prev, i.genesis, i.device), (d.position, d.root, d.genesis, d.device), "{row}: the payment extends the carry at q");
    // The carry names the claim at K_root(q) by its cell-entry id; Core keeps C_q's reference (`q_claim_id`).
    assert_eq!(&d.claim, &vault_step::sofi_claim_program::resolve(register::field(&f, row, "q_claim")).expect("the claim at K_root(q)").claim_id, "{row}: the carry names the claim Core read at K_root(q)");
    let history = history_through(carries, &d);
    assert_eq!(history.root(), d.history, "{row}: T's history through q is the carry's");
    let t = std::time::Instant::now();
    let (k, worst, proofs, ms) = register::debit_over(&f, row, discharged, history);
    let c = k.0.economic.expect("the payment's carry");
    let root: D32 = register::field(&f, row, "root").try_into().expect("32");
    assert_eq!((c.kind, c.position, c.root, c.owed), (crate::EconomicKind::Carry, d.position + 1, root, [0; 32]), "{row}: a carry owing nothing at q + 1");
    eprintln!(
        "TR {row:16} the payment over the discharged conditional carry: {proofs} proofs, worst {worst} at the bound, margin {}, {ms} ms proving, {} ms in all",
        GATE - worst,
        t.elapsed().as_millis()
    );
    // The same step over the carry still owing the ladder's facts: the node reads it as the conditional parent (its
    // fields are the discharged carry's), and the step's assertion of owed zero refuses it.
    let kps = kp.0.economic.expect("the carry before the ladder");
    assert_eq!((kps.kind, kps.position, kps.root), (d.kind, d.position, d.root), "{row}: the carry before the ladder");
    assert_ne!(kps.owed, [0; 32], "{row}: it owes the ladder's facts");
    let out = forced_step(&f, row, std::slice::from_ref(kp));
    assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{row}: over the carry owing its facts");
    refused.push(format!("{row}: the same step over the carry still owing its facts (before the ladder's discharge)"));
    // Over a statement of the third program that is not mark 18: the ladder's last state (mark 41).
    let ls = ladder_state.0.economic.expect("the ladder's state");
    assert_eq!(ls.kind, crate::EconomicKind::SofiLadder, "{row}: mark 41");
    assert_eq!(ladder_state.1.program, crate::GuestVersion::V3);
    let out = forced_step(&f, row, std::slice::from_ref(ladder_state));
    assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{row}: over the ladder's state");
    refused.push(format!("{row}: the same step over a statement of the third program that is not mark 18 (the ladder's state, mark 41)"));
    k
}

/// The label constant the carry's consumer names.
fn label_of(b: &[u8]) -> &'static [u8] {
    match b {
        b"a-wins" => ca::LABEL_A,
        b"b-wins" => ca::LABEL_B,
        b"void" => ca::LABEL_VOID,
        other => panic!("label {other:?}"),
    }
}

#[test]
fn every_row_by_a_trader_with_a_proven_register_proves_its_carry_over_its_parent_and_discharges() {
    StableProver::init();
    let t0 = std::time::Instant::now();
    let only: Option<Vec<String>> = std::env::var("TR_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let o = vector_fields(TRADER).expect("the trader's vector");
    let pinned: D32 = o["storage_set_id"].try_into().expect("32");
    assert_eq!(pinned, pinned_set(), "the network's pinned set");
    let carries = registers(&o);
    let mut tally = Tally::default();
    let mut refused: Vec<&'static str> = vec![];
    let mut pay_refused: Vec<String> = vec![];
    let mut blocked: Vec<String> = vec![];
    let mut paid: std::collections::BTreeMap<&str, (Proven, Proven)> = Default::default();

    // Core's verdicts on the duel occupants at the computed vaults' cells: o7 at the base game's, o9 at x_cell's Y.
    let fr = vector_fields(RELEASE_TRADER).expect("the release routes vector");
    let names = ["r_a_wins", "r_b_wins", "r_void", "r_b_wins_x", "r_x_cell", "r_r_cell", "r_w_cell", "s_a_win", "s_b_win", "s_wrong_signer"];
    assert_eq!(std::str::from_utf8(fr["rows"]).unwrap(), names.join(","));
    for (v, row, want) in [
        ("o7", "s_base", "accepted: start"),
        ("o7", "w_a", "accepted: withdraw"),
        ("o7", "r_cell", "refused: NotThisCell"),
        ("o7", "w_cell", "refused: NotThisCell"),
        ("o7", "e_equiv_a", "accepted: b-wins"),
        ("o7", "e_equiv_b", "accepted: a-wins"),
        ("o7", "x_cell", "accepted: b-wins"),
        ("o9", "s_base", "refused: NotThisCell"),
        ("o9", "x_cell", "refused: NotThisCell"),
    ] {
        assert_eq!(fr[format!("{v}_occupant_{row}_verdict").as_str()], want.as_bytes(), "Core at {v}'s cells: {row}");
    }
    for (name, verdict, occupying) in [
        ("s_a_win", "realized", "accepted: a-win"),
        ("s_b_win", "realized", "accepted: b-win"),
        ("s_wrong_signer", "invalid: FactsIncomplete(StorageNotFinal)", "refused: NotTheOutcomesSigners"),
    ] {
        assert_eq!(fr[format!("{name}_verdict").as_str()], verdict.as_bytes(), "{name}: Core's verdict");
        assert_eq!(fr[format!("{name}_verdict_occupying").as_str()], occupying.as_bytes(), "{name}: Core at o8's K_verdict");
    }
    let duel = vector_fields(DUEL).expect("sofi_duel.bin");
    let start = vector_fields(DUEL_START).expect("sofi_duel_start.bin");
    let occupant = |row: &str| -> &'static [u8] {
        duel.get(format!("{row}_bytes").as_str()).or_else(|| start.get(format!("{row}_bytes").as_str())).copied().expect("a duel row")
    };
    let fk = vector_fields(KEYED_TRADER).expect("the keyed routes vector");
    assert_eq!(std::str::from_utf8(fk["rows"]).unwrap(), "k_route,k_route_closure");

    let rows = ["k_route", "k_route_closure", "r_a_wins", "r_b_wins", "r_void", "r_b_wins_x", "r_x_cell", "r_r_cell", "r_w_cell", "s_a_win", "s_b_win"];
    for name in rows.iter().copied().filter(|n| only.as_ref().is_none_or(|o| o.iter().any(|x| x == n))) {
        let release = name.starts_with("r_") || name.starts_with("s_");
        let f = if release { &fr } else { &fk };
        let g = |k: &str| f[format!("{name}_{k}").as_str()];
        let verdict = String::from_utf8_lossy(g("verdict")).into_owned();
        let realized = verdict == "realized";
        // T's carry at P's position: 4 for the market routes (after t4), 7 for the releases (after t7).
        let last = if release { "t7" } else { "t4" };
        let parent_carry = carries[last].clone();
        let ps = parent_carry.0.economic.expect("T's carry");
        let rp = real_parent(&o, &carries, last);
        let (cr, xr, sr, parent, [claim_run, exercise_run, setups_run], worst) = runs_with(f, name, Some(&rp));
        tally.worst = tally.worst.max(worst);
        eprintln!("TR {name:16} runs: worst {worst} committed words at the bound, margin {}", GATE - worst);
        assert_eq!(parent.history, ps.history, "{name}: the setups are read under T's real history at P's position");
        assert_eq!(cr.precommit_position, ps.position, "{name}: P at T's position");
        let mut creations: Vec<ca::Creation> =
            (0..cr.legs.len()).map(|i| real_creation(&o, &carries, std::str::from_utf8(g(&format!("creation_row{i}"))).unwrap(), g(&format!("creation_head{i}")))).collect();
        // The first leg's values node over the setups' run with T's carry as its parent child.
        let values0 = |vs: &ca::Vaults, forged: bool| -> Result<(Proven, Stats, u128), AggregateError> {
            let w = aggregation::sofi::CarryChainWork { setups: &sr, vaults: vs, leg: 0, child: 0 };
            node(vec![setups_run.clone(), parent_carry.clone()], SofiWork::CarryValues(&w), forged)
        };
        let signed = name.starts_with("s_");
        let computed = name.starts_with("r_");
        let r = realized.then(|| lr::row_trader(name));
        let dv = r.as_ref().map_or([0; 32], lr::Row::terms_verdict);
        let end = with_trader_parent(1, ps, || -> Result<Proven, AggregateError> {
            if computed {
                let vault_row = std::str::from_utf8(g("creation_row0")).unwrap();
                let label = label_of(g("label"));
                let st = std::str::from_utf8(g("start_row")).unwrap();
                let mt = f.get(format!("{name}_match_row").as_str()).map(|m| std::str::from_utf8(m).unwrap());
                let duel_run = |row: &str| {
                    let (r, _, p) = crate::sofi::duel::<StableProver>(occupant(row)).expect("the duel piece proves the occupant");
                    (r, p.run().clone())
                };
                let (sres, srun) = duel_run(st);
                let mres = mt.map(duel_run);
                let m = vault_step::sofi_terms_program::read_bytes(o[format!("{vault_row}_terms").as_str()]);
                let (tres, _, tp) = crate::sofi::terms::<StableProver>(&m, label).expect("the terms piece proves");
                assert_eq!(tres.k_verdict.as_slice(), f[format!("{vault_row}_match").as_str()], "{name}: the proven K_match is Core's");
                let consumer = ca::Consumer { start: sres, matched: mres.as_ref().map(|m| m.0.clone()), terms: tres };
                creations[0].consumer = Some(consumer.clone());
                let vs = ca::Vaults { pinned, creations: creations.clone() };
                let forged = !realized;
                let mut kids = vec![srun];
                kids.extend(mres.map(|m| m.1));
                let pw = crate::sofi::DuelPairWork { consumer: &consumer, children: (0, mt.map(|_| 1)) };
                let (pair, s, ms) = node(kids, SofiWork::DuelPair(&pw), forged)?;
                tally.add(name, "duel pair", &s, ms);
                let cw = crate::sofi::ConsumerWork { consumer: &consumer, children: [0, 1] };
                let (cons, s, ms) = node(vec![pair, tp.run().clone()], SofiWork::Consumer(&cw), forged)?;
                tally.add(name, "consumer", &s, ms);
                pair_gate(name, "consumer", &s);
                let (values, s, ms) = values0(&vs, false)?;
                tally.add(name, "values 0+P", &s, ms);
                pair_gate(name, "values 0+P", &s);
                let bw = crate::sofi::CarryBindWork { setups: &sr, vaults: &vs, leg: 0, children: [0, 1] };
                let (bind, s, ms) = node(vec![values, cons], SofiWork::CarryBind(&bw), forged)?;
                tally.add(name, "binding", &s, ms);
                pair_gate(name, "binding", &s);
                let (stmt, s, ms) = if forged { unchecked(|| chain_node(&sr, &vs, 0, true, bind))? } else { chain_node(&sr, &vs, 0, true, bind)? };
                tally.add(name, "statement 0", &s, ms);
                chain_gate(name, "statement 0", &s, ms);
                Ok(stmt)
            } else {
                let vs = ca::Vaults { pinned, creations: creations.clone() };
                let mut run = || -> Result<Proven, AggregateError> {
                    let (mut at, s, ms) = values0(&vs, false)?;
                    tally.add(name, "values 0+P", &s, ms);
                    pair_gate(name, "values 0+P", &s);
                    for leg in 0..vs.creations.len() {
                        for statement in [false, true] {
                            if leg == 0 && !statement {
                                continue;
                            }
                            let (p, s, ms) = chain_node(&sr, &vs, leg, statement, at)?;
                            chain_gate(name, &format!("{} {leg}", if statement { "statement" } else { "values" }), &s, ms);
                            tally.add(name, &format!("{} {leg}", if statement { "statement" } else { "values" }), &s, ms);
                            at = p;
                        }
                    }
                    Ok(at)
                };
                if signed { with_signed_verdict(dv, run) } else { run() }
            }
        });
        let vs = ca::Vaults { pinned, creations };
        if !realized {
            assert_eq!(verdict, "invalid: FactsIncomplete(StorageNotFinal)", "{name}: Core's verdict");
            let why = ca::check_bind(&vs.creations[0]).expect_err("the reference refuses the consumer");
            assert_eq!(ca::check(&cr, &xr, &sr, &vs, &parent, true).err(), Some(why), "{name}: the carry's reference refuses it");
            assert!(matches!(end, Err(AggregateError::ProvingFailed)), "{name}: no statement node: {:?}", end.err());
            eprintln!("TR {name:16} refused by constraint over T's real route, no carry ({why}; Core {verdict})");
            refused.push(why);
            continue;
        }
        let end = end.unwrap_or_else(|e| panic!("{name}: the chain: {e}"));
        // The chain's end states T's carry: its position (cell 1) and its block's digest (cells 15-16).
        let digits = |v: u64| (0..16).fold(primitives::field::F128::new(0, 0), |acc, k| {
            acc + primitives::field::F128::from(u128::from((v >> (4 * k)) & 15)) * primitives::field::F128::from(primitives::field::g_pow(4 * k))
        });
        let econ_cells = |e: &aggregation::EconomicStatement| -> Vec<primitives::field::F128> {
            [primitives::field::F128::from(u128::from(e.kind.mark())), digits(e.position)].into_iter().chain(e.digests().into_iter().flat_map(vault_step::program::cells)).collect()
        };
        let want_pd = vault_step::program::cells(&ca::trader_parent_digest(&econ_cells(&ps)));
        let ec = econ_cells(&end.0.economic.expect("the chain's end"));
        assert_eq!((ec[1], ec[15], ec[16]), (digits(ps.position), want_pd[0], want_pd[1]), "{name}: the chain states T's carry");
        let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
        let (facts, s, ms) = node(vec![claim_run, exercise_run], SofiWork::CarryFacts(&fw), false).expect("the carry's facts");
        tally.add(name, "carry's facts", &s, ms);
        let mut want = ca::check(&cr, &xr, &sr, &vs, &parent, true).unwrap_or_else(|why| panic!("{name}: the carry's reference over T's real parent: {why}"));
        want.verdict = dv;
        assert_eq!((want.network, want.anchors, want.authority, want.root_prev), (ps.network, ps.history, ps.authority, ps.root), "{name}: the carry names T's carry");
        let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized: true, children: [0, 1] };
        let facts_kept = facts.clone();
        let (kp, s, ms) = with_trader_parent(1, ps, || with_signed_verdict(dv, || node(vec![facts, end], SofiWork::Carry(&work), false)))
            .unwrap_or_else(|e| panic!("{name}: the carry over T's real parent: {e}"));
        tally.add(name, "carry", &s, ms);
        pair_gate(name, "carry", &s);
        let st = kp.0.economic.expect("the carry's statement");
        assert_eq!(st, carry_statement(&want), "{name}: the carry states the reference's carry");
        assert_eq!(st.witness, ca::creations_digest(&vs), "{name}: W names O's real T");
        assert_eq!(st.keys, dv, "{name}: Dv");
        assert_ne!(st.owed, [0; 32], "{name}: the ladder's facts are owed");
        assert!(!kp.1.verify_economic(&kp.0), "{name}: the second program's verifier refuses it");
        if signed {
            let one = primitives::field::F128::new(1, 0);
            assert_eq!(st.parent, ca::d32_of(one, one), "{name}: no computed leg's links");
            assert_eq!(want.dc, [0; 32], "{name}: no Dc");
        }
        if name.starts_with("r_") {
            // A computed release: the root after is C_q's realize root, it owes only the ladder's facts (nothing of the
            // consumer), and its link products are the computed leg's.
            let one = primitives::field::F128::new(1, 0);
            assert_eq!(st.root, cr.realize_root, "{name}: the root after is C_q's realize root");
            assert_eq!(st.owed, ca::owed(true, &cr, &xr), "{name}: owes only the ladder's facts");
            assert_ne!(st.parent, ca::d32_of(one, one), "{name}: a computed leg's links");
            assert_eq!((st.proof, st.keys), ([0; 32], [0; 32]), "{name}");
        }

        // The ladder.
        let r = r.expect("a realized row's ladder inputs");
        assert_eq!((r.claim.claim_id, r.exercise.exercise_id), (cr.claim_id, xr.exercise_id), "{name}: the ladder's row is the carry's");
        let k = want;
        let (states, fact_runs, discharged, cruns) = ladder(name, &r, &k, &kp, &mut tally);
        blocked.push(format!("{name}: {}", busy_cells(name, &r, &k, &kp, &states[r.ingests.len()], &mut tally)));
        if PAY_ROWS.contains(&name) {
            let pay = pay_after(name, &carries, &kp, &discharged, &states.last().expect("a state").1, &mut pay_refused);
            paid.insert(name, (discharged.clone(), pay));
        }
        if name == "s_a_win" && paid.contains_key("r_a_wins") {
            // T's payment after s_a_win over T's conditional carry at the same position from the other release
            // (r_a_wins': another root), and O's step at 9 (o9, an escrow creation) over T's discharged carry at 8,
            // another register's carry, each read as the step's conditional parent: refused by the step's comparisons.
            let f = vector_fields(AFTER).expect("sofi_after_resolved.bin");
            let other = paid["r_a_wins"].0.clone();
            assert_ne!(other.0.economic.map(|e| e.root), discharged.0.economic.map(|e| e.root), "another root at q");
            let out = forced_step(&f, "s_a_win_pay", std::slice::from_ref(&other));
            assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "s_a_win_pay over r_a_wins' carry");
            pay_refused.push("s_a_win_pay: the same step over T's conditional carry of another resolution at q (r_a_wins', another root)".into());
            assert_eq!(register::inputs(&o, "o9").position_prev, 8, "o9 at O's position 9");
            let out = forced_step(&o, "o9", std::slice::from_ref(&discharged));
            assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "o9 over T's carry");
            pay_refused.push("o9: O's step at 9 over T's discharged conditional carry at 8 (another register's carry)".into());
        }
        if name == "k_route" {
            // The setups' network held to the chain's pinned set: each leg's vault head pinned to another set X (the
            // chain's own constraints take it: every vault is pinned to the set the chain names, X), over T's real
            // setups (on the pinned set) and its parent. The carry is refused by a constraint (`fs[3..4] == ch[5..6]`,
            // guests/sofi_carry.py), the hints forged.
            let x_set = [0x5E; 32];
            let mut moved = vs.creations.clone();
            for c in &mut moved {
                c.body[388..420].copy_from_slice(&x_set);
            }
            let vx = ca::Vaults { pinned: x_set, creations: moved };
            let why = ca::check(&cr, &xr, &sr, &vx, &parent, true).expect_err("the reference refuses another set");
            let endx = with_trader_parent(1, ps, || -> Result<Proven, AggregateError> {
                let (mut at, _, _) = values0(&vx, false)?;
                for leg in 0..vx.creations.len() {
                    for statement in [false, true] {
                        if leg == 0 && !statement {
                            continue;
                        }
                        at = chain_node(&sr, &vx, leg, statement, at)?.0;
                    }
                }
                Ok(at)
            })
            .unwrap_or_else(|e| panic!("{name}: the chain over vaults pinned to another set: {e}"));
            let workx = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vx, parent: &parent, realized: true, children: [0, 1] };
            let out = with_trader_parent(1, ps, || node(vec![facts_kept.clone(), endx], SofiWork::Carry(&workx), true));
            assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: vaults pinned to another set: {:?}", out.err());
            eprintln!("TR {name:16} refused by constraint: the setups' network is not the chain's pinned set");
            refused.push(why);

            // The trader's parent is mandatory (`cross.rs`: `pq_on == 1`, `pc_on == 1`). A first values node without the
            // parent child is refused (its hints forged), so there is no chain and no carry.
            let w = aggregation::sofi::CarryChainWork { setups: &sr, vaults: &vs, leg: 0, child: 0 };
            let out = with_trader_parent(1, ps, || node(vec![setups_run.clone()], SofiWork::CarryValues(&w), true));
            assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: values 0 without the parent child: {:?}", out.err());
            eprintln!("TR {name:16} refused by constraint: a carry without the trader's parent carry");
            refused.push("a carry without the trader's parent carry");
            // Another register's carry as the parent child: O's carry at o10 (owing nothing, proven by V2). The chain
            // proves (it states the parent it verified), and the carry, holding that parent to T's (its position and
            // block digest against the parent's history), is refused (its hints forged).
            let ok = carries["o10"].clone();
            let os = ok.0.economic.expect("O's carry at o10");
            assert_eq!((os.kind, os.owed), (crate::EconomicKind::Carry, [0; 32]), "O's carry at o10 owes nothing");
            let endo = with_trader_parent(1, os, || -> Result<Proven, AggregateError> {
                let (mut at, _, _) = node(vec![setups_run.clone(), ok.clone()], SofiWork::CarryValues(&w), false)?;
                for leg in 0..vs.creations.len() {
                    for statement in [false, true] {
                        if leg == 0 && !statement {
                            continue;
                        }
                        at = chain_node(&sr, &vs, leg, statement, at)?.0;
                    }
                }
                Ok(at)
            })
            .unwrap_or_else(|e| panic!("{name}: the chain over O's carry as the parent child: {e}"));
            let out = with_trader_parent(1, os, || node(vec![facts_kept.clone(), endo], SofiWork::Carry(&work), true));
            assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: another register's carry as the parent: {:?}", out.err());
            eprintln!("TR {name:16} refused by constraint: another register's carry as the trader's parent");
            refused.push("another register's carry as the trader's parent");
        }
        if name == "r_void" {
            // The ladder's refusals over T's real route and parent, each by a constraint (hints forged). A head over
            // F_val of the operation with its parent bit clear: Invalid (Core: ParentReferenceNotInClosure).
            let fid = r.claim.fulfillment_id;
            let f = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_ladder_trader.bin")).expect("the ladder vector");
            let op0 = vault_step::sofi_val_program::op_of(f[format!("{name}_in").as_str()], false).expect("the operation");
            let (v0, vp0) = crate::sofi::val::<StableProver>(&op0, &r.ev, &fid).expect("F_val of the bit clear");
            assert_eq!(v0.outcome, vault_step::sofi_val_program::Outcome::Invalid(5), "{name}: ParentReferenceNotInClosure");
            let h0 = ld::Head { carry: &k, claim: &r.claim, exercise: &r.exercise, val: &v0, dc_terms: r.dc_terms.as_ref(), needs: &r.needs };
            let why = ld::head(&h0).expect_err("the reference refuses it");
            let w0 = LadderHeadWork { carry: &k, claim: &r.claim, exercise: &r.exercise, val: &v0, dc_terms: r.dc_terms.as_ref(), needs: &r.needs, children: [0, 1] };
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
            let (s_nobal, p_nobal) = states[r.ingests.len() - 1].clone();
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
            eprintln!("TR {name:16} the ladder's refusals by constraint over T's real route");
        }
        if name == "r_a_wins" || name == "r_void" {
            // The cells' refusals over T's real route, each by a constraint (hints forged), every cell's run proven by
            // the cell reader from a reading it reads.
            let n = r.ingests.len();
            let base = states[n].clone();
            let honest: Vec<(Ingest, Proven)> = r.cell_ingests().into_iter().zip(cruns.iter().cloned()).collect();
            let fc = vector_fields(CELLS_RELEASE_TRADER).expect("the release cells");
            let prove = |reading: &vault_step::sofi_cell_program::Reading, tally: &mut Tally| -> (Ingest, Proven) {
                let (fin, _, p) = crate::sofi::cell::<StableProver>(reading).expect("the cell reader reads it");
                tally.runs(name, "run F_cell (refusals)", &p);
                (Ingest::Cell(fin), p.run().clone())
            };
            let read = |cell: &str| vault_step::sofi_cell_program::vector_reading(&fc, cell, "honest").expect("an honest reading");
            let kind_at = |kind: u8| honest.iter().position(|(i, _)| matches!(i, Ingest::Cell(f) if ld::cell_kind(&f.namespace) == Some(kind))).expect("the kind's cell");
            let si = kind_at(ld::CELL_START);
            if name == "r_a_wins" {
                // A cell left out (the last).
                let (st, at) = with_cells(name, &base, &honest[..honest.len() - 1]);
                refused.push(forged_discharge(name, &k, &kp, &st, at, "a cell left out"));
                // A cell of another key: r_x_cell's start cell (vault o9's, storage final, its value refused by the
                // recognizer) in place of the start cell.
                let mut cs = honest.clone();
                cs[si] = prove(&read("r_x_cell_c0"), &mut tally);
                let (st, at) = with_cells(name, &base, &cs);
                refused.push(forged_discharge(name, &k, &kp, &st, at, "r_x_cell's start cell (another key) in place of the start cell"));
                // Another value at the start cell's key: r_r_cell's (the recognizer refuses it: NotThisCell).
                let mut cs = honest.clone();
                cs[si] = prove(&read("r_r_cell_c0"), &mut tally);
                let (st, at) = with_cells(name, &base, &cs);
                refused.push(forged_discharge(name, &k, &kp, &st, at, "r_r_cell's start cell (another value) in place of the start cell"));
                // Another set: the start cell read over a set whose fifth member is of another incarnation.
                let mut x = read("r_a_wins_c0");
                x.members[4].1[0] ^= 1;
                let mut cs = honest.clone();
                cs[si] = prove(&x, &mut tally);
                let Ingest::Cell(f) = &cs[si].0 else { unreachable!() };
                assert_ne!(f.set_id, k.network, "{name}: another set");
                let (st, at) = with_cells(name, &base, &cs);
                refused.push(forged_discharge(name, &k, &kp, &st, at, "the start cell read over another set"));
                // Another namespace: the root cell's F_cell ingested as the fulfillment cell's kind.
                let ri = kind_at(ld::CELL_ROOT);
                let (st, at) = with_cells(name, &base, &honest[..ri]);
                crate::sofi::CELL_KIND_CLAIMED.set(Some(ld::CELL_FULFILLMENT));
                let out = ingest(&st, at, &honest[ri].0, Some(honest[ri].1.clone()), true);
                crate::sofi::CELL_KIND_CLAIMED.set(None);
                assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: another namespace: {:?}", out.err());
                eprintln!("TR {name:16} refused by constraint: the root cell's F_cell taken as the fulfillment cell's");
                refused.push("F_cell's namespace is not its kind's");
                // Another envelope at K_ful: the fulfillment cell read Final holding r_b_wins' F's envelope (the reading
                // re-rooted over it), refused at the discharge (its value id is not F_claim's envelope id: the tie).
                let fi = kind_at(ld::CELL_FULFILLMENT);
                let rb = lr::row_trader("r_b_wins");
                let bi = rb.cells.iter().position(|(f, _)| ld::cell_kind(&f.namespace) == Some(ld::CELL_FULFILLMENT)).expect("r_b_wins' fulfillment cell");
                let mut x = r.cells[fi].1.clone();
                x.value = rb.cells[bi].1.value.clone();
                let x = vault_step::sofi_cell_program::with_before(&x, x.leader.before.clone());
                let fx = vault_step::sofi_cell_program::reading(&x).expect("the reference reads it Final");
                assert_eq!(fx.key, r.cells[fi].0.key, "{name}: at K_ful");
                assert_ne!(fx.value_id, r.cells[fi].0.value_id, "{name}: another envelope");
                assert_eq!(fx.value_id, rb.claim.envelope_id, "{name}: r_b_wins' F's envelope");
                let mut cs = honest.clone();
                cs[fi] = prove(&x, &mut tally);
                let (st, at) = with_cells(name, &base, &cs);
                refused.push(forged_discharge(name, &k, &kp, &st, at, "another envelope (r_b_wins' F's) at K_ful"));
                // F_claim of another claim (r_b_wins'): refused at its ingest (ld_claim: not the carry's claim).
                let ci = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::Claim(_))).expect("F_claim's ingest");
                let (bad, bsrc) = rb.ingests.iter().find(|(i, _)| matches!(i, Ingest::Claim(_))).cloned().expect("r_b_wins' F_claim");
                let run_b = fact_run(name, &r.claim.fulfillment_id, &bad, &bsrc, &mut tally);
                let (s_c, p_c) = states[ci].clone();
                let why = ld::apply(&s_c, &bad).expect_err("another claim's F_claim");
                let _ = crate::node::take_last_proving_error();
                let out = ingest(&s_c, p_c, &bad, run_b, true);
                assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: r_b_wins' F_claim: {:?}", out.err());
                let fault = crate::node::take_last_proving_error().expect("the prover's words");
                assert!(fault.contains("in ld_claim"), "{name}: r_b_wins' F_claim refused in ld_claim: {fault}");
                eprintln!("TR {name:16} refused by constraint: r_b_wins' F_claim (another claim)");
                refused.push(why);
                // F_claim left out: the fulfillment cell's tie is not discharged.
                let mut s_x = states[ci].clone();
                for (j, (i, _)) in r.ingests.iter().enumerate().skip(ci + 1) {
                    let (p, _, _) = ingest(&s_x.0, s_x.1, i, fact_runs[j].clone(), false).unwrap_or_else(|e| panic!("{name}: without F_claim, ingest {j}: {e}"));
                    s_x = (ld::apply(&s_x.0, i).expect("the reference"), p);
                }
                let (st, at) = with_cells(name, &s_x, &honest);
                refused.push(forged_discharge(name, &k, &kp, &st, at, "F_claim left out"));
            } else {
                // After a Withdraw no match cell: r_a_wins' match cell (the same vault's) taken beside r_void's cells.
                let mut cs = honest.clone();
                cs.push(prove(&read("r_a_wins_c1"), &mut tally));
                let (st, at) = with_cells(name, &base, &cs);
                refused.push(forged_discharge(name, &k, &kp, &st, at, "a match cell taken after a Withdraw"));
                // A Preserved reading (hand-built): one later seat holds the copy, the second later link the first's.
                let mut x = read("r_void_c0");
                x.later[1] = x.later[0].clone();
                let why = vault_step::sofi_cell_program::reading(&x).expect_err("Core reads it Preserved").0;
                let out = crate::sofi::cell_claimed::<StableProver>(&x);
                assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: a Preserved reading: {:?}", out.err().map(|e| e.to_string()));
                eprintln!("TR {name:16} refused by constraint: a Preserved reading of the start cell ({why})");
                refused.push(why);
            }
        }
        if !signed {
            continue;
        }
        // The signed leg's refusals over the same real route: o10's terms (a-win by 0xE3) in o8's place, refused at
        // its ingest (ld_terms, Dv); a carry stating o10's Dv, o8's terms then refused at their ingest; o8's terms
        // queried at the other outcome, refused at its ingest.
        let ti = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::Terms { .. })).expect("the signed terms' ingest");
        let Ingest::Terms { f: tf, vault, .. } = &r.ingests[ti].0 else { unreachable!() };
        assert_eq!(tf.k_verdict.as_slice(), fr["o8_verdict_cell"], "{name}: the proven K_verdict is Core's");
        let Src::Terms(_, label) = &r.ingests[ti].1 else { unreachable!() };
        let fid = r.claim.fulfillment_id;
        let m10 = vault_step::sofi_terms_program::read_bytes(o["o10_terms"]);
        let f10 = vault_step::sofi_terms_program::resolve(&m10, label).expect("o10's terms read");
        assert!(f10.decodes && !f10.computed && f10.recipient == tf.recipient && f10.k_verdict != tf.k_verdict, "{name}: o10's terms");
        let bad = Ingest::Terms { f: f10.clone(), vault: *vault, bal: true };
        let run10 = fact_run(name, &fid, &bad, &Src::Terms(m10, label.clone()), &mut tally);
        let (s_x, p_x) = states[ti].clone();
        let why = ld::apply(&s_x, &bad).expect_err("o10's terms are not o8's");
        let out = ingest(&s_x, p_x, &bad, run10, true);
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: o10's terms: {:?}", out.err());
        refused.push(why);
        let dv10 = ld::verdict_digest(&f10);
        assert_ne!(dv10, dv, "{name}: o10's Dv");
        let end10 = with_trader_parent(1, ps, || {
            with_signed_verdict(dv10, || -> Result<Proven, AggregateError> {
                let (mut at, _, _) = values0(&vs, false)?;
                let (p, _, _) = chain_node(&sr, &vs, 0, true, at)?;
                at = p;
                Ok(at)
            })
        })
        .unwrap_or_else(|e| panic!("{name}: the chain stating o10's Dv: {e}"));
        let (kp10, _, _) = with_trader_parent(1, ps, || with_signed_verdict(dv10, || node(vec![facts_kept.clone(), end10], SofiWork::Carry(&work), false)))
            .unwrap_or_else(|e| panic!("{name}: the carry stating o10's Dv: {e}"));
        let mut k10 = k.clone();
        k10.verdict = dv10;
        assert_eq!(kp10.0.economic.map(|e| e.keys), Some(dv10), "{name}: the carry states o10's Dv");
        let (vres, vp) = crate::sofi::val::<StableProver>(&r.op, &r.ev, &fid).expect("F_val");
        assert_eq!(vres, r.val);
        let needs10 = ld::Needs { duel: None, signed: Some(f10.clone()), label: None, claim_lost: None };
        let h10 = LadderHeadWork { carry: &k10, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: None, needs: &needs10, children: [0, 1] };
        let (mut at10, _, _) = node(vec![kp10.clone(), vp.run().clone()], SofiWork::LadderHead(&h10), false).unwrap_or_else(|e| panic!("{name}: the head over o10's Dv: {e}"));
        let mut s10 = ld::head(&ld::Head { carry: &k10, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: None, needs: &needs10 }).expect("the head");
        for (j, (i, _)) in r.ingests.iter().enumerate().take(ti) {
            let (p, _, _) = ingest(&s10, at10, i, fact_runs[j].clone(), false).unwrap_or_else(|e| panic!("{name}: over o10's Dv, ingest {j}: {e}"));
            s10 = ld::apply(&s10, i).expect("the reference");
            at10 = p;
        }
        let why = ld::apply(&s10, &r.ingests[ti].0).expect_err("o8's terms against o10's Dv");
        let out = ingest(&s10, at10, &r.ingests[ti].0, fact_runs[ti].clone(), true);
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: o8's terms against o10's Dv: {:?}", out.err());
        refused.push(why);
        let other: &[u8] = if label.as_slice() == b"a-win" { b"b-win" } else { b"a-win" };
        let m8 = vault_step::sofi_terms_program::read_bytes(o["o8_terms"]);
        let fo = vault_step::sofi_terms_program::resolve(&m8, other).expect("o8's terms read");
        let bad = Ingest::Terms { f: fo, vault: *vault, bal: true };
        let run_o = fact_run(name, &fid, &bad, &Src::Terms(m8, other.to_vec()), &mut tally);
        let (s_t, p_t) = states[ti].clone();
        let why = ld::apply(&s_t, &bad).expect_err("another outcome's query");
        let out = ingest(&s_t, p_t, &bad, run_o, true);
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: the other outcome's query: {:?}", out.err());
        refused.push(why);
        // The signed leg's verdict (F_verdict, mark 43, its signatures verified in its run): the other release's
        // verdict at o8's cell (the same K_verdict, the other outcome) refused at its ingest (ld_verdict's Dv check);
        // the verdict left out, the ladder's last state refused at the discharge (ld_disch: Dv not zero, not taken).
        let vi = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::Verdict(_))).expect("the verdict's ingest");
        let other_name = if name == "s_a_win" { "s_b_win" } else { "s_a_win" };
        let ro = lr::row_trader(other_name);
        let (bad, bsrc) = ro.ingests.iter().find(|(i, _)| matches!(i, Ingest::Verdict(_))).cloned().expect("the other verdict");
        let (Ingest::Verdict(vb), Ingest::Verdict(vg)) = (&bad, &r.ingests[vi].0) else { unreachable!() };
        assert_eq!((vb.k_verdict, vb.outcome != vg.outcome), (vg.k_verdict, true), "{name}: o8's cell, the other outcome");
        let run_v = fact_run(name, &fid, &bad, &bsrc, &mut tally);
        let (s_v, p_v) = states[vi].clone();
        let why = ld::apply(&s_v, &bad).expect_err("the other release's verdict");
        let out = ingest(&s_v, p_v, &bad, run_v, true);
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: the other release's verdict: {:?}", out.err());
        let fault = crate::node::take_last_proving_error().expect("the prover's words");
        assert!(fault.contains("in ld_verdict"), "{name}: the other release's verdict refused in ld_verdict: {fault}");
        refused.push(why);
        let mut s_n = states[vi].clone();
        for (j, (i, _)) in r.ingests.iter().enumerate().skip(vi + 1) {
            let (p, _, _) = ingest(&s_n.0, s_n.1, i, fact_runs[j].clone(), false).unwrap_or_else(|e| panic!("{name}: without the verdict, ingest {j}: {e}"));
            s_n = (ld::apply(&s_n.0, i).expect("the reference"), p);
        }
        let honest_cells: Vec<(Ingest, Proven)> = r.cell_ingests().into_iter().zip(cruns.iter().cloned()).collect();
        let s_n = with_cells(name, &s_n, &honest_cells);
        let why = ld::discharge(&k, &s_n.0).expect_err("the verdict left out");
        let dw = LadderDischargeWork { carry: &k, state: &s_n.0, children: [0, 1] };
        let out = node(vec![kp.clone(), s_n.1], SofiWork::LadderDischarge(&dw), true);
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: the verdict left out: {:?}", out.err());
        let fault = crate::node::take_last_proving_error().expect("the prover's words");
        assert!(fault.contains("in ld_disch"), "{name}: the verdict left out refused in ld_disch: {fault}");
        refused.push(why);
        // s_wrong_signer's verdict cell (Core reads it Final at s_a_win's K_verdict; its bytes a verdict by the wrong
        // signer) in place of the verdict cell: refused at the discharge (its value id is not F_verdict's entry id).
        let fc = vector_fields(CELLS_RELEASE_TRADER).expect("the release cells");
        let ws = vault_step::sofi_cell_program::vector_reading(&fc, "s_wrong_signer_c0", "honest").expect("s_wrong_signer's verdict cell");
        let (fw, _, pw) = crate::sofi::cell::<StableProver>(&ws).expect("the cell reader reads it");
        tally.runs(name, "run F_cell (s_wrong_signer)", &pw);
        let vc = honest_cells.iter().position(|(i, _)| matches!(i, Ingest::Cell(f) if ld::cell_kind(&f.namespace) == Some(ld::CELL_VERDICT))).expect("the verdict cell");
        let Ingest::Cell(hv) = &honest_cells[vc].0 else { unreachable!() };
        assert_eq!((fw.key, ld::cell_kind(&fw.namespace)), (hv.key, Some(ld::CELL_VERDICT)), "{name}: s_wrong_signer's verdict cell is at K_verdict");
        assert_ne!(fw.value_id, hv.value_id, "{name}: other bytes");
        let mut cs = honest_cells.clone();
        cs[vc] = (Ingest::Cell(fw), pw.run().clone());
        let (st, at) = with_cells(name, &states[r.ingests.len()], &cs);
        refused.push(forged_discharge(name, &k, &kp, &st, at, "s_wrong_signer's verdict cell (s_a_win's K_verdict, other bytes) in place of the verdict cell"));
        eprintln!("TR {name:16} the signed verdict's refusals by constraint: the other release's verdict (ld_verdict), none (ld_disch), s_wrong_signer's verdict cell (ld_disch)");
    }
    if PAY_ROWS.iter().all(|r| paid.contains_key(r)) {
        assert_eq!(
            pay_refused,
            [
                "k_route_pay: the same step over the carry still owing its facts (before the ladder's discharge)",
                "k_route_pay: the same step over a statement of the third program that is not mark 18 (the ladder's state, mark 41)",
                "r_a_wins_pay: the same step over the carry still owing its facts (before the ladder's discharge)",
                "r_a_wins_pay: the same step over a statement of the third program that is not mark 18 (the ladder's state, mark 41)",
                "s_a_win_pay: the same step over the carry still owing its facts (before the ladder's discharge)",
                "s_a_win_pay: the same step over a statement of the third program that is not mark 18 (the ladder's state, mark 41)",
                "s_a_win_pay: the same step over T's conditional carry of another resolution at q (r_a_wins', another root)",
                "o9: O's step at 9 over T's discharged conditional carry at 8 (another register's carry)",
            ]
        );
    }
    if only.is_none() {
        assert_eq!(
            refused,
            [
                "the setups' network is not the chain's pinned set",
                "a carry without the trader's parent carry",
                "another register's carry as the trader's parent",
                CELLS,
                CELLS,
                CELLS,
                CELLS,
                "F_cell's namespace is not its kind's",
                CELLS,
                "F_claim is not the carry's claim",
                CELLS,
                "F_val is not Valid",
                "F_rv is not Valid with item 6 for F",
                "F_bal is not of P's trader over the exercise's balances",
                "no such core",
                "F_bal's facts are not facts the ladder took",
                "the facts taken are not F_val's evidence (FP_ev)",
                CELLS,
                "the later links are not at two later route positions",
                "the duel facts name another match than the vault's terms (Core: NotThisCell)",
                "the match cell's fact names another match than the Start (Core: NotThisMatch)",
                "the duel facts name another match than the vault's terms (Core: NotThisCell)",
                "the carry's verdict digest (Dv) is not the signed terms' K_verdict and query",
                "the carry's verdict digest (Dv) is not the signed terms' K_verdict and query",
                "the release's outcome is not the terms' query",
                "the carry's verdict digest (Dv) is not the verdict's K_verdict and outcome",
                "a signed escrow leg's verdict is taken once",
                CELLS,
                "the carry's verdict digest (Dv) is not the signed terms' K_verdict and query",
                "the carry's verdict digest (Dv) is not the signed terms' K_verdict and query",
                "the release's outcome is not the terms' query",
                "the carry's verdict digest (Dv) is not the verdict's K_verdict and outcome",
                "a signed escrow leg's verdict is taken once",
                CELLS,
            ]
        );
        // Every realized row discharges over Core's busy readings, each refused copy discharged by its refusal; a busy
        // cell taken without its refusal is refused, on every row.
        assert_eq!(
            blocked,
            ["k_route", "k_route_closure", "r_a_wins", "r_b_wins", "r_void", "r_b_wins_x", "s_a_win", "s_b_win"].map(|n| format!("{n}: F_cell owes refusals"))
        );
    }
    eprintln!(
        "TR {} proofs beside O's and T's registers, worst {} (at the bound for signing proofs), under 2^24 by {}; proving {} s, {} s in all",
        tally.proofs,
        tally.worst,
        GATE.saturating_sub(tally.worst),
        tally.ms / 1000,
        t0.elapsed().as_secs()
    );
}

/// The second trader U (`sofi_route_trader_u.bin`): O's rows of `sofi_route_trader_escrow.bin`, then O's transfer to U
/// (o11), and U from its faucet claim through its credit of o11 and its setups with O's market vaults (u3, u4).
const TRADER_U: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_trader_u.bin");
/// U's k_route over o4, o5, P at U's position 4, Core-realized at q 5 (`sofi_route_keyed_trader_u.bin`).
const KEYED_TRADER_U: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_keyed_trader_u.bin");
const U_ROWS: [&str; 4] = ["u1", "u2", "u3", "u4"];

/// The guest's source line and fault the prover gave for the last node this thread failed to prove: the line's text
/// (of the second program's source) and the fault's two words (`had`, `new`) when it is a write-once conflict.
fn refusing_constraint() -> (String, Option<(String, String)>) {
    let why = crate::node::take_last_proving_error().expect("the prover's words for the refused node");
    let at = why.rfind("(line ").unwrap_or_else(|| panic!("no source line in {why:?}"));
    let n: usize = why[at + 6..].split(')').next().and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("no line number in {why:?}"));
    let line = crate::guest::guest_source(crate::GuestVersion::V2).lines().nth(n - 1).expect("the line").trim().to_string();
    let words = why.split_once("had ").and_then(|(_, r)| r.split_once(", new ")).map(|(had, r)| (had.to_string(), r.split_whitespace().next().unwrap_or("").to_string()));
    (line, words)
}

/// A word as the prover's fault prints it (`lean_vm_core` `word`): its limbs, most significant first.
fn word_of(w: primitives::field::F128) -> String {
    format!("{:x}:{:x}", w.c1, w.c0)
}

/// T's payment after its resolved k_route (`sofi_after_resolved.bin`'s `k_route_pay`, Core-accepted at 6, proven over
/// T's own discharged carry by the test above) with ANOTHER register's discharged conditional carry forced as its
/// conditional parent: the second trader U's, at the same position q 5, of the same k_route shape over the same vaults
/// o4, o5. O and U proven by V2 (O o1..o11, U u1..u4, U's credit sourced by O's carry at o11); U's k_route carry proven
/// by V3 over U's carry at 4 as the trader's parent, and the ladder discharges it to owing nothing (mark 18). The step
/// is refused by the step's own comparison of its parent's cells with its own: the parent's genesis (cells 4, 5) is not
/// the step's (`ec_prev[GEN ** i] == own_econ[GEN ** i]`, the second program's economic slot). Kind, position, network
/// and owed all agree, so no earlier comparison refuses it.
#[test]
fn t_s_payment_over_another_registers_discharged_conditional_carry_is_refused_by_constraint() {
    StableProver::init();
    let t0 = std::time::Instant::now();
    let fu = vector_fields(TRADER_U).expect("U's vector");
    let pinned: D32 = fu["storage_set_id"].try_into().expect("32");
    assert_eq!(pinned, pinned_set(), "the network's pinned set");
    assert_eq!(
        std::str::from_utf8(fu["rows"]).unwrap(),
        ["o1", "o2", "o3", "o4", "o5", "o6", "t1", "t2", "t3", "t4", "o7", "o8", "o9", "o10", "t5", "t6", "t7", "o11", "u1", "u2", "u3", "u4"].join(",")
    );
    let o_rows: Vec<&str> = O_ROWS.iter().copied().chain(["o11"]).collect();
    let oc = register::carried_with(&fu, &["o1"], &o_rows, &[], &[]);
    let uc = register::carried_with(&fu, &["o1", "t1", "u1"], &U_ROWS, &[], &oc);
    let carries: std::collections::BTreeMap<String, Proven> = oc.iter().chain(uc.iter()).cloned().collect();
    for row in o_rows.iter().chain(U_ROWS.iter()) {
        let k = carries[*row].0.economic.expect("a carry");
        assert_eq!((k.kind, k.owed), (crate::EconomicKind::Carry, [0; 32]), "{row}: a carry owing nothing");
    }
    let mut tally = Tally::default();

    // U's k_route: the runs over U's real history and authority, the chain with U's carry at 4 as the parent child, the
    // carry, the ladder.
    let fk = vector_fields(KEYED_TRADER_U).expect("U's keyed route vector");
    assert_eq!(std::str::from_utf8(fk["rows"]).unwrap(), "k_route");
    let name = "k_route";
    let g = |k: &str| fk[format!("{name}_{k}").as_str()];
    assert_eq!(g("verdict"), b"realized", "U's k_route: Core's verdict");
    let parent_carry = carries["u4"].clone();
    let ps = parent_carry.0.economic.expect("U's carry");
    let rp = real_parent_of(&fu, &carries, &U_ROWS);
    let (cr, xr, sr, parent, [claim_run, exercise_run, setups_run], worst) = runs_with(&fk, name, Some(&rp));
    tally.worst = tally.worst.max(worst);
    eprintln!("TR U {name:14} runs: worst {worst} committed words at the bound, margin {}", GATE - worst);
    assert_eq!(parent.history, ps.history, "U's k_route: the setups are read under U's real history at P's position");
    assert_eq!(cr.precommit_position, 4, "U's k_route: P at U's position 4");
    let creations: Vec<ca::Creation> =
        (0..cr.legs.len()).map(|i| real_creation(&fu, &carries, std::str::from_utf8(g(&format!("creation_row{i}"))).unwrap(), g(&format!("creation_head{i}")))).collect();
    let vs = ca::Vaults { pinned, creations };
    let r = lr::row_trader_u(name);
    let dv = r.terms_verdict();
    let end = with_trader_parent(1, ps, || -> Result<Proven, AggregateError> {
        let w = aggregation::sofi::CarryChainWork { setups: &sr, vaults: &vs, leg: 0, child: 0 };
        let (mut at, s, ms) = node(vec![setups_run.clone(), parent_carry.clone()], SofiWork::CarryValues(&w), false)?;
        tally.add("U k_route", "values 0+P", &s, ms);
        pair_gate("U k_route", "values 0+P", &s);
        for leg in 0..vs.creations.len() {
            for statement in [false, true] {
                if leg == 0 && !statement {
                    continue;
                }
                let what = format!("{} {leg}", if statement { "statement" } else { "values" });
                let (p, s, ms) = chain_node(&sr, &vs, leg, statement, at)?;
                chain_gate("U k_route", &what, &s, ms);
                tally.add("U k_route", &what, &s, ms);
                at = p;
            }
        }
        Ok(at)
    })
    .unwrap_or_else(|e| panic!("U's k_route: the chain: {e}"));
    let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
    let (facts, s, ms) = node(vec![claim_run, exercise_run], SofiWork::CarryFacts(&fw), false).expect("the carry's facts");
    tally.add("U k_route", "carry's facts", &s, ms);
    let mut want = ca::check(&cr, &xr, &sr, &vs, &parent, true).unwrap_or_else(|why| panic!("U's k_route: the carry's reference over U's real parent: {why}"));
    want.verdict = dv;
    assert_eq!((want.network, want.anchors, want.authority, want.root_prev), (ps.network, ps.history, ps.authority, ps.root), "U's k_route: the carry names U's carry");
    let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized: true, children: [0, 1] };
    let (kp, s, ms) = with_trader_parent(1, ps, || with_signed_verdict(dv, || node(vec![facts, end], SofiWork::Carry(&work), false)))
        .unwrap_or_else(|e| panic!("U's k_route: the carry over U's real parent: {e}"));
    tally.add("U k_route", "carry", &s, ms);
    pair_gate("U k_route", "carry", &s);
    let st = kp.0.economic.expect("the carry's statement");
    assert_eq!(st, carry_statement(&want), "U's k_route: the carry states the reference's carry");
    assert_eq!(st.witness, ca::creations_digest(&vs), "U's k_route: W names O's real T");
    assert_ne!(st.owed, [0; 32], "U's k_route: the ladder's facts are owed");
    assert_eq!((r.claim.claim_id, r.exercise.exercise_id), (cr.claim_id, xr.exercise_id), "U's k_route: the ladder's row is the carry's");
    let (states, _, discharged, _) = ladder("U k_route", &r, &want, &kp, &mut tally);
    assert_eq!(busy_cells("U k_route", &r, &want, &kp, &states[r.ingests.len()], &mut tally), "F_cell owes refusals", "U's k_route: a busy cell without its refusal");
    let d = discharged.0.economic.expect("U's discharged carry");
    assert_eq!((d.kind, d.position, d.owed), (crate::EconomicKind::SofiCarry, 5, [0; 32]), "U's carry at q 5, owing nothing");
    assert_eq!(discharged.1.program, crate::GuestVersion::V3, "a proof of the third program");

    // T's payment at 6 over U's discharged carry, forced as its conditional parent.
    let fa = vector_fields(AFTER).expect("sofi_after_resolved.bin");
    let row = "k_route_pay";
    assert_eq!(register::field(&fa, row, "verdict"), b"accepted", "{row}: Core accepts the payment");
    assert_eq!(register::field(&fa, row, "resolved_from"), b"k_route", "{row}");
    let i = register::inputs(&fa, row);
    assert_eq!(i.position_prev, d.position, "{row}: the payment is at q + 1 of U's carry's q");
    assert_eq!(i.storage_set_id, d.network, "{row}: the same network");
    assert_ne!(i.genesis, d.genesis, "{row}: another register");
    assert_ne!(i.device, d.device, "{row}: another device");
    assert_ne!(i.root_prev, d.root, "{row}: another root");
    let _ = crate::node::take_last_proving_error();
    let out = forced_step(&fa, row, std::slice::from_ref(&discharged));
    assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{row} over U's discharged carry");
    let (line, words) = refusing_constraint();
    assert_eq!(line, "assert ec_prev[GEN ** i] == own_econ[GEN ** i]", "{row}: the constraint that refuses it");
    let (u_g, t_g) = (word_of(vault_step::program::cells(&d.genesis)[0]), word_of(vault_step::program::cells(&i.genesis)[0]));
    let (had, new) = words.expect("a write-once conflict");
    let mut pair = [had, new];
    pair.sort();
    let mut want_pair = [u_g, t_g];
    want_pair.sort();
    assert_eq!(pair, want_pair, "{row}: refused at the parent's genesis (cell 4: U's) against the step's (T's)");
    eprintln!("TR {row:16} over U's discharged conditional carry at q 5: refused by `{line}` at cell 4 (the genesis: U's against T's)");
    eprintln!(
        "TR {} proofs beside O's and U's registers, worst {} (at the bound for signing proofs), under 2^24 by {}; proving {} s, {} s in all",
        tally.proofs,
        tally.worst,
        GATE.saturating_sub(tally.worst),
        tally.ms / 1000,
        t0.elapsed().as_secs()
    );
}

/// Releases by T Core resolves Void (`sofi_void_trader.bin`).
const VOID: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_void_trader.bin");

/// The ladder over the carry `kp` (the reference's `k`) whose discharge the reference refuses: head, every ingest and
/// every cell taken honestly (each fact's and cell's run proven, or `runs` reused), the discharge forged and refused by
/// a constraint in `ld_disch`. Returns the reference's refusal.
fn ladder_refused(name: &str, r: &lr::Row, k: &ca::Carry, kp: &Proven, runs: Option<(&[Option<Proven>], &[Proven])>, what: &str, tally: &mut Tally) -> &'static str {
    let fid = r.claim.fulfillment_id;
    let (vres, vp) = crate::sofi::val::<StableProver>(&r.op, &r.ev, &fid).expect("F_val");
    assert_eq!(vres, r.val, "{name}: F_val is the reference's");
    let head = LadderHeadWork { carry: k, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), needs: &r.needs, children: [0, 1] };
    let (mut at, s, ms) = node(vec![kp.clone(), vp.run().clone()], SofiWork::LadderHead(&head), false).unwrap_or_else(|e| panic!("{name}: the head: {e}"));
    tally.add(name, "head", &s, ms);
    let mut state = ld::head(&ld::Head { carry: k, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), needs: &r.needs }).expect("the head");
    let (fruns, cruns): (Vec<Option<Proven>>, Vec<Proven>) = match runs {
        Some((f, c)) => (f.to_vec(), c.to_vec()),
        None => (r.ingests.iter().map(|(i, src)| fact_run(name, &fid, i, src, tally)).collect(), cell_runs(name, r, tally)),
    };
    let all: Vec<(Ingest, Option<Proven>)> =
        r.ingests.iter().map(|(i, _)| i.clone()).zip(fruns).chain(r.cell_ingests().into_iter().zip(cruns.into_iter().map(Some))).collect();
    for (j, (i, run)) in all.into_iter().enumerate() {
        let (p, s, ms) = ingest(&state, at, &i, run, false).unwrap_or_else(|e| panic!("{name}: ingest {j}: {e}"));
        tally.add(name, &format!("ingest {j}"), &s, ms);
        state = ld::apply(&state, &i).expect("the reference takes it");
        at = p;
    }
    let why = ld::discharge(k, &state).expect_err("the reference refuses the discharge");
    let _ = crate::node::take_last_proving_error();
    let dw = LadderDischargeWork { carry: k, state: &state, children: [0, 1] };
    let out = node(vec![kp.clone(), at], SofiWork::LadderDischarge(&dw), true);
    assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: {what}: {:?}", out.err());
    let fault = crate::node::take_last_proving_error().expect("the prover's words");
    assert!(fault.contains("in ld_disch"), "{name}: {what}: refused in ld_disch: {fault}");
    eprintln!("TR {name:16} refused by constraint (ld_disch): {what}");
    why
}

/// Void by Core's rule over T's real register and parent (`sofi_void_trader.bin`; Core's `resolve_position`,
/// dsm/src/sofi/resolution.rs 603-637). The three rows share s_a_win's route (P at T's position 7, a-win over o8), so one
/// set of runs, one chain and one facts node serve them; the carry node states the branch (Realized: C_q's realize
/// root, owed `owed(true, ..)`; Void: its void root, `owed(false, ..)`).
/// - `s_a_win_void` (o8's verdict cell final on `b-win`: `VerdictStanding::Lost`, rung 5): its Void carry discharges
///   owing nothing at the void root. Refused by constraint: a carry stating Realized over the same facts (ld_disch),
///   and the lost verdict taken as a verdict on the release's outcome (ld_verdict).
/// - `s_a_win` (Core realizes it): a carry stating Void over its facts (ld_disch: nothing lost).
/// - `s_a_win_key_lost` (the attempt key final on `s_b_win`'s exercise: a reserved key lost, rung 5): its Void carry is
///   not discharged (ld_disch: the attempt cell is not this exercise's; no arm reads another operation's exercise).
/// - `r_a_wins_match_lost` (o7's match cell final on `e_equiv_a`, b-wins) and `r_a_wins_withdrawn` (o7's start cell
///   final on the Withdraw `w_a`, void), the release `a-wins` over r_a_wins' route (computed, `VerdictStanding::Lost`,
///   computed.rs 1035-1064, rung 5): each leg's chain through its consumer (the duel's label in E64, the terms queried
///   at the release's outcome), its Void carry discharges owing nothing at the void root. Refused by constraint: a
///   carry stating Realized over the same facts (ld_disch), the lost bit claimed clear and the release's outcome
///   claimed as the duel's label (ld_cells, the head).
/// - `r_a_wins` (Core realizes it): a carry stating Void over its facts (ld_disch), and its lost bit claimed set
///   (ld_cells).
#[test]
fn void_rows_by_a_trader_with_a_proven_register_discharge_by_cores_rule() {
    StableProver::init();
    let t0 = std::time::Instant::now();
    let o = vector_fields(TRADER).expect("the trader's vector");
    let fv = vector_fields(VOID).expect("the Void vector");
    let fr = vector_fields(RELEASE_TRADER).expect("the release routes vector");
    for row in ["s_a_win_void", "s_a_win_key_lost", "r_a_wins_match_lost", "r_a_wins_withdrawn"] {
        assert_eq!(fv[format!("{row}_verdict").as_str()], b"void", "{row}: Core's verdict");
    }
    assert_eq!(fr["s_a_win_verdict"], b"realized", "s_a_win: Core's verdict");
    for row in ["s_a_win_void", "s_a_win_key_lost"] {
        for k in ["claim", "exercise", "setup0", "creation_row0", "creation_head0"] {
            assert_eq!(fv[format!("{row}_{k}").as_str()], fr[format!("s_a_win_{k}").as_str()], "{row}: s_a_win's {k}");
        }
    }
    let pinned: D32 = o["storage_set_id"].try_into().expect("32");
    let carries = registers(&o);
    let mut tally = Tally::default();
    let mut refused: Vec<&'static str> = vec![];
    let name = "s_a_win_void";
    let ps = carries["t7"].0.economic.expect("T's carry");
    let rp = real_parent(&o, &carries, "t7");
    let (cr, xr, sr, parent, [claim_run, exercise_run, setups_run], worst) = runs_with(&fv, name, Some(&rp));
    tally.worst = tally.worst.max(worst);
    let creations = vec![real_creation(&o, &carries, "o8", fv["s_a_win_void_creation_head0"])];
    let vs = ca::Vaults { pinned, creations };
    let rv = lr::row_void(name);
    let rs = lr::row_trader("s_a_win");
    let rk = lr::row_void("s_a_win_key_lost");
    let dv = rv.terms_verdict();
    assert_eq!((dv, rs.terms_verdict(), rk.terms_verdict()), (dv, dv, dv), "one Dv: the release's");
    let end = with_trader_parent(1, ps, || {
        with_signed_verdict(dv, || -> Result<Proven, AggregateError> {
            let w = aggregation::sofi::CarryChainWork { setups: &sr, vaults: &vs, leg: 0, child: 0 };
            let (at, s, ms) = node(vec![setups_run.clone(), carries["t7"].clone()], SofiWork::CarryValues(&w), false)?;
            tally.add(name, "values 0+P", &s, ms);
            let (p, s, ms) = chain_node(&sr, &vs, 0, true, at)?;
            tally.add(name, "statement 0", &s, ms);
            Ok(p)
        })
    })
    .unwrap_or_else(|e| panic!("the chain: {e}"));
    let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
    let (facts, s, ms) = node(vec![claim_run, exercise_run], SofiWork::CarryFacts(&fw), false).expect("the carry's facts");
    tally.add(name, "carry's facts", &s, ms);
    // The carry stating each branch.
    let carry = |realized: bool, tally: &mut Tally| -> (ca::Carry, Proven) {
        let mut want = ca::check(&cr, &xr, &sr, &vs, &parent, realized).unwrap_or_else(|why| panic!("the carry's reference: {why}"));
        want.verdict = dv;
        let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized, children: [0, 1] };
        let (kp, s, ms) = with_trader_parent(1, ps, || with_signed_verdict(dv, || node(vec![facts.clone(), end.clone()], SofiWork::Carry(&work), false)))
            .unwrap_or_else(|e| panic!("the carry (realized {realized}): {e}"));
        tally.add(name, if realized { "carry (Realized)" } else { "carry (Void)" }, &s, ms);
        assert_eq!(kp.0.economic, Some(carry_statement(&want)), "the carry states the reference's (realized {realized})");
        assert_eq!(want.root, if realized { cr.realize_root } else { cr.void_root }, "the root after (realized {realized})");
        assert_ne!(want.owed, [0; 32]);
        (want, kp)
    };
    let (kv, kpv) = carry(false, &mut tally);
    let (kr, kpr) = carry(true, &mut tally);
    // s_a_win_void: Void owes nothing at the void root.
    let (states, fact_runs, discharged, cruns) = ladder(name, &rv, &kv, &kpv, &mut tally);
    let d = discharged.0.economic.expect("the discharged carry");
    assert_eq!((d.owed, d.root, d.position), ([0; 32], cr.void_root, cr.position), "{name}: Void, owing nothing, at the void root");
    eprintln!("TR {name:16} Void carry discharged owing nothing at the void root");
    // Realized over Void's facts.
    refused.push(ladder_refused(name, &rv, &kr, &kpr, Some((&fact_runs, &cruns)), "a carry stating Realized over a verdict lost", &mut tally));
    // The lost verdict taken as a verdict on the release's outcome.
    let vi = rv.ingests.iter().position(|(i, _)| matches!(i, Ingest::VerdictLost { .. })).expect("the lost verdict");
    let Ingest::VerdictLost { f: lostf, .. } = rv.ingests[vi].0.clone() else { unreachable!() };
    let bad = Ingest::Verdict(lostf);
    let (s_v, p_v) = states[vi].clone();
    let why = ld::apply(&s_v, &bad).expect_err("the lost verdict is not Dv's");
    let _ = crate::node::take_last_proving_error();
    let out = ingest(&s_v, p_v, &bad, fact_runs[vi].clone(), true);
    assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: the lost verdict as Final: {:?}", out.err());
    let fault = crate::node::take_last_proving_error().expect("the prover's words");
    assert!(fault.contains("in ld_verdict"), "{name}: the lost verdict as Final refused in ld_verdict: {fault}");
    eprintln!("TR {name:16} refused by constraint (ld_verdict): the lost verdict taken as one on the release's outcome");
    refused.push(why);
    // Void over s_a_win's facts (Core: Realized).
    refused.push(ladder_refused("s_a_win", &rs, &kv, &kpv, None, "a carry stating Void over Realized facts", &mut tally));
    // s_a_win_key_lost: no carry on its own branch.
    refused.push(ladder_refused("s_a_win_key_lost", &rk, &kv, &kpv, None, "a Void carry over a key lost (the attempt cell holds another exercise)", &mut tally));

    // The computed releases over o7: r_a_wins' route, exercise and claim, the duel's label lost (Void) or the release's
    // outcome (r_a_wins, Realized).
    let duel = vector_fields(DUEL).expect("sofi_duel.bin");
    let start = vector_fields(DUEL_START).expect("sofi_duel_start.bin");
    let occupant = |row: &str| -> &'static [u8] {
        duel.get(format!("{row}_bytes").as_str()).or_else(|| start.get(format!("{row}_bytes").as_str())).copied().expect("a duel row")
    };
    for row in ["r_a_wins_match_lost", "r_a_wins_withdrawn"] {
        for k in ["claim", "exercise", "setup0", "creation_row0", "creation_head0", "label"] {
            assert_eq!(fv[format!("{row}_{k}").as_str()], fr[format!("r_a_wins_{k}").as_str()], "{row}: r_a_wins' {k}");
        }
    }
    assert_eq!(fr["r_a_wins_verdict"], b"realized", "r_a_wins: Core's verdict");
    // The leg's chain through its consumer and the carry stating each branch, over T's real parent.
    let computed = |name: &str, f: &Fields, tally: &mut Tally| -> [(ca::Carry, Proven); 2] {
        let g = |k: &str| f[format!("{name}_{k}").as_str()];
        let (cr, xr, sr, parent, [claim_run, exercise_run, setups_run], worst) = runs_with(f, name, Some(&rp));
        tally.worst = tally.worst.max(worst);
        let mut creations = vec![real_creation(&o, &carries, "o7", g("creation_head0"))];
        let st = std::str::from_utf8(g("start_row")).unwrap();
        let mt = f.get(format!("{name}_match_row").as_str()).map(|m| std::str::from_utf8(m).unwrap());
        let duel_run = |row: &str| {
            let (r, _, p) = crate::sofi::duel::<StableProver>(occupant(row)).expect("the duel piece proves the occupant");
            (r, p.run().clone())
        };
        let (sres, srun) = duel_run(st);
        let mres = mt.map(duel_run);
        let m = vault_step::sofi_terms_program::read_bytes(o["o7_terms"]);
        let (tres, _, tp) = crate::sofi::terms::<StableProver>(&m, label_of(g("label"))).expect("the terms piece proves");
        let consumer = ca::Consumer { start: sres, matched: mres.as_ref().map(|m| m.0.clone()), terms: tres };
        creations[0].consumer = Some(consumer.clone());
        let vs = ca::Vaults { pinned, creations };
        let end = with_trader_parent(1, ps, || -> Result<Proven, AggregateError> {
            let mut kids = vec![srun];
            kids.extend(mres.map(|m| m.1));
            let pw = crate::sofi::DuelPairWork { consumer: &consumer, children: (0, mt.map(|_| 1)) };
            let (pair, s, ms) = node(kids, SofiWork::DuelPair(&pw), false)?;
            tally.add(name, "duel pair", &s, ms);
            let cw = crate::sofi::ConsumerWork { consumer: &consumer, children: [0, 1] };
            let (cons, s, ms) = node(vec![pair, tp.run().clone()], SofiWork::Consumer(&cw), false)?;
            tally.add(name, "consumer", &s, ms);
            pair_gate(name, "consumer", &s);
            let w = aggregation::sofi::CarryChainWork { setups: &sr, vaults: &vs, leg: 0, child: 0 };
            let (values, s, ms) = node(vec![setups_run.clone(), carries["t7"].clone()], SofiWork::CarryValues(&w), false)?;
            tally.add(name, "values 0+P", &s, ms);
            pair_gate(name, "values 0+P", &s);
            let bw = crate::sofi::CarryBindWork { setups: &sr, vaults: &vs, leg: 0, children: [0, 1] };
            let (bind, s, ms) = node(vec![values, cons], SofiWork::CarryBind(&bw), false)?;
            tally.add(name, "binding", &s, ms);
            pair_gate(name, "binding", &s);
            let (stmt, s, ms) = chain_node(&sr, &vs, 0, true, bind)?;
            tally.add(name, "statement 0", &s, ms);
            Ok(stmt)
        })
        .unwrap_or_else(|e| panic!("{name}: the chain: {e}"));
        let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
        let (facts, s, ms) = node(vec![claim_run, exercise_run], SofiWork::CarryFacts(&fw), false).expect("the carry's facts");
        tally.add(name, "carry's facts", &s, ms);
        [false, true].map(|realized| {
            let want = ca::check(&cr, &xr, &sr, &vs, &parent, realized).unwrap_or_else(|why| panic!("{name}: the carry's reference: {why}"));
            let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized, children: [0, 1] };
            let (kp, s, ms) = with_trader_parent(1, ps, || node(vec![facts.clone(), end.clone()], SofiWork::Carry(&work), false))
                .unwrap_or_else(|e| panic!("{name}: the carry (realized {realized}): {e}"));
            tally.add(name, if realized { "carry (Realized)" } else { "carry (Void)" }, &s, ms);
            assert_eq!(kp.0.economic, Some(carry_statement(&want)), "{name}: the carry states the reference's (realized {realized})");
            assert_eq!(want.root, if realized { cr.realize_root } else { cr.void_root }, "{name}: the root after (realized {realized})");
            (want, kp)
        })
    };
    // A head whose hints the prover forges (`needs`): refused by a constraint in ld_cells.
    let forged_head = |name: &str, r: &lr::Row, needs: &ld::Needs, k: &ca::Carry, kp: &Proven, what: &str| -> &'static str {
        let h = ld::Head { carry: k, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), needs };
        let why = ld::head(&h).expect_err("the reference refuses the head");
        let (_, vp) = crate::sofi::val::<StableProver>(&r.op, &r.ev, &r.claim.fulfillment_id).expect("F_val");
        let _ = crate::node::take_last_proving_error();
        let head = LadderHeadWork { carry: k, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), needs, children: [0, 1] };
        let out = node(vec![kp.clone(), vp.run().clone()], SofiWork::LadderHead(&head), true);
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: {what}: {:?}", out.err());
        let fault = crate::node::take_last_proving_error().expect("the prover's words");
        assert!(fault.contains("in ld_cells"), "{name}: {what}: refused in ld_cells: {fault}");
        eprintln!("TR {name:20} refused by constraint (ld_cells): {what}");
        why
    };
    for name in ["r_a_wins_match_lost", "r_a_wins_withdrawn"] {
        let r = lr::row_void(name);
        let [(kv, kpv), (kr, kpr)] = computed(name, &fv, &mut tally);
        assert_eq!(kv.links, lr::carry_branch(&r, false).links, "{name}: the chain's links are the row's (E64 with the duel's label)");
        let (_, fact_runs, discharged, cruns) = ladder(name, &r, &kv, &kpv, &mut tally);
        let d = discharged.0.economic.expect("the discharged carry");
        assert_eq!((d.owed, d.root, d.position), ([0; 32], r.claim.void_root, r.claim.position), "{name}: Void, owing nothing, at the void root");
        eprintln!("TR {name:20} Void carry discharged owing nothing at the void root");
        refused.push(ladder_refused(name, &r, &kr, &kpr, Some((&fact_runs, &cruns)), "a carry stating Realized over a computed verdict lost", &mut tally));
        let mut n = r.needs.clone();
        n.claim_lost = Some(false);
        refused.push(forged_head(name, &r, &n, &kv, &kpv, "the computed verdict's lost bit claimed clear"));
        let mut n = r.needs.clone();
        n.label = Some(b"a-wins".to_vec());
        refused.push(forged_head(name, &r, &n, &kv, &kpv, "the release's outcome claimed as the duel's label"));
    }
    {
        let name = "r_a_wins";
        let r = lr::row_trader(name);
        let [(kv, kpv), _] = computed(name, &fr, &mut tally);
        refused.push(ladder_refused(name, &r, &kv, &kpv, None, "a carry stating Void over Realized facts (computed)", &mut tally));
        let mut n = r.needs.clone();
        n.claim_lost = Some(true);
        refused.push(forged_head(name, &r, &n, &kv, &kpv, "the computed verdict's lost bit claimed set on the release's own outcome"));
    }
    assert_eq!(
        refused,
        [
            "a carry stating Realized over a verdict lost (Core: Void, rung 5)",
            "the carry's verdict digest (Dv) is not the verdict's K_verdict and outcome",
            "a carry stating Void with nothing lost (Core: Realized at rung 3, or no position)",
            CELLS,
            "a carry stating Realized over a verdict lost (Core: Void, rung 5)",
            "a computed verdict lost read as not lost (its label is not the release's outcome)",
            "the start and match cells are not the carry's (E64)",
            "a carry stating Realized over a verdict lost (Core: Void, rung 5)",
            "a computed verdict lost read as not lost (its label is not the release's outcome)",
            "the start and match cells are not the carry's (E64)",
            "a carry stating Void with nothing lost (Core: Realized at rung 3, or no position)",
            "a computed verdict read as lost on the release's own outcome",
        ]
    );
    eprintln!(
        "TR void: {} proofs, worst {} committed words (margin {}), proving {} ms, {} ms in all",
        tally.proofs,
        tally.worst,
        GATE - tally.worst,
        tally.ms,
        t0.elapsed().as_millis()
    );
}
