// SPDX-License-Identifier: MIT OR Apache-2.0

//! A resolved SoFi position's conditional carry, made with the economic engine's third program (V3), and its ladder
//! discharge, to a carry owing nothing (mark 18): what Core takes the position through
//! (`dsm::economic::payer_carry::verified_conditional_carry`, `bind_to_conditional`), and what the trader's next step
//! names as its conditional parent (the second program verifies it inside its recursion).
//!
//! The stages are the research build's (`aggregation::sofi_trader_tests`): the three runs (the claim at `K_root(q)`,
//! the exercise, the setups read under the trader's history), the first leg's values node verifying the trader's carry
//! at P as its parent child, the legs' creations chain (a signed escrow leg stating Dv), the carry's facts, the carry,
//! then the ladder: its head over F_val, one ingest node per fact (each fact's whole run proven by its piece, a signed
//! escrow leg's terms and the verdict holding its verdict cell among them), and the discharge. Every input is an exact
//! byte string Core produced or read; the pieces' references are checked as each node is made, and a refusal is an
//! error naming it.
//!
//! The ladder's branch is Core's `resolve_position` over the kept facts: Realized, or Void when a signed escrow leg's
//! verdict is on another outcome than the release's (taken once). A computed escrow leg has no carry (its branch is
//! its outcome program's to decide, and the third program's creation check refuses it), and no other Void is proven
//! here: the caller leaves those positions unproven by name, as it does attempts above 0 (AttemptLive).
//!
//! Pure: no storage, no network, no clock.

use econ_aggregation::sofi::{
    self as sofi, aggregate_sofi_work, carry_statement, ladder_statement, with_signed_verdict, with_trader_parent, CarryChainWork,
    CarryFactsWork, CarryWork, LadderDischargeWork, LadderHeadWork, LadderIngestWork, SofiWork,
};
use econ_aggregation::{AggregateProof, EconomicClaims, EconomicKind, GuestVersion};
use econ_prover::StableProver;
use econ_vault_step as vs;
use vs::history::{Entry, Fixed};
use vs::sofi_bal_program as bl;
use vs::sofi_carry_program::{self as ca, Authority, Parent};
use vs::sofi_claim_program as cp;
use vs::sofi_exercise_program as xp;
use vs::sofi_ladder_program::{self as ld, Ingest};
use vs::sofi_object_program as obj;
use vs::sofi_rv_program as rv;
use vs::sofi_setups_program::{LegFetch, Trader};
use vs::sofi_terms_program as tp;
use vs::sofi_tpol_program as tq;
use vs::sofi_val_program::{self as vp, Terms};
use vs::sofi_verdict_program as vd;
use vs::sofi_ws_program as ws;

use super::engine::{put, take, Many, Node, Recorder, D32};

/// The record a conditional carry is published in, as Core decodes it (`CONDITIONAL_CARRY_RECORD_MAGIC`): the carry
/// (its claims, then its proof, each length-prefixed), length-prefixed, then W's preimage, length-prefixed.
pub const RECORD_MAGIC: &[u8] = dsm::economic::payer_carry::CONDITIONAL_CARRY_RECORD_MAGIC;

/// The most legs a conditional position names (Core's `CONDITIONAL_MAX_LEGS`).
pub const MAX_LEGS: usize = 2;

/// One leg of P, as the trader holds it.
#[derive(Clone, Debug)]
pub struct Leg {
    /// The setup envelope the leg names, exact bytes.
    pub setup: Vec<u8>,
    /// The trader's position the setup was accepted at, and the claim registered there, exact bytes.
    pub setup_position: u64,
    pub setup_claim: Vec<u8>,
    /// Whether the setup is fetched from F's closure (no reference read).
    pub closure: bool,
    /// The vault's creating operation's head (its bytes from the tag), as its genesis holds it.
    pub creation_head: Vec<u8>,
    /// The owner's creation step statement's fields other than G, D, the position and X, in T's order: root_prev,
    /// root, manifest, od, C, signed, successor_addr, authority_position, authority_addr, witness_addr.
    pub creation_rest: [D32; 10],
}

/// What the ladder takes beside the carry's runs, each from Core's own objects, encoded as the research build's
/// producer encodes them (`reserve_vectors` `ladder_put`): piece 4's inputs (`input`, `evidence`, `member`), each
/// core's side (`ws`), the market vaults' policy objects and the named pre-balances (`objs`), each terms token's policy
/// that is not pre-rooted (`tpols`), and a signed escrow release's leg: its terms object and the verdict holding its
/// verdict cell.
#[derive(Clone, Debug)]
pub struct LadderObjects {
    pub input: Vec<u8>,
    pub evidence: Vec<u8>,
    pub member: bool,
    pub ws: Vec<u8>,
    pub objs: Vec<u8>,
    pub tpols: Vec<u8>,
    pub signed: Option<SignedLeg>,
}

/// A signed escrow release's leg as Core read it: the vault's terms object, and the verdict holding the vault's
/// verdict cell `K_verdict` with that cell's key, exact bytes.
#[derive(Clone, Debug)]
pub struct SignedLeg {
    pub terms: Vec<u8>,
    pub verdict: Vec<u8>,
    pub verdict_cell: D32,
}

/// Everything a conditional carry at q is proven from.
#[derive(Clone, Debug)]
pub struct ConditionalInputs {
    /// The 0x007A claim `K_root(q)` holds, exact bytes.
    pub claim: Vec<u8>,
    /// The exercise, exact bytes.
    pub exercise: Vec<u8>,
    /// The register set the network pins.
    pub pinned: D32,
    /// The trader's history entries at positions 1 ..= P, from its own carries there.
    pub history: Vec<Entry>,
    /// The trader's authority fact's fields at P.
    pub authority: Authority,
    /// The trader's carry at P (the second program's), the parent the first leg's values node verifies.
    pub parent: Node,
    /// P's legs, in P's order.
    pub legs: Vec<Leg>,
    pub ladder: LadderObjects,
    /// Whether Core resolved q Realized; else Void, proven only from a signed escrow verdict on another outcome.
    pub realized: bool,
}

/// A node of the legs' creations chain: a leg's values, or its statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChainNode {
    Values,
    Statement,
}

/// W's preimage as Core's record carries it: the pinned set and each leg's T, zeros for an absent second leg.
pub type Witness = [D32; 1 + MAX_LEGS];

/// The trader's authority fact's fields from its authority evidence at the authority position `position` (the
/// evidence's own reading, `econ::authority`); held to the fact the second program states for it.
pub fn authority_of(evidence: &[u8], genesis: &D32, device: &D32, position: &D32) -> Result<Authority, String> {
    let (a, _) = vs::econ::authority(evidence, genesis, device, position).map_err(|e| format!("the trader's authority: {e:?}"))?;
    let authority = Authority {
        addr: a.addr,
        genesis: *genesis,
        device: *device,
        position: *position,
        network: vs::facts::network(&a.network),
        key: a.key,
        root_key: a.root_key,
        delegated_key: a.delegated_key,
        dd: a.delegation_sign_digest,
        td: a.transition_sign_digest,
    };
    if Some(authority.fact()) != vs::econ_final_program::authority_fact_of(evidence) {
        return Err("the trader's authority fields are not the fact its evidence gives".into());
    }
    Ok(authority)
}

/// The ladder's row: the facts in the order the ladder takes them, and what each fact's run is proven from.
struct Row {
    claim: cp::Resolved,
    exercise: xp::Resolved,
    op: vp::Op,
    ev: vp::Ev,
    val: vp::Resolved,
    ingests: Vec<(Ingest, Src)>,
}

#[derive(Clone)]
enum Src {
    Rv(rv::RvIn),
    Ws(ws::WsIn),
    Obj(Vec<u8>),
    Tp(Vec<u8>),
    Era,
    Bal(bl::Input),
    Terms(Vec<u8>, Vec<u8>),
    Verdict(Vec<u8>, D32),
}

impl Row {
    /// Dv: the signed terms' verdict digest when the row takes signed terms, zeros otherwise.
    fn terms_verdict(&self) -> D32 {
        let signed = self.ingests.iter().find_map(|(i, _)| match i {
            Ingest::Terms { f, .. } => Some(ld::verdict_digest(f)),
            _ => None,
        });
        match signed {
            Some(dv) => dv,
            None => D32::default(),
        }
    }

    /// Whether the row takes a signed escrow verdict on another outcome than the release's (`VerdictStanding::Lost`):
    /// the one Void the ladder discharges.
    fn verdict_lost(&self) -> bool {
        self.ingests.iter().any(|(i, _)| matches!(i, Ingest::VerdictLost { .. }))
    }
}

/// The ladder's row from its objects (the research build's `sofi_ladder_rows::row_in`), refusing what the pieces'
/// references refuse.
fn row_of(claim: cp::Resolved, exercise_bytes: &[u8], l: &LadderObjects) -> Result<Row, String> {
    let exercise = xp::resolve(exercise_bytes).map_err(|e| format!("the exercise: {e}"))?;
    let fid = claim.fulfillment_id;
    if !(l.member && exercise.parent_in_closure) {
        return Err("the closure does not carry P's parent reference".into());
    }
    let op = vp::op_of(&l.input, l.member).map_err(|e| format!("piece 4's operation: {e}"))?;
    let ev = vp::ev_of(&l.evidence).map_err(|e| format!("piece 4's evidence: {e}"))?;
    let val = vp::walk(&op, &ev, &fid, None).1;
    let valid = val.outcome == vp::Outcome::Valid;
    if !valid {
        return Err(format!("piece 4 does not say Valid: {:?}", val.outcome));
    }
    let era = ld::era();
    let mut ingests = vec![];
    let rin = rv::RvIn {
        val: Some((valid, 0)),
        setups: Some(rv::Setups { legs: claim.legs.len() as u64, conformance_invalid: !valid, validation_invalid: !valid }),
        member: Some(l.member),
    };
    ingests.push((Ingest::Rv(rv::walk(&rin, &fid, None).1), Src::Rv(rin)));
    let mut market_of: std::collections::BTreeMap<D32, obj::Resolved> = Default::default();
    let (mut pres, mut objs, mut reads) = (vec![], vec![], vec![]);
    for (k, addr, bytes) in ld::objs_of(&l.objs).map_err(|e| format!("the objects: {e}"))? {
        let class = *[0x0007u16, 0x0009, 0x000A, 0x0061].get(usize::from(k)).ok_or("an object of an unknown class")?;
        let m = obj::read_bytes(class, &bytes);
        let f = obj::resolve(&m).map_err(|e| format!("an object: {e}"))?;
        if f.address != addr {
            return Err("an object is not at its address".into());
        }
        if f.class == 0 {
            market_of.insert(addr, f.clone());
        }
        if f.class == 3 {
            pres.push(f.clone());
        }
        reads.push(m);
        objs.push(f);
    }
    let close = matches!(op.body, vp::Body::Close { .. });
    let mut market_fact = None;
    for (x, code) in ws::sides_of(&l.ws).map_err(|e| format!("the sides: {e}"))? {
        if code != 0 {
            return Err(format!("a core's side is refused by Core ({code})"));
        }
        let f = ws::walk(&x, &fid, None).1;
        let escrow = x.state.slots[0] == x.state.slots[1] && x.state.slots[1] == x.state.slots[2];
        let market = if close && !escrow {
            let m = market_of.get(&x.state.slots[0]).ok_or("a close's market object is not held")?;
            market_fact = Some(m.clone());
            let fee = objs.iter().find(|o| o.address == x.state.slots[1]).ok_or("a close's fee object is not held")?;
            Some((m.token_a, m.token_b, fee.fee_bps))
        } else {
            None
        };
        ingests.push((Ingest::Ws { f, k: x.core_index, escrow, market }, Src::Ws(x.clone())));
    }
    for (f, m) in objs.iter().zip(&reads) {
        let bal = f.class == 3 || (close && market_fact.as_ref() == Some(f));
        ingests.push((Ingest::Obj { f: f.clone(), bal }, Src::Obj(m.clone())));
    }
    let tpols = ld::tpols_of(&l.tpols).map_err(|e| format!("the token policies: {e}"))?;
    for (v, t) in &ev.terms {
        let toks = match t {
            Terms::Market { token_a, token_b, .. } => vec![*token_a, *token_b],
            Terms::Escrow { token, .. } => vec![*token],
            _ => vec![],
        };
        for tk in toks.into_iter().filter(|tk| ev.tokens.contains_key(tk)) {
            if tk == era {
                ingests.push((Ingest::Era { vault: *v }, Src::Era));
            } else {
                let bytes = &tpols.iter().find(|p| p.0 == tk).ok_or("a terms token's policy is not held")?.1;
                let f = tq::resolve(bytes).map_err(|e| format!("a token policy: {e}"))?;
                ingests.push((Ingest::Tp { f, vault: *v }, Src::Tp(bytes.clone())));
            }
        }
    }
    let mut row = Row { claim, exercise, op, ev, val, ingests };
    let signed_terms = match &l.signed {
        None => None,
        Some(leg) => {
            let (vault, label) = match &row.op.body {
                vp::Body::Release { leg, outcome, .. } => (leg.vault, outcome.clone()),
                _ => return Err("a signed escrow leg beside an operation that is not a release".into()),
            };
            let m = tp::read_bytes(&leg.terms);
            let f = tp::resolve(&m, &label).map_err(|e| format!("the escrow leg's terms: {e}"))?;
            // F_bal takes a signed leg's terms (they are its escrow terms below).
            let bal = l.signed.is_some();
            row.ingests.push((Ingest::Terms { f: f.clone(), vault, bal }, Src::Terms(m, label.clone())));
            // The verdict holding the vault's verdict cell, its signatures verified: on the release's outcome
            // (`VerdictStanding::Final`), or on another (`Lost`), then held to Dv through the release's outcome as
            // F_terms holds it (its cells 10-14).
            let v = vd::resolve(&leg.verdict, &leg.verdict_cell).map_err(|e| format!("the verdict at K_verdict: {e}"))?;
            let i = if v.outcome == label {
                Ingest::Verdict(v)
            } else {
                Ingest::VerdictLost { f: v, release: f.fact_cells()[10..15].to_vec() }
            };
            row.ingests.push((i, Src::Verdict(leg.verdict.clone(), leg.verdict_cell)));
            Some(f)
        }
    };
    let pe = xp::preimage_bytes(exercise_bytes).map_err(|e| format!("P(E): {e}"))?;
    let items = xp::balance_items_of(pe).map_err(|e| format!("the balance items: {e}"))?;
    let input = bl::Input::from_items(row.claim.genesis, row.claim.device, &items, market_fact, signed_terms, pres)
        .map_err(|e| format!("F_bal's input: {e}"))?;
    let (_, list) = bl::rule(&input).map_err(|e| format!("F_bal: {e}"))?;
    let f = bl::Resolved::new(&input).map_err(|e| format!("F_bal: {e}"))?;
    row.ingests.push((Ingest::Bal { f, list }, Src::Bal(input)));
    Ok(row)
}

fn agg(e: econ_aggregation::AggregateError) -> String {
    format!("{e:?}")
}

/// One node of the third program over `kids`.
fn node(rec: &mut Recorder, stage: &str, kids: &[Node], work: SofiWork<'_>) -> Result<Node, String> {
    rec.stage(stage, || aggregate_sofi_work::<StableProver>(kids, work))
}

/// A piece's whole run, recorded as one stage.
fn run_of(rec: &mut Recorder, stage: &str, make: impl FnOnce() -> Result<sofi::Proofs, String>) -> Result<Node, String> {
    rec.stages_of(stage, || {
        let p = make()?;
        let proofs: Vec<&Node> = p.proofs.iter().collect();
        Ok(Many::of(p.run().clone(), &p.stats, &proofs))
    })
}

/// One fact's whole run, proven by its piece; the piece's fact held to the reference's. None for ERA (no fact).
fn fact_run(rec: &mut Recorder, fid: &D32, i: &Ingest, src: &Src) -> Result<Option<Node>, String> {
    let fact = ld::fact_of(i);
    let mut got = None;
    let run = match src {
        Src::Era => return Ok(None),
        Src::Rv(x) => run_of(rec, "ladder F_rv", || {
            let (r, p) = sofi::rv::<StableProver>(x, fid).map_err(agg)?;
            got = Some(r.fact());
            Ok(p)
        })?,
        Src::Ws(x) => run_of(rec, "ladder F_ws", || {
            let (r, p) = sofi::ws::<StableProver>(x, fid).map_err(agg)?;
            got = Some(r.fact());
            Ok(p)
        })?,
        Src::Obj(m) => run_of(rec, "ladder F_obj", || {
            let (r, _, p) = sofi::object::<StableProver>(m).map_err(agg)?;
            got = Some(r.fact());
            Ok(p)
        })?,
        Src::Tp(b) => run_of(rec, "ladder F_tp", || {
            let (r, _, p) = sofi::token_policy::<StableProver>(b).map_err(agg)?;
            got = Some(r.fact());
            Ok(p)
        })?,
        Src::Bal(x) => run_of(rec, "ladder F_bal", || {
            let (r, p) = sofi::balances::<StableProver>(x).map_err(agg)?;
            got = Some(r.fact());
            Ok(p)
        })?,
        Src::Terms(m, q) => run_of(rec, "ladder F_terms", || {
            let (r, _, p) = sofi::terms::<StableProver>(m, q).map_err(agg)?;
            got = Some(r.fact());
            Ok(p)
        })?,
        Src::Verdict(b, cell) => run_of(rec, "ladder F_verdict", || {
            let (r, _, p) = sofi::verdict::<StableProver>(b, cell).map_err(agg)?;
            got = Some(r.fact());
            Ok(p)
        })?,
    };
    if got != fact {
        return Err("a piece's fact is not the reference's".into());
    }
    Ok(Some(run))
}

/// The trader's history over 1 ..= P and the fetch the setups are read under (the research build's
/// `sofi_carry_rows::fetch_with`, over the trader's real register).
fn fetch(c: &ConditionalInputs, claim: &cp::Resolved) -> Result<(Trader, Vec<LegFetch>, Parent), String> {
    if c.history.len() as u64 != claim.precommit_position {
        return Err(format!("the trader's history holds {} entries, not P's position {}", c.history.len(), claim.precommit_position));
    }
    let mut t = Fixed::default();
    for (k, e) in c.history.iter().enumerate() {
        if (e.position, e.genesis, e.device) != (k as u64 + 1, claim.genesis, claim.device) {
            return Err(format!("the trader's history entry {} is not its register's", k + 1));
        }
        t.append(e);
    }
    let network = c.parent.0.economic.ok_or("the trader's carry at P states nothing")?.network;
    let [z, al] = vs::program::cells(&claim.fulfillment_id);
    let trader = Trader {
        network,
        genesis: claim.genesis,
        device: claim.device,
        position: claim.precommit_position,
        key: claim.key,
        history: t.root(),
        z,
        al,
    };
    if claim.legs.len() != c.legs.len() {
        return Err(format!("P names {} legs, {} given", claim.legs.len(), c.legs.len()));
    }
    let legs = claim
        .legs
        .iter()
        .zip(&c.legs)
        .map(|(l, given)| LegFetch {
            vault_id: l.vault_id,
            parent_root: l.parent_root,
            setup: given.setup.clone(),
            claim: Some(given.setup_claim.clone()),
            siblings: t.siblings(given.setup_position),
            closure: given.closure,
        })
        .collect();
    let parent = Parent { history: t.root(), siblings: t.siblings(claim.position), authority: c.authority.clone() };
    Ok((trader, legs, parent))
}

/// The conditional carry at q, Realized or Void by Core's rule, proven and discharged through its ladder to a carry
/// owing nothing; with W's preimage for its record.
pub fn prove_conditional(c: &ConditionalInputs, rec: &mut Recorder) -> Result<(Node, Witness), String> {
    let claim = cp::resolve(&c.claim).map_err(|e| format!("the claim at K_root(q): {e}"))?;
    let ps = c.parent.0.economic.ok_or("the trader's carry at P states nothing")?;
    if (ps.kind, ps.owed, ps.position) != (EconomicKind::Carry, D32::default(), claim.precommit_position) {
        return Err("the trader's parent is not its carry at P owing nothing".into());
    }
    if c.legs.is_empty() || c.legs.len() > MAX_LEGS {
        return Err(format!("{} legs", c.legs.len()));
    }
    let row = row_of(claim.clone(), &c.exercise, &c.ladder)?;
    if c.realized == row.verdict_lost() {
        return Err(if c.realized {
            "q resolved Realized over a signed escrow verdict on another outcome".into()
        } else {
            "q resolved Void, which the third program proves only from a signed escrow verdict on another outcome".into()
        });
    }
    let dv = row.terms_verdict();

    // The three runs.
    let claim_run = run_of(rec, "conditional claim", || Ok(sofi::claim::<StableProver>(&c.claim).map_err(agg)?.1))?;
    let mut xr = None;
    let exercise_run = run_of(rec, "conditional exercise", || {
        let (r, _, p) = sofi::exercise::<StableProver>(&c.exercise).map_err(agg)?;
        xr = Some(r);
        Ok(p)
    })?;
    let xr = xr.ok_or("the exercise")?;
    let (trader, legs, parent) = fetch(c, &claim)?;
    let mut sr = None;
    let setups_run = run_of(rec, "conditional setups", || {
        let (r, _, p) = sofi::setups::<StableProver>(&trader, &legs).map_err(agg)?;
        sr = Some(r);
        Ok(p)
    })?;
    let sr = sr.ok_or("the setups")?;
    if parent.history != ps.history {
        return Err("the setups are not read under the trader's history at P".into());
    }

    // The legs' creations, each T the owner's creation step's.
    let creations: Vec<ca::Creation> = c.legs.iter().map(|l| ca::Creation::of_head(&l.creation_head, l.creation_rest)).collect();
    for cr in &creations {
        ca::check_creation(cr, &c.pinned).map_err(|e| format!("a leg's creation: {e}"))?;
    }
    let vs = ca::Vaults { pinned: c.pinned, creations };
    let parent_carry = c.parent.clone();
    let end = with_trader_parent(1, ps, || {
        with_signed_verdict(dv, || -> Result<Node, String> {
            // The first leg's values node is the one over the parent; each leg after it has its own.
            let w = CarryChainWork { setups: &sr, vaults: &vs, leg: 0, child: 0 };
            let mut at = node(rec, "conditional values 0+P", &[setups_run.clone(), parent_carry.clone()], SofiWork::CarryValues(&w))?;
            let nodes = (0..vs.creations.len()).flat_map(|leg| {
                let values = (leg > 0).then_some((leg, ChainNode::Values));
                values.into_iter().chain([(leg, ChainNode::Statement)])
            });
            for (leg, which) in nodes {
                let w = CarryChainWork { setups: &sr, vaults: &vs, leg, child: 0 };
                let (work, stage) = match which {
                    ChainNode::Statement => (SofiWork::CarryStatement(&w), format!("conditional statement {leg}")),
                    ChainNode::Values => (SofiWork::CarryValues(&w), format!("conditional values {leg}")),
                };
                at = node(rec, &stage, &[at], work)?;
            }
            Ok(at)
        })
    })?;

    // The carry.
    let fw = CarryFactsWork { claim: &claim, exercise: &xr, children: [0, 1] };
    let facts = node(rec, "conditional carry's facts", &[claim_run, exercise_run], SofiWork::CarryFacts(&fw))?;
    let mut want = ca::check(&claim, &xr, &sr, &vs, &parent, c.realized).map_err(|e| format!("the carry's reference: {e}"))?;
    want.verdict = dv;
    if (want.network, want.anchors, want.authority, want.root_prev) != (ps.network, ps.history, ps.authority, ps.root) {
        return Err("the carry does not name the trader's carry at P".into());
    }
    let work = CarryWork { claim: &claim, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized: c.realized, children: [0, 1] };
    let kp = with_trader_parent(1, ps, || with_signed_verdict(dv, || node(rec, "conditional carry", &[facts, end], SofiWork::Carry(&work))))?;
    if kp.0.economic != Some(carry_statement(&want)) {
        return Err("the carry does not state its reference's carry".into());
    }

    // The ladder: head over F_val, one ingest per fact, discharge.
    let fid = row.claim.fulfillment_id;
    let mut vres = None;
    let vrun = run_of(rec, "ladder F_val", || {
        let (r, p) = sofi::val::<StableProver>(&row.op, &row.ev, &fid).map_err(agg)?;
        vres = Some(r);
        Ok(p)
    })?;
    if vres.as_ref() != Some(&row.val) {
        return Err("F_val is not the reference's".into());
    }
    let k = want;
    let head = LadderHeadWork { carry: &k, claim: &row.claim, exercise: &row.exercise, val: &row.val, children: [0, 1] };
    let mut at = node(rec, "ladder head", &[kp.clone(), vrun], SofiWork::LadderHead(&head))?;
    let mut state = ld::head(&ld::Head { carry: &k, claim: &row.claim, exercise: &row.exercise, val: &row.val })
        .map_err(|e| format!("the ladder's head: {e}"))?;
    if at.0.economic != Some(ladder_statement(&state)) {
        return Err("the ladder's head is not the reference's state".into());
    }
    for (j, (i, src)) in row.ingests.iter().enumerate() {
        let run = fact_run(rec, &fid, i, src)?;
        let w = LadderIngestWork { state: &state, ingest: i, children: (0, run.as_ref().map(|_| 1)) };
        let mut kids = vec![at];
        kids.extend(run);
        at = node(rec, &format!("ladder ingest {j}"), &kids, SofiWork::LadderIngest(&w))?;
        state = ld::apply(&state, i).map_err(|e| format!("ladder ingest {j}: {e}"))?;
        if at.0.economic != Some(ladder_statement(&state)) {
            return Err(format!("ladder ingest {j} is not the reference's state"));
        }
    }
    let dw = LadderDischargeWork { carry: &k, state: &state, children: [0, 1] };
    let out = node(rec, "ladder discharge", &[kp, at], SofiWork::LadderDischarge(&dw))?;
    let mut owing_nothing = carry_statement(&k);
    owing_nothing.owed = D32::default();
    if out.0.economic != Some(owing_nothing) {
        return Err("the discharged carry is not the carry owing nothing".into());
    }
    let mut witness: Witness = [D32::default(); 1 + MAX_LEGS];
    witness[0] = vs.pinned;
    for (j, cr) in vs.creations.iter().enumerate() {
        witness[1 + j] = cr.statement();
    }
    Ok((out, witness))
}

/// A conditional carry's record: the magic, the carry (claims, then proof), then W's preimage.
pub fn encode_record(carry: &Node, witness: &Witness) -> Result<Vec<u8>, String> {
    let mut node = Vec::new();
    put(&mut node, &carry.0.to_bytes())?;
    put(&mut node, &carry.1.to_bytes())?;
    let mut out = RECORD_MAGIC.to_vec();
    put(&mut out, &node)?;
    put(&mut out, &witness.concat())?;
    Ok(out)
}

/// A conditional carry record's carry and W's preimage, decoded, not verified.
pub fn decode_record(bytes: &[u8]) -> Result<(Node, Witness), String> {
    let mut rest = bytes.strip_prefix(RECORD_MAGIC).ok_or("not a conditional carry record")?;
    let node = take(&mut rest).ok_or("the record is cut short")?;
    let w = take(&mut rest).ok_or("the record's W is cut short")?;
    if !rest.is_empty() || w.len() != 32 * (1 + MAX_LEGS) {
        return Err("the record's W is not a pinned set and two creations".into());
    }
    let carry = decode_v3_node(node)?;
    let mut witness: Witness = [D32::default(); 1 + MAX_LEGS];
    for (j, d) in witness.iter_mut().enumerate() {
        d.copy_from_slice(&w[32 * j..32 * (j + 1)]);
    }
    Ok((carry, witness))
}

/// A node of the third program: its claims, then its proof, each length-prefixed.
pub fn decode_v3_node(bytes: &[u8]) -> Result<Node, String> {
    let mut rest = bytes;
    let claims = take(&mut rest).ok_or("a node's claims are cut short")?;
    let proof = take(&mut rest).ok_or("a node's proof is cut short")?;
    if !rest.is_empty() {
        return Err("a node has bytes past its proof".into());
    }
    let claims = EconomicClaims::from_bytes(claims).ok_or("a node's claims do not decode")?;
    let proof = AggregateProof::from_bytes_of(GuestVersion::V3, proof).ok_or("a node's proof does not decode")?;
    Ok((claims, proof))
}

/// Whether `node` is a proof of the third program of what it states.
pub fn verify_v3(node: &Node) -> bool {
    node.1.verify_sofi(&node.0)
}
