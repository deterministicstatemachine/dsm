// SPDX-License-Identifier: MIT OR Apache-2.0

//! A resolved SoFi position's conditional carry, made with the economic engine's third program (V3), and its ladder
//! discharge, to a carry owing nothing (mark 18): what Core takes the position through
//! (`dsm::economic::payer_carry::verified_conditional_carry`, `bind_to_conditional`), and what the trader's next step
//! names as its conditional parent (the second program verifies it inside its recursion).
//!
//! The stages are the research build's (`aggregation::sofi_trader_tests`): the three runs (the claim at `K_root(q)`,
//! the exercise, the setups read under the trader's history), the first leg's values node verifying the trader's carry
//! at P as its parent child, the legs' creations chain (a computed escrow leg through its duel pair and consumer, a
//! signed escrow leg stating Dv), the carry's facts, the carry, then the ladder: its head over F_val, one ingest node
//! per fact (each fact's whole run proven by its piece), and the discharge. Every input is an exact byte string Core
//! produced or read; the pieces' references are checked as each node is made, and a refusal is an error naming it.
//!
//! Only a Realized resolution is proven: the third program's ladder discharges a realized carry only, so a Void
//! position has no conditional carry here (its row says so). Attempts above 0 are not proven either (the AttemptLive
//! decision is pending with the owner): the caller leaves those positions unproven.
//!
//! Pure: no storage, no network, no clock.

use econ_aggregation::sofi::{
    self as sofi, aggregate_sofi_work, carry_statement, ladder_statement, with_signed_verdict, with_trader_parent, CarryBindWork,
    CarryChainWork, CarryFactsWork, CarryWork, ConsumerWork, DuelPairWork, LadderDischargeWork, LadderHeadWork,
    LadderIngestWork, SofiWork,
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
    /// A computed escrow leg's consumer inputs.
    pub computed: Option<Computed>,
}

/// A computed escrow leg's consumer, as Core read it: the start cell's occupant, the match cell's (absent after a
/// Withdraw), each exact bytes.
#[derive(Clone, Debug)]
pub struct Computed {
    pub start: Vec<u8>,
    pub matched: Option<Vec<u8>>,
}

/// What the ladder takes beside the carry's runs, each from Core's own objects, encoded as the research build's
/// producer encodes them (`reserve_vectors` `ladder_put`): piece 4's inputs (`input`, `evidence`, `member`), each
/// core's side (`ws`), the market vaults' policy objects and the named pre-balances (`objs`), each terms token's policy
/// that is not pre-rooted (`tpols`), and the escrow leg's terms object (a computed or signed escrow release).
#[derive(Clone, Debug)]
pub struct LadderObjects {
    pub input: Vec<u8>,
    pub evidence: Vec<u8>,
    pub member: bool,
    pub ws: Vec<u8>,
    pub objs: Vec<u8>,
    pub tpols: Vec<u8>,
    pub escrow_terms: Option<Vec<u8>>,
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
    /// Whether Core resolved q Realized: only a realized carry is discharged by the ladder.
    pub realized: bool,
}

/// P's escrow leg, if it names one: a computed one (its terms are Dc) or a signed one (its terms are an ingest of
/// their own and F_bal's, and the leg's statement states Dv).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EscrowLeg {
    Computed,
    Signed,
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
    dc_terms: Option<tp::Resolved>,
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

    fn outcome(&self) -> Result<Vec<u8>, String> {
        match &self.op.body {
            vp::Body::Release { outcome, .. } => Ok(outcome.clone()),
            _ => Err("an escrow leg's terms beside an operation that is not a release".into()),
        }
    }
}

/// The ladder's row from its objects (the research build's `sofi_ladder_rows::row_in`), refusing what the pieces'
/// references refuse.
fn row_of(claim: cp::Resolved, exercise_bytes: &[u8], l: &LadderObjects, escrow: Option<EscrowLeg>) -> Result<Row, String> {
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
    let mut row = Row { claim, exercise, op, ev, val, dc_terms: None, ingests };
    let mut signed_terms = None;
    match (escrow, &l.escrow_terms) {
        (None, None) => {}
        (Some(leg), Some(terms)) => {
            let label = row.outcome()?;
            let m = tp::read_bytes(terms);
            let f = tp::resolve(&m, &label).map_err(|e| format!("the escrow leg's terms: {e}"))?;
            let signed = leg == EscrowLeg::Signed;
            if signed {
                let vault = match &row.op.body {
                    vp::Body::Release { leg, .. } => leg.vault,
                    _ => return Err("a signed escrow leg beside an operation that is not a release".into()),
                };
                row.ingests.push((Ingest::Terms { f: f.clone(), vault, bal: signed }, Src::Terms(m, label)));
                signed_terms = Some(f);
            } else {
                row.dc_terms = Some(f);
            }
        }
        _ => return Err("an escrow leg's terms without an escrow leg, or the other way".into()),
    }
    let pe = xp::preimage_bytes(exercise_bytes).map_err(|e| format!("P(E): {e}"))?;
    let items = xp::balance_items_of(pe).map_err(|e| format!("the balance items: {e}"))?;
    let escrow_terms = row.dc_terms.clone().or(signed_terms);
    let input = bl::Input::from_items(row.claim.genesis, row.claim.device, &items, market_fact, escrow_terms, pres)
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

/// The conditional carry at q of a Realized resolution, proven and discharged through its ladder to a carry owing
/// nothing; with W's preimage for its record.
pub fn prove_conditional(c: &ConditionalInputs, rec: &mut Recorder) -> Result<(Node, Witness), String> {
    let claim = cp::resolve(&c.claim).map_err(|e| format!("the claim at K_root(q): {e}"))?;
    if !c.realized {
        return Err("q did not resolve Realized: the third program's ladder discharges a realized carry only".into());
    }
    let ps = c.parent.0.economic.ok_or("the trader's carry at P states nothing")?;
    if (ps.kind, ps.owed, ps.position) != (EconomicKind::Carry, D32::default(), claim.precommit_position) {
        return Err("the trader's parent is not its carry at P owing nothing".into());
    }
    if c.legs.is_empty() || c.legs.len() > MAX_LEGS {
        return Err(format!("{} legs", c.legs.len()));
    }
    let computed = c.legs.iter().filter(|l| l.computed.is_some()).count();
    if computed > 1 || (computed == 1 && c.legs[0].computed.is_none()) {
        return Err("a computed escrow leg other than the first".into());
    }
    let escrow = match (computed, &c.ladder.escrow_terms) {
        (1, _) => Some(EscrowLeg::Computed),
        (_, Some(_)) => Some(EscrowLeg::Signed),
        (_, None) => None,
    };
    let row = row_of(claim.clone(), &c.exercise, &c.ladder, escrow)?;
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

    // The legs' creations, each T the owner's creation step's; a computed leg's consumer.
    let mut creations: Vec<ca::Creation> = c.legs.iter().map(|l| ca::Creation::of_head(&l.creation_head, l.creation_rest)).collect();
    for cr in &creations {
        ca::check_creation(cr, &c.pinned).map_err(|e| format!("a leg's creation: {e}"))?;
    }
    let parent_carry = c.parent.clone();
    let end = with_trader_parent(1, ps, || -> Result<Node, String> {
        let values0 = |rec: &mut Recorder, vs: &ca::Vaults| {
            let w = CarryChainWork { setups: &sr, vaults: vs, leg: 0, child: 0 };
            node(rec, "conditional values 0+P", &[setups_run.clone(), parent_carry.clone()], SofiWork::CarryValues(&w))
        };
        match &c.legs[0].computed {
            Some(given) => {
                let label = row.outcome()?;
                let terms = c.ladder.escrow_terms.as_ref().ok_or("a computed leg without its terms")?;
                let duel = |rec: &mut Recorder, occupant: &[u8]| {
                    let mut res = None;
                    let run = run_of(rec, "conditional duel", || {
                        let (r, _, p) = sofi::duel::<StableProver>(occupant).map_err(agg)?;
                        res = Some(r);
                        Ok(p)
                    })?;
                    Ok::<_, String>((res.ok_or("the duel")?, run))
                };
                let (sres, srun) = duel(rec, &given.start)?;
                let mres = match &given.matched {
                    Some(m) => Some(duel(rec, m)?),
                    None => None,
                };
                let m = tp::read_bytes(terms);
                let mut tres = None;
                let trun = run_of(rec, "conditional terms", || {
                    let (r, _, p) = sofi::terms::<StableProver>(&m, &label).map_err(agg)?;
                    tres = Some(r);
                    Ok(p)
                })?;
                let consumer = ca::Consumer { start: sres, matched: mres.as_ref().map(|m| m.0.clone()), terms: tres.ok_or("the terms")? };
                creations[0].consumer = Some(consumer.clone());
                let vs = ca::Vaults { pinned: c.pinned, creations: creations.clone() };
                let mut kids = vec![srun];
                let matched = mres.map(|m| m.1);
                let has_match = matched.is_some();
                kids.extend(matched);
                let pw = DuelPairWork { consumer: &consumer, children: (0, has_match.then_some(1)) };
                let pair = node(rec, "conditional duel pair", &kids, SofiWork::DuelPair(&pw))?;
                let cw = ConsumerWork { consumer: &consumer, children: [0, 1] };
                let cons = node(rec, "conditional consumer", &[pair, trun], SofiWork::Consumer(&cw))?;
                let values = values0(rec, &vs)?;
                let bw = CarryBindWork { setups: &sr, vaults: &vs, leg: 0, children: [0, 1] };
                let bind = node(rec, "conditional binding", &[values, cons], SofiWork::CarryBind(&bw))?;
                let w = CarryChainWork { setups: &sr, vaults: &vs, leg: 0, child: 0 };
                node(rec, "conditional statement 0", &[bind], SofiWork::CarryStatement(&w))
            }
            None => {
                let vs = ca::Vaults { pinned: c.pinned, creations: creations.clone() };
                let chain = |rec: &mut Recorder| -> Result<Node, String> {
                    // The first leg's values node is the one over the parent; each leg after it has its own.
                    let mut at = values0(rec, &vs)?;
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
                };
                match escrow {
                    Some(EscrowLeg::Signed) => with_signed_verdict(dv, || chain(rec)),
                    _ => chain(rec),
                }
            }
        }
    })?;
    let vs = ca::Vaults { pinned: c.pinned, creations };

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
    let head = LadderHeadWork { carry: &k, claim: &row.claim, exercise: &row.exercise, val: &row.val, dc_terms: row.dc_terms.as_ref(), children: [0, 1] };
    let mut at = node(rec, "ladder head", &[kp.clone(), vrun], SofiWork::LadderHead(&head))?;
    let mut state = ld::head(&ld::Head { carry: &k, claim: &row.claim, exercise: &row.exercise, val: &row.val, dc_terms: row.dc_terms.as_ref() })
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
