//! Research build: SoFi conditional positions in the third program (V3, `guests/sofi_claim.py`, `guests/sofi_fold.py`,
//! `guests/sofi_exercise.py`), and the calls an SDK makes: the `0x007A` claim at a conditional position's root cell
//! read in segments ([`claim`]), the trader fold over `CCB(T°)` read in segments ([`fold`]), and the exercise at the
//! first leg's attempt cell read in segments ([`exercise`]).
//!
//! Design (b): the third program proves what Core establishes at a conditional position from the bytes in hand (the
//! claim, the exercise, conformance, validation, computed escrow and the realize-root fold); the vault chains Core
//! takes from the vault engine's proofs (`leanvm-b3`) are named in the carry for acceptance to check with b3's own
//! verifier. Each verifier refuses the other's proofs. Every node here is a node of the third program, and every child
//! a proof of it.

use crate::{AggregateError, AggregateProof, EconomicClaims, EconomicKind, EconomicStatement};
use isa::{Prover, Stats};
use primitives::field::F128;
use vault_step::sofi_bal_program as bl;
use vault_step::sofi_claim_program as cp;
use vault_step::sofi_duel_program as dp;
use vault_step::sofi_exercise_program as xp;
use vault_step::sofi_fold_program as fp;
use vault_step::sofi_object_program as op;
use vault_step::sofi_setups_program as sp;
use vault_step::sofi_terms_program as tp;
use vault_step::sofi_tpol_program as tq;
use vault_step::sofi_val_program as vp;
use vault_step::sofi_ws_program as wp;
use vault_step::sofi_rv_program as rp;

type D32 = [u8; 32];

/// A proof of the third program with its claims.
pub type Proven = (EconomicClaims, AggregateProof);

/// A segment of the `0x007A` claim (mark 16): the first has no child; any other extends the child that is the run of
/// the segments before it, or stands alone (no child), for a join to put after the run before it.
pub struct ClaimSegment<'a> {
    pub claim: &'a [u8],
    pub plan: &'a cp::Plan,
    pub index: usize,
    /// F_claim, what the last segment states (`cp::Resolved::fact`).
    pub fact: D32,
    pub child: Option<usize>,
}

/// A segment of the trader fold (mark 17), as [`ClaimSegment`].
pub struct FoldSegment<'a> {
    pub core: &'a [u8],
    pub resolved: &'a fp::Resolved,
    pub plan: &'a fp::Plan,
    pub index: usize,
    pub child: Option<usize>,
}

/// A segment of the exercise at the first leg's attempt cell (mark 20), as [`ClaimSegment`].
pub struct ExerciseSegment<'a> {
    pub exercise: &'a [u8],
    pub resolved: &'a xp::Resolved,
    pub plan: &'a xp::Plan,
    pub index: usize,
    pub child: Option<usize>,
}

/// A segment of the setups the validation fetches (mark 21), a leg's or one reading the claim at a leg's SoFi setup
/// position, as [`ClaimSegment`].
pub struct SetupsSegment<'a> {
    pub legs: &'a [sp::LegFetch],
    pub resolved: &'a sp::Resolved,
    pub plan: &'a sp::Plan,
    pub index: usize,
    pub child: Option<usize>,
}

/// A segment of the computed-escrow match cell's read (mark 24), as [`ClaimSegment`].
pub struct DuelSegment<'a> {
    pub occupant: &'a [u8],
    pub plan: &'a dp::Plan,
    pub index: usize,
    /// F_duel, what the last segment states (`dp::Resolved::fact`).
    pub fact: D32,
    pub child: Option<usize>,
}

/// A segment of a policy object's read by its content address (mark 25), as [`ClaimSegment`].
pub struct ObjectSegment<'a> {
    /// The read's bytes (`op::read_bytes`).
    pub m: &'a [u8],
    pub plan: &'a op::Plan,
    pub index: usize,
    /// F_obj, what the last segment states (`op::Resolved::fact`).
    pub fact: D32,
    pub child: Option<usize>,
}

/// A segment of an escrow vault's terms' read by their content address (mark 26), as [`ClaimSegment`].
pub struct TermsSegment<'a> {
    /// The read's bytes (`tp::read_bytes`).
    pub m: &'a [u8],
    pub plan: &'a tp::Plan,
    pub index: usize,
    /// F_terms, what the last segment states (`tp::Resolved::fact`).
    pub fact: D32,
    pub child: Option<usize>,
}

/// A segment of a token's policy's read by its commit (mark 27), as [`ClaimSegment`].
pub struct TokenPolicySegment<'a> {
    /// The policy's bytes.
    pub policy: &'a [u8],
    pub plan: &'a tq::Plan,
    pub index: usize,
    /// F_tp, what the last segment states (`tq::Resolved::fact`).
    pub fact: D32,
    pub child: Option<usize>,
}

/// The trader balances (mark 29): one segment, with no child, stating F_bal.
pub struct BalancesSegment<'a> {
    pub input: &'a bl::Input,
    /// F_bal (`bl::Resolved::fact`).
    pub fact: D32,
}

/// SoFi validation of a swap, a close or a release (mark 30), in one segment: the operation's values, the evidence's
/// facts and F's identity.
pub struct ValSegment<'a> {
    pub op: &'a vp::Op,
    pub ev: &'a vp::Ev,
    pub fid: D32,
}

/// The vault side of SoFi validation (mark 31), in one segment: one DLV core's elements and F's identity.
pub struct WsSegment<'a> {
    pub side: &'a wp::WsIn,
    pub fid: D32,
}

/// SoFi route validation (mark 40), in one segment: the facts taken and F's identity.
pub struct RvSegment<'a> {
    pub input: &'a rp::RvIn,
    pub fid: D32,
}

/// One piece of SoFi work a node of the third program does.
pub enum SofiWork<'a> {
    Claim(&'a ClaimSegment<'a>),
    Fold(&'a FoldSegment<'a>),
    Exercise(&'a ExerciseSegment<'a>),
    Setups(&'a SetupsSegment<'a>),
    Duel(&'a DuelSegment<'a>),
    Object(&'a ObjectSegment<'a>),
    Terms(&'a TermsSegment<'a>),
    TokenPolicy(&'a TokenPolicySegment<'a>),
    Balances(&'a BalancesSegment<'a>),
    Val(&'a ValSegment<'a>),
    Ws(&'a WsSegment<'a>),
    Rv(&'a RvSegment<'a>),
    /// The range two children state, of the piece `kind` (one of the three SoFi segment kinds): the first (`left`) not
    /// ended, ending where the second (`right`), not at the start, starts. It reads nothing.
    Join { kind: EconomicKind, left: usize, right: usize },
}

impl SofiWork<'_> {
    fn kind(&self) -> EconomicKind {
        match self {
            Self::Claim(_) => EconomicKind::SofiClaimSegment,
            Self::Fold(_) => EconomicKind::SofiFoldSegment,
            Self::Exercise(_) => EconomicKind::SofiExerciseSegment,
            Self::Setups(_) => EconomicKind::SofiSetupsSegment,
            Self::Duel(_) => EconomicKind::SofiDuelSegment,
            Self::Object(_) => EconomicKind::SofiObjectSegment,
            Self::Terms(_) => EconomicKind::SofiTermsSegment,
            Self::TokenPolicy(_) => EconomicKind::SofiTokenPolicySegment,
            Self::Balances(_) => EconomicKind::SofiBalancesSegment,
            Self::Val(_) => EconomicKind::SofiValSegment,
            Self::Ws(_) => EconomicKind::SofiWsSegment,
            Self::Rv(_) => EconomicKind::SofiRvSegment,
            Self::Join { kind, .. } => *kind,
        }
    }
}

/// The SoFi slot's hints for `work` and the statement the node makes (`guest.rs` `SOFI_SLOT`).
pub(crate) fn hints(
    work: &SofiWork<'_>,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    let bit = |b: bool| F128::from(u128::from(b));
    let count = crate::cells::count;
    let kind = work.kind();
    if !matches!(
        kind,
        EconomicKind::SofiClaimSegment
            | EconomicKind::SofiFoldSegment
            | EconomicKind::SofiExerciseSegment
            | EconomicKind::SofiSetupsSegment
            | EconomicKind::SofiDuelSegment
            | EconomicKind::SofiObjectSegment
            | EconomicKind::SofiTermsSegment
            | EconomicKind::SofiTokenPolicySegment
            | EconomicKind::SofiBalancesSegment
            | EconomicKind::SofiValSegment
            | EconomicKind::SofiWsSegment
            | EconomicKind::SofiRvSegment
    ) {
        return Err(AggregateError::InvalidInput("a SoFi join names a SoFi piece"));
    }
    push("sp_fold", vec![bit(kind == EconomicKind::SofiFoldSegment)]);
    push("sp_ex", vec![bit(kind == EconomicKind::SofiExerciseSegment)]);
    push("sp_su", vec![bit(kind == EconomicKind::SofiSetupsSegment)]);
    push("sp_du", vec![bit(kind == EconomicKind::SofiDuelSegment)]);
    push("sp_ob", vec![bit(kind == EconomicKind::SofiObjectSegment)]);
    push("sp_te", vec![bit(kind == EconomicKind::SofiTermsSegment)]);
    push("sp_tp", vec![bit(kind == EconomicKind::SofiTokenPolicySegment)]);
    push("sp_bl", vec![bit(kind == EconomicKind::SofiBalancesSegment)]);
    push("sp_va", vec![bit(kind == EconomicKind::SofiValSegment)]);
    push("sp_ws", vec![bit(kind == EconomicKind::SofiWsSegment)]);
    push("sp_rv", vec![bit(kind == EconomicKind::SofiRvSegment)]);
    let side = |i: usize| {
        child_economic
            .get(i)
            .copied()
            .flatten()
            .filter(|s| s.kind == kind)
            .ok_or(AggregateError::InvalidInput("a SoFi node's child states a range of the same piece"))
    };
    if let SofiWork::Join { left, right, .. } = *work {
        let (l, r) = (side(left)?, side(right)?);
        if l.device[16] != 0 || r.device[0] != 0 || l.genesis != r.network {
            return Err(AggregateError::InvalidInput("a join takes a range not ended and the range from where it ends"));
        }
        push("sp_join", vec![bit(true)]);
        push("sp_left", vec![count(left)]);
        push("sp_right", vec![count(right)]);
        let mut flags = [0u8; 32];
        flags[0] = l.device[0];
        flags[16] = r.device[16];
        return Ok(EconomicStatement { kind, network: l.network, genesis: r.genesis, device: flags, ..EconomicStatement::default() });
    }
    push("sp_join", vec![bit(false)]);
    let mut w = cp::Streams::default();
    let (index, segments, child, own_from, to) = match work {
        SofiWork::Claim(seg) => {
            if seg.index >= seg.plan.segments.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.claim, seg.index, &mut w);
            let (from, to) = seg.plan.digests(seg.index, &seg.fact);
            (seg.index, seg.plan.segments.len(), seg.child, from, to)
        }
        SofiWork::Fold(seg) => {
            if seg.index >= seg.plan.segments.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.core, seg.resolved, seg.index, &mut w);
            let (from, to) = seg.plan.digests(seg.index, &seg.resolved.fact());
            (seg.index, seg.plan.segments.len(), seg.child, from, to)
        }
        SofiWork::Exercise(seg) => {
            if seg.index >= seg.plan.segments.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.exercise, Some(seg.resolved), seg.index, &mut w);
            let (from, to) = seg.plan.digests(seg.index, &seg.resolved.fact());
            (seg.index, seg.plan.segments.len(), seg.child, from, to)
        }
        SofiWork::Setups(seg) => {
            if seg.index >= seg.plan.segments() || seg.legs.len() != seg.resolved.reads.len() || seg.plan.leg_of(seg.index) >= seg.legs.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.index, seg.legs, &seg.resolved.reads, &mut w);
            let (from, to) = seg.plan.digests(seg.index, &seg.resolved.fact());
            (seg.index, seg.plan.segments(), seg.child, from, to)
        }
        SofiWork::Duel(seg) => {
            if seg.index >= seg.plan.segments.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.occupant, seg.index, &mut w);
            let (from, to) = seg.plan.digests(seg.index, &seg.fact);
            (seg.index, seg.plan.segments.len(), seg.child, from, to)
        }
        SofiWork::Object(seg) => {
            if seg.index >= seg.plan.segments.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.m, seg.index, &mut w);
            let (from, to) = seg.plan.digests(seg.index, &seg.fact);
            (seg.index, seg.plan.segments.len(), seg.child, from, to)
        }
        SofiWork::Terms(seg) => {
            if seg.index >= seg.plan.segments.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.m, seg.index, &mut w);
            let (from, to) = seg.plan.digests(seg.index, &seg.fact);
            (seg.index, seg.plan.segments.len(), seg.child, from, to)
        }
        SofiWork::TokenPolicy(seg) => {
            if seg.index >= seg.plan.segments.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.policy, seg.index, &mut w);
            let (from, to) = seg.plan.digests(seg.index, &seg.fact);
            (seg.index, seg.plan.segments.len(), seg.child, from, to)
        }
        SofiWork::Balances(seg) => {
            let (bw, _) = bl::walk(seg.input, bl::Forge::None).map_err(AggregateError::InvalidInput)?;
            for (name, entries) in bw.into_entries() {
                for entry in entries {
                    push(&name, entry);
                }
            }
            (0, 1, None, bl::start(), seg.fact)
        }
        SofiWork::Val(seg) => {
            let (streams, resolved) = vp::walk(seg.op, seg.ev, &seg.fid, None);
            if resolved.outcome == vp::Outcome::Missing {
                return Err(AggregateError::InvalidInput("a fact the verdict needs is not held: no verdict"));
            }
            for (name, entries) in streams.into_entries() {
                for entry in entries {
                    w.push(&name, entry);
                }
            }
            (0, 1, None, vp::start(), resolved.fact())
        }
        SofiWork::Ws(seg) => {
            let (streams, resolved) = wp::walk(seg.side, &seg.fid, None);
            for (name, entries) in streams.into_entries() {
                for entry in entries {
                    w.push(&name, entry);
                }
            }
            (0, 1, None, wp::start(), resolved.fact())
        }
        SofiWork::Rv(seg) => {
            if rp::rule(seg.input).is_none() {
                return Err(AggregateError::InvalidInput("the facts taken give route validation no verdict"));
            }
            let (streams, resolved) = rp::walk(seg.input, &seg.fid, None);
            for (name, entries) in streams.into_entries() {
                for entry in entries {
                    w.push(&name, entry);
                }
            }
            (0, 1, None, rp::start(), resolved.fact())
        }
        SofiWork::Join { .. } => unreachable!(),
    };
    for (name, entries) in w.into_entries() {
        for entry in entries {
            push(&name, entry);
        }
    }
    let mut flags = [0u8; 32];
    let from = match (index, child) {
        (0, None) => {
            flags[0] = 1;
            own_from
        }
        (0, Some(_)) => return Err(AggregateError::InvalidInput("a read's first segment extends no run")),
        (_, None) => {
            push("sp_alone", vec![bit(true)]);
            own_from
        }
        (_, Some(c)) => {
            push("sp_alone", vec![bit(false)]);
            let run = side(c)?;
            push("sp_extends", vec![count(c)]);
            flags[0] = run.device[0];
            run.network
        }
    };
    flags[16] = u8::from(index + 1 == segments);
    Ok(EconomicStatement { kind, network: from, genesis: to, device: flags, ..EconomicStatement::default() })
}

/// A node of the third program doing one piece of SoFi work over `children` (each a proof of the third program).
pub fn aggregate_sofi_work<P: Prover>(
    children: &[Proven],
    work: SofiWork<'_>,
) -> Result<(EconomicClaims, AggregateProof, Stats), AggregateError> {
    crate::node::aggregate_sofi::<P>(children, work)
}

/// Where a proof of a run stands: a segment extending the run before it, a segment standing alone, or the join of a
/// run and a segment standing alone (by the segment's index).
pub use crate::authority::Part;

/// The proofs of one read's run, in the order made, the last the whole run, whose end is the fact.
pub struct Proofs {
    pub parts: Vec<Part>,
    pub proofs: Vec<Proven>,
    pub fact: D32,
    /// Each proof's run statistics and proving time in milliseconds, in order.
    pub stats: Vec<(Stats, u128)>,
}

impl Proofs {
    /// The run of all the segments: the last proof.
    pub fn run(&self) -> &Proven {
        self.proofs.last().expect("a segment at least")
    }
}

fn node<P: Prover>(out: &mut Proofs, part: Part, kids: Vec<Proven>, w: SofiWork<'_>) -> Result<Proven, AggregateError> {
    let t = std::time::Instant::now();
    let (claims, proof, s) = aggregate_sofi_work::<P>(&kids, w)?;
    out.stats.push((s, t.elapsed().as_millis()));
    out.parts.push(part);
    out.proofs.push((claims.clone(), proof.clone()));
    Ok((claims, proof))
}

/// The run of the claim's segments at a conditional position's root cell, each proof `P`'s, cut where the planner
/// says. A claim Core refuses (`cp::resolve`) is refused here before anything is proven; the program refuses it
/// too. The segment that verifies F's signature, after the first, stands alone and is joined to the run before it.
pub fn claim<P: Prover>(claim: &[u8]) -> Result<(cp::Plan, Proofs), AggregateError> {
    let fact = cp::resolve(claim).map_err(AggregateError::InvalidInput)?.fact();
    let plan = cp::Plan::planned(claim);
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let signs = plan.signs(index);
        run = Some(match run.take() {
            None => {
                let seg = ClaimSegment { claim, plan: &plan, index, fact, child: None };
                node::<P>(&mut out, Part::Extends(index), vec![], SofiWork::Claim(&seg))?
            }
            Some(before) if signs => {
                let seg = ClaimSegment { claim, plan: &plan, index, fact, child: None };
                let alone = node::<P>(&mut out, Part::Alone(index), vec![], SofiWork::Claim(&seg))?;
                node::<P>(
                    &mut out,
                    Part::Join(index),
                    vec![before, alone],
                    SofiWork::Join { kind: EconomicKind::SofiClaimSegment, left: 0, right: 1 },
                )?
            }
            Some(before) => {
                let seg = ClaimSegment { claim, plan: &plan, index, fact, child: Some(0) };
                node::<P>(&mut out, Part::Extends(index), vec![before], SofiWork::Claim(&seg))?
            }
        });
    }
    Ok((plan, out))
}

/// The run of the trader fold's segments over `core` under `e`, each proof `P`'s. A core Core refuses
/// (`fp::resolve`) is refused here before anything is proven.
pub fn fold<P: Prover>(core: &[u8], e: &D32) -> Result<(fp::Plan, Proofs), AggregateError> {
    let resolved = fp::resolve(core, e).map_err(AggregateError::InvalidInput)?;
    let fact = resolved.fact();
    let plan = fp::Plan::planned(core, &resolved);
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let child = run.as_ref().map(|_| 0);
        let seg = FoldSegment { core, resolved: &resolved, plan: &plan, index, child };
        let kids = run.take().into_iter().collect();
        run = Some(node::<P>(&mut out, Part::Extends(index), kids, SofiWork::Fold(&seg))?);
    }
    Ok((plan, out))
}

/// The run of the exercise reader's segments over `exercise`, each proof `P`'s, cut where the planner says; the
/// segment that verifies F's signature, after the first, stands alone and is joined to the run before it. An exercise
/// the reader refuses (`xp::resolve`) is refused here before anything is proven; the program refuses it too. What the
/// carry compares between the exercise and the position's claim (`xp::Resolved::binds`) is not checked here.
pub fn exercise<P: Prover>(exercise: &[u8]) -> Result<(xp::Resolved, xp::Plan, Proofs), AggregateError> {
    let resolved = xp::resolve(exercise).map_err(AggregateError::InvalidInput)?;
    let fact = resolved.fact();
    let plan = xp::Plan::planned(exercise, &resolved);
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let signs = plan.signs(index);
        run = Some(match run.take() {
            None => {
                let seg = ExerciseSegment { exercise, resolved: &resolved, plan: &plan, index, child: None };
                node::<P>(&mut out, Part::Extends(index), vec![], SofiWork::Exercise(&seg))?
            }
            Some(before) if signs => {
                let seg = ExerciseSegment { exercise, resolved: &resolved, plan: &plan, index, child: None };
                let alone = node::<P>(&mut out, Part::Alone(index), vec![], SofiWork::Exercise(&seg))?;
                node::<P>(
                    &mut out,
                    Part::Join(index),
                    vec![before, alone],
                    SofiWork::Join { kind: EconomicKind::SofiExerciseSegment, left: 0, right: 1 },
                )?
            }
            Some(before) => {
                let seg = ExerciseSegment { exercise, resolved: &resolved, plan: &plan, index, child: Some(0) };
                node::<P>(&mut out, Part::Extends(index), vec![before], SofiWork::Exercise(&seg))?
            }
        });
    }
    Ok((resolved, plan, out))
}

/// The run of the setups' segments (a leg's, and after it those reading the claim at its SoFi setup position, if any),
/// each proof `P`'s: a segment verifies its setup's signature (unless the closure carries it),
/// so each after the first stands alone and is joined to the run before it. A fetch the reader refuses
/// (`sp::resolve`) is refused here before anything is proven; the program refuses it too. What the carry compares
/// between the setups and the position's claim (`sp::Resolved::binds`) is not checked here.
pub fn setups<P: Prover>(trader: &sp::Trader, legs: &[sp::LegFetch]) -> Result<(sp::Resolved, sp::Plan, Proofs), AggregateError> {
    let resolved = sp::resolve(trader, legs).map_err(AggregateError::InvalidInput)?;
    let fact = resolved.fact();
    let plan = sp::Plan::new(trader, legs, &resolved.reads);
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments() {
        let seg = SetupsSegment { legs, resolved: &resolved, plan: &plan, index, child: None };
        run = Some(match run.take() {
            None => node::<P>(&mut out, Part::Extends(index), vec![], SofiWork::Setups(&seg))?,
            Some(before) => {
                let alone = node::<P>(&mut out, Part::Alone(index), vec![], SofiWork::Setups(&seg))?;
                node::<P>(
                    &mut out,
                    Part::Join(index),
                    vec![before, alone],
                    SofiWork::Join { kind: EconomicKind::SofiSetupsSegment, left: 0, right: 1 },
                )?
            }
        });
    }
    Ok((resolved, plan, out))
}

/// The run of the computed-escrow match cell's segments over `occupant` (the cell entry's bytes), each proof `P`'s,
/// cut where the planner says; each segment that verifies a signature, after the first, stands alone and is joined
/// to the run before it. An occupant Core refuses (`dp::resolve`) is refused here before anything is proven; the
/// program refuses it too. That the fact's `K_match` is the vault's match cell is the fact's reader's check.
pub fn duel<P: Prover>(occupant: &[u8]) -> Result<(dp::Resolved, dp::Plan, Proofs), AggregateError> {
    let resolved = dp::resolve(occupant).map_err(AggregateError::InvalidInput)?;
    let fact = resolved.fact();
    let plan = dp::Plan::planned(occupant);
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let signs = plan.signs(index);
        run = Some(match run.take() {
            None => {
                let seg = DuelSegment { occupant, plan: &plan, index, fact, child: None };
                node::<P>(&mut out, Part::Extends(index), vec![], SofiWork::Duel(&seg))?
            }
            Some(before) if signs => {
                let seg = DuelSegment { occupant, plan: &plan, index, fact, child: None };
                let alone = node::<P>(&mut out, Part::Alone(index), vec![], SofiWork::Duel(&seg))?;
                node::<P>(
                    &mut out,
                    Part::Join(index),
                    vec![before, alone],
                    SofiWork::Join { kind: EconomicKind::SofiDuelSegment, left: 0, right: 1 },
                )?
            }
            Some(before) => {
                let seg = DuelSegment { occupant, plan: &plan, index, fact, child: Some(0) };
                node::<P>(&mut out, Part::Extends(index), vec![before], SofiWork::Duel(&seg))?
            }
        });
    }
    Ok((resolved, plan, out))
}

/// The run of a policy object's segments over `m` (`op::read_bytes`: the class whose namespace addresses it, its
/// length, its bytes), each proof `P`'s and over the run before it, cut where the planner says. Bytes the reader
/// refuses (`op::resolve`: an unknown class, an object past 1 MiB) are refused here before anything is proven. That
/// the fact's address is the one a vault's slot names, and Core's order over a vault's three slots
/// (`op::vault_terms`), are the fact's reader's.
pub fn object<P: Prover>(m: &[u8]) -> Result<(op::Resolved, op::Plan, Proofs), AggregateError> {
    let resolved = op::resolve(m).map_err(AggregateError::InvalidInput)?;
    let fact = resolved.fact();
    let plan = op::Plan::planned(m);
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let child = run.as_ref().map(|_| 0);
        let seg = ObjectSegment { m, plan: &plan, index, fact, child };
        let kids = run.take().into_iter().collect();
        run = Some(node::<P>(&mut out, Part::Extends(index), kids, SofiWork::Object(&seg))?);
    }
    Ok((resolved, plan, out))
}

/// The run of an escrow vault's terms' segments over `m` (`tp::read_bytes`: the terms' namespace, the object's length,
/// its bytes) with the outcome `query` a release names, each proof `P`'s and over the run before it, cut where the
/// planner says, signed terms (0x0063) or computed terms (0x0067) alike. Bytes the reader refuses (`tp::resolve`: an
/// object past 1 MiB, a query past 64 bytes) are refused here before anything is proven. That the fact's address is the one all three of a
/// vault's slots name, and Core's rule over it (`tp::terms_rule`), are the fact's reader's.
pub fn terms<P: Prover>(m: &[u8], query: &[u8]) -> Result<(tp::Resolved, tp::Plan, Proofs), AggregateError> {
    let resolved = tp::resolve(m, query).map_err(AggregateError::InvalidInput)?;
    let fact = resolved.fact();
    let plan = tp::Plan::planned(m, query);
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let child = run.as_ref().map(|_| 0);
        let seg = TermsSegment { m, plan: &plan, index, fact, child };
        let kids = run.take().into_iter().collect();
        run = Some(node::<P>(&mut out, Part::Extends(index), kids, SofiWork::Terms(&seg))?);
    }
    Ok((resolved, plan, out))
}

/// The run of a token's policy's segments over its bytes `policy`, each proof `P`'s and over the run before it, cut
/// where the planner says, to F_tp: the commit the bytes hash to under `TAG_DSM_POLICY` and the transferable flag.
/// Bytes the reader refuses (`tq::resolve`: none, past 1 MiB) are refused here; bytes that do not parse fail the
/// node's run (no proof). That the commit is the token's, and that the flag is set (`tq::permitted`), are the fact's
/// reader's.
pub fn token_policy<P: Prover>(policy: &[u8]) -> Result<(tq::Resolved, tq::Plan, Proofs), AggregateError> {
    let resolved = tq::resolve(policy).map_err(AggregateError::InvalidInput)?;
    let fact = resolved.fact();
    let plan = tq::Plan::planned(policy, &resolved.commit);
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let child = run.as_ref().map(|_| 0);
        let seg = TokenPolicySegment { policy, plan: &plan, index, fact, child };
        let kids = run.take().into_iter().collect();
        run = Some(node::<P>(&mut out, Part::Extends(index), kids, SofiWork::TokenPolicy(&seg))?);
    }
    Ok((resolved, plan, out))
}

/// The trader balances' one proof, `P`'s, to F_bal. An input with no proof (`bl::rule`: a verdict that is piece 3's
/// or piece 4's, a fact missing) is refused here; the program refuses it too.
pub fn balances<P: Prover>(input: &bl::Input) -> Result<(bl::Resolved, Proofs), AggregateError> {
    let resolved = bl::Resolved::new(input).map_err(AggregateError::InvalidInput)?;
    let fact = resolved.fact();
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let seg = BalancesSegment { input, fact };
    node::<P>(&mut out, Part::Extends(0), vec![], SofiWork::Balances(&seg))?;
    Ok((resolved, out))
}

/// SoFi validation of a swap, a close or a release over `op` and `ev` with F's identity `fid` (mark 30), one proof
/// `P`'s stating F_val. An outcome with no verdict (a fact missing, Core's Incomplete) is refused here before anything
/// is proven; the program refuses it too. That FP_op is the product the operation's sources state and FP_ev the
/// product of the facts their pieces state is the carry's comparison.
pub fn val<P: Prover>(op: &vp::Op, ev: &vp::Ev, fid: &D32) -> Result<(vp::Resolved, Proofs), AggregateError> {
    let (_, resolved) = vp::walk(op, ev, fid, None);
    if resolved.outcome == vp::Outcome::Missing {
        return Err(AggregateError::InvalidInput("a fact the verdict needs is not held: no verdict"));
    }
    let fact = resolved.fact();
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let seg = ValSegment { op, ev, fid: *fid };
    node::<P>(&mut out, Part::Extends(0), vec![], SofiWork::Val(&seg))?;
    Ok((resolved, out))
}

/// The vault side of SoFi validation for one DLV core (`side`) with F's identity `fid` (mark 31), one proof `P`'s
/// stating F_ws: the side's code over the hinted elements. That FP_op and FP_ev are the products the elements' sources
/// state, and that (20, the vault, g^code) is the element piece 4 takes, are the carry's comparisons.
pub fn ws<P: Prover>(side: &wp::WsIn, fid: &D32) -> Result<(wp::Resolved, Proofs), AggregateError> {
    let (_, resolved) = wp::walk(side, fid, None);
    let fact = resolved.fact();
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let seg = WsSegment { side, fid: *fid };
    node::<P>(&mut out, Part::Extends(0), vec![], SofiWork::Ws(&seg))?;
    Ok((resolved, out))
}

/// SoFi route validation over the facts `input` takes, with F's identity `fid` (mark 40), one proof `P`'s stating F_rv:
/// Core's `route_validation` verdict and conformance item 6. Facts that give no verdict (Core's Incomplete, or a setup
/// not before P whose `setup_valid` mark 21 does not state) are refused here before anything is proven; the program
/// refuses them too. That each element is the one its source states (F_val, the setups' fact, the exercise's
/// membership) is the carry's comparison.
pub fn rv<P: Prover>(input: &rp::RvIn, fid: &D32) -> Result<(rp::Resolved, Proofs), AggregateError> {
    if rp::rule(input).is_none() {
        return Err(AggregateError::InvalidInput("the facts taken give route validation no verdict"));
    }
    let (_, resolved) = rp::walk(input, fid, None);
    let fact = resolved.fact();
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let seg = RvSegment { input, fid: *fid };
    node::<P>(&mut out, Part::Extends(0), vec![], SofiWork::Rv(&seg))?;
    Ok((resolved, out))
}
