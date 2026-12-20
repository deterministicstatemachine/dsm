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
use vault_step::sofi_carry_program as ca;
use vault_step::sofi_cell_program as cep;
use vault_step::sofi_claim_program as cp;
use vault_step::sofi_duel_program as dp;
use vault_step::sofi_exercise_program as xp;
use vault_step::sofi_fold_program as fp;
use vault_step::sofi_object_program as op;
use vault_step::sofi_setups_program as sp;
use vault_step::sofi_terms_program as tp;
use vault_step::sofi_verdict_program as vd;
use vault_step::sofi_refusal_program as rf;
use vault_step::sofi_tpol_program as tq;
use vault_step::sofi_val_program as vp;
use vault_step::sofi_ws_program as wp;
use vault_step::sofi_rv_program as rp;
use vault_step::sofi_ladder_program as ld;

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

/// The carry's facts (mark 19): two children, the whole runs of F_claim and of the exercise, ending with these facts.
pub struct CarryFactsWork<'a> {
    pub claim: &'a cp::Resolved,
    pub exercise: &'a xp::Resolved,
    /// The children's indices: F_claim's run, the exercise's.
    pub children: [usize; 2],
}

/// The conditional carry at q (mark 18): two children, the carry's facts node (mark 19) of `claim` and `exercise`
/// and the setups' whole run, the trader's parent named by its fields, and whether the prover says Realized.
pub struct CarryWork<'a> {
    pub claim: &'a cp::Resolved,
    pub exercise: &'a xp::Resolved,
    pub setups: &'a sp::Resolved,
    /// The legs' vaults' creations (S1b) and the network's pinned set.
    pub vaults: &'a ca::Vaults,
    pub parent: &'a ca::Parent,
    pub realized: bool,
    /// The children's indices: the facts node, the end of the legs' creations chain (the last leg's statement node,
    /// mark 33).
    pub children: [usize; 2],
}

/// A node of the legs' creations chain: leg `leg`'s values (mark 32, X opened; its child the setups' whole run for the
/// first leg, the statement node of the leg before after) or its statement (mark 33, T opened; its child the leg's
/// values node). One child each.
pub struct CarryChainWork<'a> {
    pub setups: &'a sp::Resolved,
    pub vaults: &'a ca::Vaults,
    pub leg: usize,
    /// The child's index.
    pub child: usize,
}

/// S1c: a computed escrow's duel pair (mark 35): the start cell's F_duel run and, after a Start, the match cell's.
pub struct DuelPairWork<'a> {
    pub consumer: &'a ca::Consumer,
    /// The children's indices: the start cell's whole run, the match cell's (after a Start).
    pub children: (usize, Option<usize>),
}

/// S1c: a computed escrow's consumer (mark 36): the duel pair node and the terms' whole run.
pub struct ConsumerWork<'a> {
    pub consumer: &'a ca::Consumer,
    /// The children's indices: the duel pair node, the terms' whole run.
    pub children: [usize; 2],
}

/// The ladder's head (mark 41): the carry (mark 18) and F_val's whole run; the claim and exercise the carry was made of
/// and the computed leg's F_terms (with Dc).
pub struct LadderHeadWork<'a> {
    pub carry: &'a ca::Carry,
    pub claim: &'a cp::Resolved,
    pub exercise: &'a xp::Resolved,
    pub val: &'a vp::Resolved,
    pub dc_terms: Option<&'a tp::Resolved>,
    /// What names the cells the position relies on beyond these (`ld::Needs`).
    pub needs: &'a ld::Needs,
    /// The children's indices: the carry, F_val's whole run.
    pub children: [usize; 2],
}

/// A ladder ingest node (mark 41): the ladder state before it and, except for ERA's verdict, the fact's whole run.
pub struct LadderIngestWork<'a> {
    pub state: &'a ld::State,
    pub ingest: &'a ld::Ingest,
    /// The children's indices: the state's node, the fact's whole run (none for ERA).
    pub children: (usize, Option<usize>),
}

/// The ladder's discharge: the carry and the ladder's last state; it states the carry owing nothing (or AttemptLive's
/// owed).
pub struct LadderDischargeWork<'a> {
    pub carry: &'a ca::Carry,
    pub state: &'a ld::State,
    /// The children's indices: the carry, the last state's node.
    pub children: [usize; 2],
}

/// S1c: a computed leg's binding (mark 34): leg `leg`'s values node and its consumer node.
pub struct CarryBindWork<'a> {
    pub setups: &'a sp::Resolved,
    pub vaults: &'a ca::Vaults,
    pub leg: usize,
    /// The children's indices: the leg's values node, its consumer node.
    pub children: [usize; 2],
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

/// A segment of an escrow verdict's read at its verdict cell (mark 43), as [`ClaimSegment`]: a signature's segment,
/// after the first, stands alone and is joined to the run before it.
pub struct VerdictSegment<'a> {
    /// The verdict's bytes.
    pub bytes: &'a [u8],
    pub plan: &'a vd::Plan,
    pub index: usize,
    /// F_verdict, what the last segment states (`vd::Resolved::fact`).
    pub fact: D32,
    pub child: Option<usize>,
}

/// A segment of a value's refusal at a cell kind (mark 44, `guests/sofi_refusal.py`), as [`VerdictSegment`]; `d` the
/// byte the prover names as no head's (a forging prover's choice, `None` for the honest one).
pub struct RefusalSegment<'a> {
    pub value: &'a [u8],
    pub plan: &'a rf::Plan,
    pub index: usize,
    /// F_refusal, what the last segment states.
    pub fact: D32,
    pub d: Option<u64>,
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

/// A segment of a cell's Final reading (mark 42), as [`ClaimSegment`].
pub struct CellSegment<'a> {
    pub plan: &'a cep::Plan,
    pub index: usize,
    pub child: Option<usize>,
}

/// One piece of SoFi work a node of the third program does.
pub enum SofiWork<'a> {
    Claim(&'a ClaimSegment<'a>),
    Fold(&'a FoldSegment<'a>),
    Exercise(&'a ExerciseSegment<'a>),
    Setups(&'a SetupsSegment<'a>),
    Duel(&'a DuelSegment<'a>),
    Object(&'a ObjectSegment<'a>),
    /// The conditional carry (mark 18), reading nothing of its own.
    Carry(&'a CarryWork<'a>),
    /// The carry's facts (mark 19), reading nothing of its own.
    CarryFacts(&'a CarryFactsWork<'a>),
    /// A leg's vault's values in the legs' creations chain (mark 32), reading nothing of its own.
    CarryValues(&'a CarryChainWork<'a>),
    /// A leg's creation statement in the legs' creations chain (mark 33), reading nothing of its own.
    CarryStatement(&'a CarryChainWork<'a>),
    Terms(&'a TermsSegment<'a>),
    TokenPolicy(&'a TokenPolicySegment<'a>),
    Balances(&'a BalancesSegment<'a>),
    Val(&'a ValSegment<'a>),
    Ws(&'a WsSegment<'a>),
    Rv(&'a RvSegment<'a>),
    Cell(&'a CellSegment<'a>),
    Verdict(&'a VerdictSegment<'a>),
    Refusal(&'a RefusalSegment<'a>),
    /// A computed leg's binding (mark 34), reading nothing of its own.
    CarryBind(&'a CarryBindWork<'a>),
    /// A computed escrow's duel pair (mark 35), reading nothing of its own.
    DuelPair(&'a DuelPairWork<'a>),
    /// A computed escrow's consumer (mark 36), reading nothing of its own.
    Consumer(&'a ConsumerWork<'a>),
    /// The ladder's head (mark 41), reading nothing of its own.
    LadderHead(&'a LadderHeadWork<'a>),
    /// A ladder ingest node (mark 41), reading nothing of its own.
    LadderIngest(&'a LadderIngestWork<'a>),
    /// The ladder's discharge (a carry, mark 18), reading nothing of its own.
    LadderDischarge(&'a LadderDischargeWork<'a>),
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
            Self::Carry(_) => EconomicKind::SofiCarry,
            Self::CarryFacts(_) => EconomicKind::SofiCarryFacts,
            Self::CarryValues(_) => EconomicKind::SofiCarryValues,
            Self::CarryStatement(_) => EconomicKind::SofiCarryStatement,
            Self::Terms(_) => EconomicKind::SofiTermsSegment,
            Self::TokenPolicy(_) => EconomicKind::SofiTokenPolicySegment,
            Self::Balances(_) => EconomicKind::SofiBalancesSegment,
            Self::Val(_) => EconomicKind::SofiValSegment,
            Self::Ws(_) => EconomicKind::SofiWsSegment,
            Self::Rv(_) => EconomicKind::SofiRvSegment,
            Self::Cell(_) => EconomicKind::SofiCellSegment,
            Self::Verdict(_) => EconomicKind::SofiVerdictSegment,
            Self::Refusal(_) => EconomicKind::SofiRefusalSegment,
            Self::CarryBind(_) => EconomicKind::SofiCarryBind,
            Self::DuelPair(_) => EconomicKind::SofiDuelPair,
            Self::Consumer(_) => EconomicKind::SofiConsumer,
            Self::LadderHead(_) | Self::LadderIngest(_) => EconomicKind::SofiLadder,
            Self::LadderDischarge(_) => EconomicKind::SofiCarry,
            Self::Join { kind, .. } => *kind,
        }
    }
}

#[cfg(feature = "econ-unify")]
thread_local! {
    static TRADER_PARENT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Measurement only (econ-unify): runs `f` (a call that proves a conditional carry) with the child at `index` named as
/// the trader's parent carry, which the carry then verifies as a recursion child and holds to its parent fields.
#[cfg(feature = "econ-unify")]
pub fn with_trader_parent<T>(index: usize, f: impl FnOnce() -> T) -> T {
    TRADER_PARENT.set(Some(index));
    let out = f();
    TRADER_PARENT.set(None);
    out
}

#[cfg(not(feature = "econ-unify"))]
thread_local! {
    static CROSS_PARENT: std::cell::RefCell<Option<(usize, EconomicStatement)>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` (calls that prove a conditional carry's legs' creations chain and the carry)
/// with `parent`, a carry of the second program or a conditional carry of the third, as the trader's parent carry:
/// the first leg's values node verifies the child at `index` as it (a recursion child, of the other program for a
/// carry) and states its fields, the chain carries them, and the carry holds them to its own.
#[cfg(not(feature = "econ-unify"))]
pub fn with_trader_parent<T>(index: usize, parent: EconomicStatement, f: impl FnOnce() -> T) -> T {
    CROSS_PARENT.set(Some((index, parent)));
    let out = f();
    CROSS_PARENT.set(None);
    out
}

/// A chain node's statement with the trader's parent (`cross.rs` `third_patches`): its position at cell 1 and its
/// block's digest (`sofi_carry_program::trader_parent_digest`) at 13-14 (values, binding) or 15-16 (statement).
#[cfg(not(feature = "econ-unify"))]
fn with_parent_cells(st: EconomicStatement, statement: bool) -> EconomicStatement {
    let Some((_, parent)) = CROSS_PARENT.with(|p| p.borrow().clone()) else {
        return st;
    };
    let pc = crate::statement::econ_cells(&parent);
    let mut c = crate::statement::econ_cells(&st);
    let d = vault_step::program::cells(&ca::trader_parent_digest(&pc));
    let h = if statement { 15 } else { 13 };
    c[h] = d[0];
    c[h + 1] = d[1];
    cells_statement(st.kind, parent.position, &c[2..])
}

/// The SoFi slot's hints for `work` and the statement the node makes (`guest.rs` `SOFI_SLOT`).
pub(crate) fn hints(
    work: &SofiWork<'_>,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    let bit = |b: bool| F128::from(u128::from(b));
    let count = crate::cells::count;
    if let SofiWork::Carry(w) = work {
        return carry_hints(w, child_economic, push);
    }
    if let SofiWork::CarryFacts(w) = work {
        return carry_facts_hints(w, child_economic, push);
    }
    if let SofiWork::CarryValues(w) = work {
        return carry_chain_hints(w, false, child_economic, push);
    }
    if let SofiWork::CarryStatement(w) = work {
        return carry_chain_hints(w, true, child_economic, push);
    }
    if let SofiWork::CarryBind(w) = work {
        return bind_hints(w, child_economic, push);
    }
    if let SofiWork::DuelPair(w) = work {
        return duel_pair_hints(w, child_economic, push);
    }
    if let SofiWork::Consumer(w) = work {
        return consumer_hints(w, child_economic, push);
    }
    if let SofiWork::LadderHead(w) = work {
        return ladder_head_hints(w, child_economic, push);
    }
    if let SofiWork::LadderIngest(w) = work {
        return ladder_ingest_hints(w, child_economic, push);
    }
    if let SofiWork::LadderDischarge(w) = work {
        return ladder_discharge_hints(w, child_economic, push);
    }
    carry_flags(push, [false; 7]);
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
            | EconomicKind::SofiCellSegment
            | EconomicKind::SofiVerdictSegment
            | EconomicKind::SofiRefusalSegment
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
    push("sp_ce", vec![bit(kind == EconomicKind::SofiCellSegment)]);
    push("sp_vd", vec![bit(kind == EconomicKind::SofiVerdictSegment)]);
    push("sp_rf", vec![bit(kind == EconomicKind::SofiRefusalSegment)]);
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
        SofiWork::Verdict(seg) => {
            if seg.index >= seg.plan.segments.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.bytes, seg.index, &mut w);
            let (from, to) = seg.plan.digests(seg.index, &seg.fact);
            (seg.index, seg.plan.segments.len(), seg.child, from, to)
        }
        SofiWork::Refusal(seg) => {
            if seg.index >= seg.plan.ends.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.value, seg.index, seg.d, &mut w);
            let (from, to) = seg.plan.digests(seg.value, seg.index, &seg.fact);
            (seg.index, seg.plan.ends.len(), seg.child, from, to)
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
        SofiWork::Cell(seg) => {
            if seg.index >= seg.plan.segments.len() {
                return Err(AggregateError::InvalidInput("a segment the plan does not have"));
            }
            seg.plan.hints(seg.index, &mut w);
            let (from, to) = seg.plan.digests(seg.index);
            (seg.index, seg.plan.segments.len(), seg.child, from, to)
        }
        SofiWork::Join { .. }
        | SofiWork::Carry(_)
        | SofiWork::CarryFacts(_)
        | SofiWork::CarryValues(_)
        | SofiWork::CarryStatement(_)
        | SofiWork::CarryBind(_)
        | SofiWork::DuelPair(_)
        | SofiWork::Consumer(_)
        | SofiWork::LadderHead(_)
        | SofiWork::LadderIngest(_)
        | SofiWork::LadderDischarge(_) => unreachable!(),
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

#[cfg(test)]
thread_local! {
    /// The cell kind the next F_cell ingests this thread hints claim, whatever F_cell's namespace: what a prover that
    /// forges an F_cell's kind hints, for a test to see the guest refuse it.
    pub(crate) static CELL_KIND_CLAIMED: std::cell::Cell<Option<u8>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn cell_kind_claimed() -> Option<u8> {
    CELL_KIND_CLAIMED.get()
}

#[cfg(not(test))]
fn cell_kind_claimed() -> Option<u8> {
    None
}

#[cfg(test)]
thread_local! {
    /// The next carry this thread hints skips the reference's comparisons: what a prover that forges a carry hints, for
    /// a test to see the guest refuse it.
    pub(crate) static CARRY_UNCHECKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The carry node's hints and its statement: every comparison `ca::check` makes holds, and each child is the whole
/// run of its piece ending with the fact given.
fn carry_hints(
    w: &CarryWork<'_>,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    #[cfg(test)]
    let unchecked = CARRY_UNCHECKED.get();
    #[cfg(not(test))]
    let unchecked = false;
    let mut carry = match ca::check(w.claim, w.exercise, w.setups, w.vaults, w.parent, w.realized) {
        Ok(carry) => carry,
        Err(_) if unchecked => ca::statement(w.claim, w.exercise, w.setups, w.vaults, w.parent, w.realized),
        Err(why) => return Err(AggregateError::InvalidInput(why)),
    };
    carry.verdict = signed_verdict();
    let unchecked_pair = unchecked;
    let want = carry_facts_statement(w.claim, w.exercise, unchecked_pair)?;
    let pair = child_economic.get(w.children[0]).copied().flatten();
    if pair != Some(want) {
        return Err(AggregateError::InvalidInput("a carry's first child is the carry's facts node of its claim and exercise"));
    }
    let legs = w.vaults.creations.len();
    let want = (legs > 0).then(|| chain_statement(w.setups, w.vaults, legs - 1, true));
    let end = child_economic.get(w.children[1]).copied().flatten();
    if want.is_none() || end != want {
        return Err(AggregateError::InvalidInput("a carry's second child is the end of its legs' creations chain"));
    }
    carry_flags(push, [true, false, false, false, false, false, false]);
    let ix = w.children.map(crate::cells::count);
    for (name, v) in ca::hints(w.claim, w.setups, w.parent, w.realized, ix) {
        push(&name, v);
    }
    // Measurement only (econ-unify): the trader's parent carry as a recursion child, when the caller names one.
    #[cfg(feature = "econ-unify")]
    match TRADER_PARENT.get() {
        Some(i) => {
            push("ca_pchild", vec![F128::ONE]);
            push("ca_parent", vec![crate::cells::count(i)]);
        }
        None => push("ca_pchild", vec![F128::ZERO]),
    }
    // The carry holds the trader's parent the chain states (its position, cell 1, not zero) to its own fields.
    #[cfg(not(feature = "econ-unify"))]
    {
        let stated = end.is_some_and(|e| crate::statement::econ_cells(&e)[1] != F128::ZERO);
        push("ca_pcheck", vec![F128::from(u128::from(stated && !crate::cross::pcheck_forged_off()))]);
    }
    #[cfg(feature = "econ-unify")]
    let _ = end;
    Ok(carry_statement(&carry))
}

/// A carry's statement (mark 18): its fields, the ladder's anchor at cells 14-15.
pub fn carry_statement(carry: &ca::Carry) -> EconomicStatement {
    EconomicStatement {
        kind: EconomicKind::SofiCarry,
        network: carry.network,
        genesis: carry.genesis,
        device: carry.device,
        position: carry.position,
        root_prev: carry.root_prev,
        root: carry.root,
        claim_prev: carry.claim_prev,
        proof_prev: carry.anchor,
        operation: carry.operation,
        witness: carry.witness,
        anchors: carry.anchors,
        manifest: carry.manifest,
        authority: carry.authority,
        parent: carry.links,
        claim: carry.claim,
        owed: carry.owed,
        history: carry.history,
        keys: carry.verdict,
        ..EconomicStatement::default()
    }
}

/// A ladder state's statement (mark 41).
pub fn ladder_statement(s: &ld::State) -> EconomicStatement {
    cells_statement(EconomicKind::SofiLadder, 0, &s.cells())
}

/// The ladder's head: its hints and the state it starts; the head's comparisons (`ld::head`) checked unless the test
/// says the prover forges.
fn ladder_head_hints(
    w: &LadderHeadWork<'_>,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    let head = ld::Head { carry: w.carry, claim: w.claim, exercise: w.exercise, val: w.val, dc_terms: w.dc_terms, needs: w.needs };
    let state = match ld::head(&head) {
        Ok(s) => s,
        Err(why) if !unchecked_now() => return Err(AggregateError::InvalidInput(why)),
        Err(_) => ladder_forged_head(&head),
    };
    if child_economic.get(w.children[0]).copied().flatten() != Some(carry_statement(w.carry))
        || !whole_run(child_economic, w.children[1], EconomicKind::SofiValSegment, &w.val.fact())
    {
        return Err(AggregateError::InvalidInput("a ladder head's children are the carry and F_val's whole run"));
    }
    slot_flags(push, [false; 7], [true, false, false]);
    for (name, v) in ld::head_hints(&head, w.children.map(crate::cells::count)) {
        push(&name, v);
    }
    Ok(ladder_statement(&state))
}

/// The state a forging prover claims from a head the reference refuses: the honest state's cells as the facts give
/// them, for a test to see the guest refuse it.
fn ladder_forged_head(w: &ld::Head<'_>) -> ld::State {
    let [z, al] = vault_step::program::cells(&w.carry.manifest);
    let one = F128::new(1, 0);
    let pc = ld::product_cells(w.exercise);
    ld::State {
        owed: w.carry.owed,
        anchor: w.carry.anchor,
        z,
        al,
        acc: one,
        fp_ev: w.val.fp_ev,
        gbranch: vault_step::program::gp(u64::from(w.val.branch)),
        outcome: w.val.outcome_element,
        products: [pc.get(1).copied().unwrap_or(one), pc.get(3).copied().unwrap_or(F128::new(0, 0))],
        gcores: vault_step::program::gp(w.exercise.folds.len() as u64),
        r_obj: one,
        s_obj: one,
        r_bal: one,
        s_bal: one,
        rv: false,
        bal: false,
        az: w.claim.attempts.iter().all(|a| a.1 == 0),
        glegs: vault_step::program::gp(w.claim.legs.len() as u64),
        balances: w.exercise.balances,
        genesis: w.claim.genesis,
        device: w.claim.device,
        verdict: w.carry.verdict,
        cells: ld::required_cells(w).map_or(one, |n| n.iter().fold(one, |p, c| p * (z + ld::cell_element(al, &w.carry.network, c)))),
        vtaken: false,
        claim: w.carry.claim,
        refusals: [0; 32],
        rkind: F128::new(0, 0),
    }
}

/// The economic kind of the whole run an ingest takes.
fn ingest_kind(i: &ld::Ingest) -> Option<EconomicKind> {
    Some(match i {
        ld::Ingest::Rv(_) => EconomicKind::SofiRvSegment,
        ld::Ingest::Ws { .. } => EconomicKind::SofiWsSegment,
        ld::Ingest::Obj { .. } => EconomicKind::SofiObjectSegment,
        ld::Ingest::Terms { .. } => EconomicKind::SofiTermsSegment,
        ld::Ingest::Tp { .. } => EconomicKind::SofiTokenPolicySegment,
        ld::Ingest::Era { .. } => return None,
        ld::Ingest::Bal { .. } => EconomicKind::SofiBalancesSegment,
        ld::Ingest::Cell(_) => EconomicKind::SofiCellSegment,
        ld::Ingest::Verdict(_) => EconomicKind::SofiVerdictSegment,
        ld::Ingest::Claim(_) => EconomicKind::SofiClaimSegment,
        ld::Ingest::Refusal(_) => EconomicKind::SofiRefusalSegment,
    })
}

/// A ladder ingest node: its hints and the state after; `ld::apply`'s comparisons checked unless the test says the
/// prover forges (then the state is the one the hints claim: `ld::apply` without its refusals).
fn ladder_ingest_hints(
    w: &LadderIngestWork<'_>,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    let next = match ld::apply(w.state, w.ingest) {
        Ok(s) => s,
        Err(why) if !unchecked_now() => return Err(AggregateError::InvalidInput(why)),
        Err(_) => ld::apply_unchecked(w.state, w.ingest),
    };
    if child_economic.get(w.children.0).copied().flatten() != Some(ladder_statement(w.state)) {
        return Err(AggregateError::InvalidInput("a ladder ingest node's first child is the ladder state before it"));
    }
    let fact_ok = match (ingest_kind(w.ingest), ld::fact_of(w.ingest), w.children.1) {
        (Some(kind), Some(fact), Some(i)) => whole_run(child_economic, i, kind, &fact),
        (None, None, None) => true,
        _ => false,
    };
    // A forging prover hands any child (a test sees the guest refuse it).
    if !fact_ok && !unchecked_now() {
        return Err(AggregateError::InvalidInput("a ladder ingest node's second child is its fact's whole run"));
    }
    slot_flags(push, [false; 7], [false, true, false]);
    let ix = crate::cells::count(w.children.0);
    for (name, mut v) in ld::ingest_hints(w.ingest, ix, w.children.1.map(crate::cells::count)) {
        if let (true, Some(kind)) = (name == "ld_cek", cell_kind_claimed()) {
            v = vec![vault_step::program::gp(u64::from(kind))];
        }
        push(&name, v);
    }
    Ok(ladder_statement(&next))
}

/// The ladder's discharge: its hints and the carry it states; `ld::discharge`'s comparisons checked unless the test
/// says the prover forges.
fn ladder_discharge_hints(
    w: &LadderDischargeWork<'_>,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    let out = match ld::discharge(w.carry, w.state) {
        Ok(k) => k,
        Err(why) if !unchecked_now() => return Err(AggregateError::InvalidInput(why)),
        Err(_) => ca::Carry { owed: if w.state.az { [0; 32] } else { ld::kal(&w.carry.owed) }, ..w.carry.clone() },
    };
    if child_economic.get(w.children[0]).copied().flatten() != Some(carry_statement(w.carry))
        || child_economic.get(w.children[1]).copied().flatten() != Some(ladder_statement(w.state))
    {
        return Err(AggregateError::InvalidInput("a discharge's children are the carry and the ladder's last state"));
    }
    slot_flags(push, [false; 7], [false, false, true]);
    for (name, v) in ld::discharge_hints(w.children.map(crate::cells::count)) {
        push(&name, v);
    }
    Ok(carry_statement(&out))
}

/// The statement of the carry's facts node over `claim` and `exercise` (`ca::pair_cells`), its comparisons checked
/// unless `unchecked`.
fn carry_facts_statement(c: &cp::Resolved, x: &xp::Resolved, unchecked: bool) -> Result<EconomicStatement, AggregateError> {
    if let Err(why) = ca::check_pair(c, x) {
        if !unchecked {
            return Err(AggregateError::InvalidInput(why));
        }
    }
    let v = ca::pair_cells(c, x);
    let d = |k: usize| ca::d32_of(v[2 * k], v[2 * k + 1]);
    Ok(EconomicStatement {
        kind: EconomicKind::SofiCarryFacts,
        position: c.position,
        network: d(0),
        genesis: d(1),
        device: d(2),
        root_prev: d(3),
        root: d(4),
        claim_prev: d(5),
        proof_prev: d(6),
        operation: d(7),
        witness: d(8),
        anchors: d(9),
        manifest: d(10),
        authority: d(11),
        parent: d(12),
        proof: d(13),
        claim: d(14),
        owed: d(15),
        history: d(16),
        keys: d(17),
    })
}

/// A statement of the third program's carry layout from the 36 cells after its mark and cell 1 (`position`).
fn cells_statement(kind: EconomicKind, position: u64, v: &[F128]) -> EconomicStatement {
    let d = |k: usize| ca::d32_of(v[2 * k], v[2 * k + 1]);
    EconomicStatement {
        kind,
        position,
        network: d(0),
        genesis: d(1),
        device: d(2),
        root_prev: d(3),
        root: d(4),
        claim_prev: d(5),
        proof_prev: d(6),
        operation: d(7),
        witness: d(8),
        anchors: d(9),
        manifest: d(10),
        authority: d(11),
        parent: d(12),
        proof: d(13),
        claim: d(14),
        owed: d(15),
        history: d(16),
        keys: d(17),
    }
}

/// The carry slot's flags: the carry (`sp_ca`), its facts node (`sp_cp`), a leg's values node (`sp_cx`), a leg's
/// statement node (`sp_ct`), a computed leg's binding (`sp_cb`), duel pair (`sp_cd`) and consumer (`sp_cc`).
fn carry_flags(push: &mut dyn FnMut(&str, Vec<F128>), on: [bool; 7]) {
    slot_flags(push, on, [false; 3]);
}

/// The carry slot's flags and the ladder's: its head (`sp_lh`), an ingest node (`sp_li`), the discharge (`sp_ld`).
fn slot_flags(push: &mut dyn FnMut(&str, Vec<F128>), on: [bool; 7], ladder: [bool; 3]) {
    for (name, b) in ["sp_ca", "sp_cp", "sp_cx", "sp_ct", "sp_cb", "sp_cd", "sp_cc"].into_iter().zip(on) {
        push(name, vec![F128::from(u128::from(b))]);
    }
    for (name, b) in ["sp_lh", "sp_li", "sp_ld"].into_iter().zip(ladder) {
        push(name, vec![F128::from(u128::from(b))]);
    }
}

/// The statement of leg `leg`'s values node (`ca::values_cells`) or statement node (`ca::statement_cells`).
fn chain_statement(s: &sp::Resolved, v: &ca::Vaults, leg: usize, statement: bool) -> EconomicStatement {
    let za = [s.trader.z, s.trader.al];
    let st = if statement {
        cells_statement(EconomicKind::SofiCarryStatement, 0, &ca::statement_cells(&s.fact(), za, v, leg))
    } else {
        cells_statement(EconomicKind::SofiCarryValues, 0, &ca::values_cells(&s.fact(), za, v, leg))
    };
    #[cfg(not(feature = "econ-unify"))]
    let st = with_parent_cells(st, statement);
    if statement { with_verdict_cells(st) } else { st }
}

thread_local! {
    static SIGNED_VERDICT: std::cell::Cell<Option<[u8; 32]>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` (calls that prove a route's legs' creations chain and its carry) with `dv`
/// (`sofi_ladder_program::verdict_digest` of its signed escrow leg's terms) as the Dv the signed leg's statement node
/// states and the carry carries (cells 36-37); without it, zeros.
pub fn with_signed_verdict<T>(dv: [u8; 32], f: impl FnOnce() -> T) -> T {
    SIGNED_VERDICT.set(Some(dv));
    let out = f();
    SIGNED_VERDICT.set(None);
    out
}

fn signed_verdict() -> [u8; 32] {
    SIGNED_VERDICT.get().unwrap_or([0; 32])
}

/// A statement node's statement with Dv at cells 17-18.
fn with_verdict_cells(st: EconomicStatement) -> EconomicStatement {
    let dv = signed_verdict();
    if dv == [0; 32] {
        return st;
    }
    let mut c = crate::statement::econ_cells(&st);
    let d = vault_step::program::cells(&dv);
    c[17] = d[0];
    c[18] = d[1];
    cells_statement(st.kind, st.position, &c[2..])
}

/// The statement of a computed leg's binding node (`ca::bind_cells`).
fn bind_statement(s: &sp::Resolved, v: &ca::Vaults, leg: usize) -> EconomicStatement {
    let st = cells_statement(EconomicKind::SofiCarryBind, 0, &ca::bind_cells(&s.fact(), [s.trader.z, s.trader.al], v, leg));
    #[cfg(not(feature = "econ-unify"))]
    let st = with_parent_cells(st, false);
    st
}

/// The statement of a duel pair node (`ca::duel_pair_cells`).
fn duel_pair_statement(c: &ca::Consumer, label: &[u8]) -> EconomicStatement {
    cells_statement(EconomicKind::SofiDuelPair, 0, &ca::duel_pair_cells(&c.start, c.matched.as_ref(), label))
}

/// The statement of a consumer node (`ca::consumer_cells`).
fn consumer_statement(c: &ca::Consumer, label: &[u8]) -> EconomicStatement {
    cells_statement(EconomicKind::SofiConsumer, 0, &ca::consumer_cells(c, label))
}

fn unchecked_now() -> bool {
    #[cfg(test)]
    return CARRY_UNCHECKED.get();
    #[cfg(not(test))]
    false
}

/// A whole run of `kind` ending with `fact` among the children.
fn whole_run(child_economic: &[Option<EconomicStatement>], i: usize, kind: EconomicKind, fact: &D32) -> bool {
    child_economic.get(i).copied().flatten().is_some_and(|r| r.kind == kind && r.device[0] == 1 && r.device[16] == 1 && r.genesis == *fact)
}

/// The duel pair's hints and statement: the start's whole run and, after a Start, the match's; the label checked
/// (`ca::pair_label`) unless the test says the prover forges.
fn duel_pair_hints(
    w: &DuelPairWork<'_>,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    let c = w.consumer;
    let label = match ca::pair_label(&c.start, c.matched.as_ref()) {
        Ok(l) => l,
        Err(_) if unchecked_now() => {
            if c.matched.as_ref().is_some_and(|m| m.winner == 1) { ca::LABEL_B } else if c.matched.is_some() { ca::LABEL_A } else { ca::LABEL_VOID }
        }
        Err(why) => return Err(AggregateError::InvalidInput(why)),
    };
    let mut ok = whole_run(child_economic, w.children.0, EconomicKind::SofiDuelSegment, &c.start.fact());
    if let (Some(m), Some(i)) = (&c.matched, w.children.1) {
        ok &= whole_run(child_economic, i, EconomicKind::SofiDuelSegment, &m.fact());
    }
    if !ok || c.matched.is_some() != w.children.1.is_some() {
        return Err(AggregateError::InvalidInput("a duel pair's children are the whole runs of its facts"));
    }
    carry_flags(push, [false, false, false, false, false, true, false]);
    for (name, v) in ca::duel_pair_hints(c, (crate::cells::count(w.children.0), w.children.1.map(crate::cells::count))) {
        push(&name, v);
    }
    Ok(duel_pair_statement(c, label))
}

/// The consumer's hints and statement: the duel pair node and the terms' whole run; checked (`ca::check_consumer`)
/// unless the test says the prover forges.
fn consumer_hints(
    w: &ConsumerWork<'_>,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    let c = w.consumer;
    let label = match ca::check_consumer(c) {
        Ok(l) => l,
        Err(_) if unchecked_now() => {
            let l = c.terms.query.as_slice();
            [ca::LABEL_A, ca::LABEL_B, ca::LABEL_VOID].into_iter().find(|x| *x == l).unwrap_or(ca::LABEL_VOID)
        }
        Err(why) => return Err(AggregateError::InvalidInput(why)),
    };
    let pair_label = ca::pair_label(&c.start, c.matched.as_ref()).unwrap_or(label);
    if child_economic.get(w.children[0]).copied().flatten() != Some(duel_pair_statement(c, pair_label))
        || !whole_run(child_economic, w.children[1], EconomicKind::SofiTermsSegment, &c.terms.fact())
    {
        return Err(AggregateError::InvalidInput("a consumer's children are its duel pair and the terms' whole run"));
    }
    carry_flags(push, [false, false, false, false, false, false, true]);
    for (name, v) in ca::consumer_hints(c, w.children.map(crate::cells::count)) {
        push(&name, v);
    }
    Ok(consumer_statement(c, label))
}

/// The binding's hints and statement: the leg's values node and its consumer node; checked (`ca::check_bind`) unless
/// the test says the prover forges.
fn bind_hints(
    w: &CarryBindWork<'_>,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    let cr = w.vaults.creations.get(w.leg).ok_or(AggregateError::InvalidInput("a binding names a leg with a creation"))?;
    let c = cr.consumer.as_ref().ok_or(AggregateError::InvalidInput("a binding names a leg with a consumer"))?;
    let label = match ca::check_bind(cr) {
        Ok(l) => l,
        Err(_) if unchecked_now() => ca::pair_label(&c.start, c.matched.as_ref()).unwrap_or(ca::LABEL_VOID),
        Err(why) => return Err(AggregateError::InvalidInput(why)),
    };
    if child_economic.get(w.children[0]).copied().flatten() != Some(chain_statement(w.setups, w.vaults, w.leg, false))
        || child_economic.get(w.children[1]).copied().flatten() != Some(consumer_statement(c, label))
    {
        return Err(AggregateError::InvalidInput("a binding's children are its leg's values node and consumer"));
    }
    carry_flags(push, [false, false, false, false, true, false, false]);
    for (name, v) in ca::bind_hints(w.children.map(crate::cells::count)) {
        push(&name, v);
    }
    Ok(bind_statement(w.setups, w.vaults, w.leg))
}

/// A node of the legs' creations chain: its hints and its statement. A values node's child is the setups' whole run
/// ending with its fact (the first leg) or the statement node of the leg before; a statement node's, its leg's values
/// node. A values node's creation is checked (`ca::check_creation`), and a statement node's leg owes no computed
/// escrow's consumer, unless the test says the prover forges.
fn carry_chain_hints(
    w: &CarryChainWork<'_>,
    statement: bool,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    #[cfg(test)]
    let unchecked = CARRY_UNCHECKED.get();
    #[cfg(not(test))]
    let unchecked = false;
    let cr = w.vaults.creations.get(w.leg).ok_or(AggregateError::InvalidInput("a chain node names a leg with a creation"))?;
    if w.leg >= ca::ROUTE_MAX_LEGS {
        return Err(AggregateError::InvalidInput("more legs than a route runs (Core: ROUTE_MAX_LEGS)"));
    }
    let checked = if statement {
        if cr.computed() { ca::check_bind(cr).map(|_| ()) } else { Ok(()) }
    } else {
        ca::check_creation(cr, &w.vaults.pinned)
    };
    if let Err(why) = checked {
        if !unchecked {
            return Err(AggregateError::InvalidInput(why));
        }
    }
    let run = child_economic.get(w.child).copied().flatten();
    let child_ok = match (statement, w.leg) {
        (true, j) => {
            (cr.computed() && run == Some(bind_statement(w.setups, w.vaults, j)))
                || ((!cr.computed() || unchecked) && run == Some(chain_statement(w.setups, w.vaults, j, false)))
        }
        (false, 0) => run.is_some_and(|r| {
            r.kind == EconomicKind::SofiSetupsSegment && r.device[0] == 1 && r.device[16] == 1 && r.genesis == w.setups.fact()
        }),
        (false, j) => run == Some(chain_statement(w.setups, w.vaults, j - 1, true)),
    };
    if !child_ok {
        return Err(AggregateError::InvalidInput("a chain node's child is the setups' whole run or the chain node before it"));
    }
    let ix = crate::cells::count(w.child);
    if statement {
        carry_flags(push, [false, false, false, true, false, false, false]);
        for (name, v) in ca::statement_hints(w.vaults, w.leg, ix) {
            push(&name, v);
        }
        push("ca_tdv", vault_step::program::cells(&signed_verdict()).to_vec());
    } else {
        carry_flags(push, [false, false, true, false, false, false, false]);
        for (name, v) in ca::values_hints(w.vaults, [w.setups.trader.z, w.setups.trader.al], w.leg, ix) {
            push(&name, v);
        }
        // The first leg's values node names the trader's parent child, or none.
        #[cfg(not(feature = "econ-unify"))]
        if w.leg == 0 {
            match CROSS_PARENT.with(|p| p.borrow().clone()) {
                Some((i, _)) => {
                    push("ca_pchild", vec![F128::ONE]);
                    push("ca_parent", vec![crate::cells::count(i)]);
                }
                None => push("ca_pchild", vec![F128::ZERO]),
            }
        }
    }
    Ok(chain_statement(w.setups, w.vaults, w.leg, statement))
}

/// The carry's facts node's hints and its statement: each child the whole run of its piece ending with its fact.
fn carry_facts_hints(
    w: &CarryFactsWork<'_>,
    child_economic: &[Option<EconomicStatement>],
    push: &mut dyn FnMut(&str, Vec<F128>),
) -> Result<EconomicStatement, AggregateError> {
    #[cfg(test)]
    let unchecked = CARRY_UNCHECKED.get();
    #[cfg(not(test))]
    let unchecked = false;
    let st = carry_facts_statement(w.claim, w.exercise, unchecked)?;
    let facts = [w.claim.fact(), w.exercise.fact()];
    let kinds = [EconomicKind::SofiClaimSegment, EconomicKind::SofiExerciseSegment];
    for ((&i, fact), kind) in w.children.iter().zip(&facts).zip(kinds) {
        let run = child_economic.get(i).copied().flatten();
        if !run.is_some_and(|r| r.kind == kind && r.device[0] == 1 && r.device[16] == 1 && r.genesis == *fact) {
            return Err(AggregateError::InvalidInput("a carry's facts node's child is the whole run of its piece ending with its fact"));
        }
    }
    carry_flags(push, [false, true, false, false, false, false, false]);
    for (name, v) in ca::pair_hints(w.claim, w.exercise, w.children.map(crate::cells::count)) {
        push(&name, v);
    }
    Ok(st)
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

/// The run of an escrow verdict's segments at the cell `cell`, each proof `P`'s, cut where the planner says: each
/// signature's segment, after the first, stands alone and is joined to the run before it. A verdict Core refuses
/// (`vd::resolve`: `verdict_occupying`'s refusals) is refused here before anything is proven; the program refuses it
/// too ([`verdict_claimed`]).
pub fn verdict<P: Prover>(bytes: &[u8], cell: &D32) -> Result<(vd::Resolved, vd::Plan, Proofs), AggregateError> {
    let resolved = vd::resolve(bytes, cell).map_err(AggregateError::InvalidInput)?;
    let (plan, out) = verdict_claimed::<P>(bytes, &resolved.outcome, resolved.fact())?;
    Ok((resolved, plan, out))
}

/// The run a prover claims of `bytes` as a verdict on `outcome` stating `fact`, the reference's verdict not asked:
/// what a prover forging a verdict's read hints, for a test to see the program refuse it.
pub fn verdict_claimed<P: Prover>(bytes: &[u8], outcome: &[u8], fact: D32) -> Result<(vd::Plan, Proofs), AggregateError> {
    let plan = vd::Plan::planned(bytes, outcome);
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let signs = plan.signs(index);
        run = Some(match run.take() {
            None => {
                let seg = VerdictSegment { bytes, plan: &plan, index, fact, child: None };
                node::<P>(&mut out, Part::Extends(index), vec![], SofiWork::Verdict(&seg))?
            }
            Some(before) if signs => {
                let seg = VerdictSegment { bytes, plan: &plan, index, fact, child: None };
                let alone = node::<P>(&mut out, Part::Alone(index), vec![], SofiWork::Verdict(&seg))?;
                node::<P>(
                    &mut out,
                    Part::Join(index),
                    vec![before, alone],
                    SofiWork::Join { kind: EconomicKind::SofiVerdictSegment, left: 0, right: 1 },
                )?
            }
            Some(before) => {
                let seg = VerdictSegment { bytes, plan: &plan, index, fact, child: Some(0) };
                node::<P>(&mut out, Part::Extends(index), vec![before], SofiWork::Verdict(&seg))?
            }
        });
    }
    Ok((plan, out))
}

/// The run of a value's refusal at a cell of `kind` (mark 44), each segment's proof over the run before it, to
/// F_refusal: the value's leading bytes are no head its kind's recognizer reads on. A value the reference does not
/// state refused (`rf::refused`) is refused here, before any proof.
pub fn refusal<P: Prover>(kind: u8, value: &[u8]) -> Result<(rf::Refusal, rf::Plan, Proofs), AggregateError> {
    let resolved = rf::refused(kind, value).map_err(|e| AggregateError::InvalidInput(e.0))?;
    let (plan, out) = refusal_claimed::<P>(kind, value, resolved.fact(), None)?;
    Ok((resolved, plan, out))
}

/// The run a prover claims of `value`'s refusal at `kind` stating `fact`, naming byte `d` (`None`: the honest one),
/// the reference not asked: for a test to see the program refuse a forged refusal.
pub fn refusal_claimed<P: Prover>(kind: u8, value: &[u8], fact: D32, d: Option<u64>) -> Result<(rf::Plan, Proofs), AggregateError> {
    let plan = rf::Plan::planned(kind, value);
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.ends.len() {
        let child = run.as_ref().map(|_| 0);
        let seg = RefusalSegment { value, plan: &plan, index, fact, d, child };
        let kids = run.take().into_iter().collect();
        run = Some(node::<P>(&mut out, Part::Extends(index), kids, SofiWork::Refusal(&seg))?);
    }
    Ok((plan, out))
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

/// The run of a cell's Final reading's segments (mark 42) over the reads a prover holds (`cep::Reading`), each proof
/// `P`'s and over the run before it, cut where the planner says, the last stating F_cell. Reads the reference does not
/// read Final are refused here before anything is proven. A leader holding entries before its copy is read too (the
/// before-entry arm): each earlier entry's proof of no copy, and a refused earlier copy's value id in F_cell's refusals
/// owed.
pub fn cell<P: Prover>(r: &cep::Reading) -> Result<(cep::Finality, cep::Plan, Proofs), AggregateError> {
    let fin = cep::reading(r).map_err(|e| AggregateError::InvalidInput(e.0))?;
    let (plan, out) = cell_planned::<P>(r)?;
    Ok((fin, plan, out))
}

/// A prover's claimed read of a cell, the reference's reading not checked first (the program's own constraints decide
/// it): for a test to see the cell program refuse a read Core does not read Final.
pub fn cell_claimed<P: Prover>(r: &cep::Reading) -> Result<(cep::Plan, Proofs), AggregateError> {
    cell_planned::<P>(r)
}

fn cell_planned<P: Prover>(r: &cep::Reading) -> Result<(cep::Plan, Proofs), AggregateError> {
    let plan = cep::Plan::planned(r).ok_or(AggregateError::InvalidInput("a read the cell program does not read"))?;
    let fact = plan.fact();
    let mut out = Proofs { parts: vec![], proofs: vec![], fact, stats: vec![] };
    let mut run: Option<Proven> = None;
    for index in 0..plan.segments.len() {
        let child = run.as_ref().map(|_| 0);
        let seg = CellSegment { plan: &plan, index, child };
        let kids = run.take().into_iter().collect();
        run = Some(node::<P>(&mut out, Part::Extends(index), kids, SofiWork::Cell(&seg))?);
    }
    Ok((plan, out))
}
