//! SoFi validation of a swap, a close and a release (piece 4 of V3's port of `sofi::validation::validate`, research
//! build): the reference [`rule`], Core's conjunction in Core's order over the operation's values ([`Op`]) and the
//! evidence's facts ([`Ev`]), and the elements both enter the fact's fingerprints by ([`Op::elements`],
//! [`Ev::elements`]).
//!
//! What this piece decides, and what it leaves:
//! - It decides every check of `validate_each_setup` after the setups (which the setups fetch, mark 21, states as
//!   `validation_invalid`), and of `validate_swap`, `validate_close` and `validate_release`, in Core's order, the
//!   first Invalid kept and an Invalid dominating a missing fact (`Verdict`). Its verdict is Core's over P, P(E) and
//!   evidence, setups aside: `valid`, `invalid` with Core's first reason, or no verdict (a fact is missing: Core's
//!   `Incomplete`).
//! - It takes as facts, never reading their objects: each vault's state at its parent root, each vault's terms as
//!   `VaultTerms::resolve` reads them (pieces 1a, 1b, 1c), each market token's policy verdict, each `TraderPreBalance`
//!   the closure names, each vault's own side (`swap_vault_post` or `retire_vault_post`, then
//!   `check_vault_write_set`: piece 5) and each DLV core's fold (`dlv_fold_entries`, `fold_core`: piece 5).
//! - P's values are F_claim's and P(E)'s the exercise reader's (mark 20). Neither is hashed here: both enter one
//!   fingerprint, FP_op, the product of (z + element) over the operation's elements, z and al F's identity's cells,
//!   and the evidence's enter FP_ev the same way. The carry compares each with the product its sources state.
//! - `ParentReferenceNotInClosure` is noted in Core's place (after `VoidRootIsNotThePreRoot`, before the core
//!   references) over the parent bit [`Op::member`]: the exercise reader states it (F_ex's 47th cell: the reference at
//!   the prover's index, or non-membership by the closure's strict order), and this piece takes it as the operation's
//!   element of tag 11, so FP_op is F_claim's elements (tags 1, 2) times F_ex's FP_op (tags 3 to 9) times
//!   (z + 11 + al F_ex's parent bit).
//! - Not decided here: `PreimageTooLarge`, `ExternalCommitmentMismatch`. Neither can arise in production:
//!   `SettlementPreimage::new` and `decode` refuse a preimage past `MAX_SETTLEMENT_PREIMAGE_BYTES`
//!   (`sofi/wire/objects.rs` `check_preimage_bytes`), and validation is reached only through `facts::establish` on an
//!   exercise `exercise::recognize` accepted, which it does only when `recompute_e(P(E))` is P's E.
//! - The program (`guests/sofi_val.py`, mark 30) states F_val in one segment: [`walk`] gives its hints and is
//!   [`rule`] on every row; [`Resolved::fact`] is what it states.
use crate::econ::{balance_key, CLASS_BALANCE, TAG_LEAF_STATE};
use crate::program::{cells, gp};
use crate::reference::{D32, h, vault_id};
use primitives::field::F128;
use std::collections::BTreeMap;

pub type Refused = &'static str;

/// Core's `Invalid` discriminants this piece reaches (declaration order in `sofi/validation.rs`).
pub mod code {
    pub const LEGS: u8 = 2;
    pub const CORE_IDENTITY: u8 = 3;
    pub const VOID_ROOT: u8 = 4;
    pub const PARENT_NOT_IN_CLOSURE: u8 = 5;
    pub const REALIZE_ROOT: u8 = 6;
    pub const CORE_DOES_NOT_FOLD: u8 = 7;
    pub const WRITE_SET: u8 = 8;
    pub const LEAF_PRE: u8 = 9;
    pub const LEAF_POST: u8 = 10;
    pub const ROUTE_DOES_NOT_CHAIN: u8 = 12;
    pub const SPLIT_DOES_NOT_SUM: u8 = 13;
    pub const SCOPE: u8 = 15;
    pub const POLICY_DOES_NOT_DECODE: u8 = 16;
    pub const CLOSE_NOT_EXACT: u8 = 17;
    pub const NOT_THE_OWNER: u8 = 18;
    pub const VAULT_ID: u8 = 19;
    pub const NOT_ACTIVE: u8 = 20;
    pub const AUTHORITY: u8 = 21;
    pub const TOO_MANY_LEGS: u8 = 22;
    pub const CHECKED: u8 = 23;
    pub const REL_BASE: u8 = 24;
    pub const NOT_ITS_CLASS: u8 = 25;
    pub const CORE_REFERENCE: u8 = 26;
    pub const TOKEN_DOES_NOT_PARSE: u8 = 33;
    pub const NOT_TRANSFERABLE: u8 = 34;
    pub const PB_SET: u8 = 35;
    pub const PB_DOES_NOT_DECODE: u8 = 36;
    pub const PB_NOT_THIS_TRADER: u8 = 37;
    pub const NOT_A_MARKET: u8 = 38;
    pub const NOT_ESCROW: u8 = 39;
    pub const TERMS_DO_NOT_DECODE: u8 = 40;
    pub const CELL: u8 = 41;
    pub const NO_BRANCH: u8 = 42;
    pub const NOT_RECIPIENT: u8 = 43;
    pub const NOT_WHOLE: u8 = 44;
    /// A fold fact's code for a vault leaf the fold needs and the evidence does not hold (Core's Incomplete).
    pub const FOLD_LEAF_MISSING: u8 = 255;
    /// Core's `Invalid` variant names, by discriminant.
    pub const NAMES: [&str; 47] = [
        "PreimageTooLarge", "ExternalCommitmentMismatch", "LegsDoNotMatchPrecommit", "CoreIdentityMismatch",
        "VoidRootIsNotThePreRoot", "ParentReferenceNotInClosure", "RealizeRootIsNotTheFold", "CoreDoesNotFold",
        "WriteSetNotExact", "LeafPreValueMismatch", "LeafPostValueMismatch", "PriceIsNotTheConstantProduct",
        "RouteDoesNotChain", "SplitDoesNotSum", "TokenIsNotInTheVaultPair", "NetworkScopeMismatch",
        "PolicyDoesNotDecode", "CloseDoesNotRetireExactly", "NotTheVaultOwner", "VaultIdIsNotTheOwnersDerivation",
        "VaultIsNotActive", "OwnerAuthorityNotActivated", "TooManyLegs", "CheckedArithmetic",
        "RelationshipBaseMismatch", "VaultLeafIsNotItsClass", "SettlementCoreReferenceMismatch",
        "RelationshipIdentityMismatch", "SetupNotThisTrader", "SetupNotThisVault", "SetupSignature",
        "SetupClaimRefIsNotTheAcceptedClaim", "SetupLineageIsInvalid", "TokenPolicyDoesNotParse", "TokenNotTransferable",
        "TraderPreBalanceSetNotExact", "TraderPreBalanceDoesNotDecode", "TraderPreBalanceNotThisTrader",
        "TermsAreNotAMarket", "TermsAreNotEscrow", "EscrowTermsDoNotDecode", "VerdictCellIsNotTheTerms",
        "OutcomeHasNoBranch", "NotTheBranchRecipient", "ReleaseIsNotTheWholeAmount", "FulfillmentNamesAnotherPrecommit",
        "NoAttemptForLeg",
    ];
}

/// `ROUTE_MAX_LEGS` (`sofi/wire/mod.rs`).
pub const ROUTE_MAX_LEGS: usize = 2;
/// `VAULT_STATUS_ACTIVE`.
pub const STATUS_ACTIVE: u16 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leg {
    pub vault: D32,
    pub parent: D32,
    pub setup: D32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hop {
    pub leg: Leg,
    pub token_in: D32,
    pub amount_in: u64,
    pub token_out: D32,
    pub amount_out: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Swap { token_in: D32, amount_in: u64, token_out: D32, exact_out: u64, hops: Vec<Hop>, trader_ref: D32, core_refs: Vec<D32> },
    Close { leg: Leg, activated: bool, reserve_a: u64, reserve_b: u64, trader_ref: D32, core_ref: D32 },
    Release { leg: Leg, cell: D32, outcome: Vec<u8>, amount: u64, trader_ref: D32, core_ref: D32 },
}

/// A core entry as validation reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Mutation { key: D32, pre: D32, post: D32 },
    Read { key: D32, value: D32 },
    Relationship { genesis: D32, device: D32, vault: D32, base: D32 },
}

impl Entry {
    /// `stated`: the pre and post the fold reads, the absent leaf as none; a relationship states neither.
    fn stated(&self) -> Option<(Option<D32>, Option<D32>)> {
        let some = |v: &D32| (*v != [0; 32]).then_some(*v);
        match self {
            Self::Mutation { pre, post, .. } => Some((some(pre), some(post))),
            Self::Read { value, .. } => Some((some(value), some(value))),
            Self::Relationship { .. } => None,
        }
    }
    fn key(&self) -> Option<D32> {
        match self {
            Self::Mutation { key, .. } | Self::Read { key, .. } => Some(*key),
            Self::Relationship { .. } => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Core {
    pub vault: D32,
    pub pre_root: D32,
    pub genesis: D32,
    pub device: D32,
    pub base: D32,
    /// `dlv_core_digest` of its encoding (the exercise reader's c_V).
    pub digest: D32,
}

/// The operation: P's values (F_claim's) and P(E)'s (the exercise reader's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub void_root: D32,
    pub storage_set: D32,
    pub realize_root: D32,
    pub legs: Vec<Leg>,
    pub body: Body,
    pub t_genesis: D32,
    pub t_device: D32,
    pub t_position: u64,
    pub t_pre_root: D32,
    pub entries: Vec<Entry>,
    /// c_T, and `realize_root(T°, E)` (none when T° does not fold).
    pub t_digest: D32,
    pub fold: Option<D32>,
    pub cores: Vec<Core>,
    /// The `TraderPreBalance` addresses the closure names, in reference order.
    pub named: Vec<D32>,
    /// Whether `𝒞_E^pre` carries P's parent reference: the exercise reader's parent bit (F_ex's 47th cell, mark 20),
    /// taken as the operation's element of tag 11.
    pub member: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub owner_genesis: D32,
    pub owner_device: D32,
    pub create_position: u64,
    pub slots: [D32; 3],
    pub storage_set: D32,
    pub generation: u64,
    pub reserve_a: u64,
    pub reserve_b: u64,
    pub status: u16,
}

/// A vault's terms as `VaultTerms::resolve` reads them; for a release, the branch of the release's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Terms {
    Market { token_a: D32, token_b: D32, fee_bps: u32 },
    Escrow { token: D32, cell: D32, recipient: Option<(D32, D32)> },
    PolicyDoesNotDecode { class: u16 },
    TermsDoNotDecode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreBalance {
    pub genesis: D32,
    pub device: D32,
    pub token: D32,
    pub amount: u64,
}

/// The evidence's facts. A fact not held is Core's missing object.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ev {
    /// `Some(state)`, or `None` for a leaf of another class.
    pub states: BTreeMap<D32, Option<State>>,
    pub terms: BTreeMap<D32, Terms>,
    /// 0 permitted, 1 does not parse, 2 not transferable.
    pub tokens: BTreeMap<D32, u8>,
    /// `None`: bytes at the address that do not decode.
    pub pre_balances: BTreeMap<D32, Option<PreBalance>>,
    /// The vault's own side: 0, or the first Invalid's code of `swap_vault_post` / `retire_vault_post` then
    /// `check_vault_write_set`, with the post state's generation, reserves and status.
    pub vault_sides: BTreeMap<D32, (u64, u64, u64, u16, u8)>,
    /// 0, an Invalid's code, or [`code::FOLD_LEAF_MISSING`].
    pub folds: BTreeMap<D32, u8>,
}

/// The rule's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Valid,
    Invalid(u8),
    /// A fact the verdict needs is not held: no verdict.
    Missing,
}

impl Outcome {
    /// As the vector writes Core's verdict, for an outcome with one.
    pub fn verdict(&self) -> Option<String> {
        match self {
            Self::Valid => Some("valid".into()),
            Self::Invalid(c) => Some(format!("invalid: {}", code::NAMES[*c as usize])),
            Self::Missing => None,
        }
    }
}

/// Core's `Verdict`: the first Invalid, and whether something was missing.
#[derive(Default)]
struct Acc {
    invalid: Option<u8>,
    missing: bool,
}

impl Acc {
    fn note(&mut self, ok: bool, c: u8) {
        if !ok && self.invalid.is_none() {
            self.invalid = Some(c);
        }
    }
    fn res(&mut self, r: Result<(), Option<u8>>) {
        match r {
            Ok(()) => {}
            Err(Some(c)) => self.note(false, c),
            Err(None) => self.missing = true,
        }
    }
}

/// `Err(Some(code))` an Invalid, `Err(None)` a missing fact.
type Check = Result<(), Option<u8>>;

fn req(ok: bool, c: u8) -> Check {
    if ok { Ok(()) } else { Err(Some(c)) }
}

/// `EconomicLeafState::Balance(..).leaf_value()`.
pub fn balance_value(token: &D32, amount: u64) -> D32 {
    let state = [&CLASS_BALANCE.to_be_bytes()[..], &1u16.to_be_bytes(), token, &amount.to_be_bytes()].concat();
    h(TAG_LEAF_STATE, &[&state])
}

impl Op {
    fn leg_count(&self) -> usize {
        match &self.body {
            Body::Swap { hops, .. } => hops.len(),
            _ => 1,
        }
    }

    fn leg_of(&self, v: &D32) -> Option<&Leg> {
        self.legs.iter().find(|l| l.vault == *v)
    }

    fn core_of(&self, v: &D32) -> Option<&Core> {
        self.cores.iter().find(|c| c.vault == *v)
    }

    /// `relationship_bases`: by vault, the last relationship entry's (G, DevID, base).
    fn bases(&self) -> BTreeMap<D32, (D32, D32, D32)> {
        let mut out = BTreeMap::new();
        for e in &self.entries {
            if let Entry::Relationship { genesis, device, vault, base } = e {
                out.insert(*vault, (*genesis, *device, *base));
            }
        }
        out
    }
}

/// `vault_tokens_permitted(core)`.
fn tokens_permitted(core: &Core, ev: &Ev) -> Check {
    let state = state_of(ev, &core.vault)?;
    let _ = state;
    let toks = match ev.terms.get(&core.vault).ok_or(None)? {
        Terms::Market { token_a, token_b, .. } => vec![*token_a, *token_b],
        Terms::Escrow { token, .. } => vec![*token],
        Terms::PolicyDoesNotDecode { .. } => return Err(Some(code::POLICY_DOES_NOT_DECODE)),
        Terms::TermsDoNotDecode => return Err(Some(code::TERMS_DO_NOT_DECODE)),
    };
    for t in toks {
        match ev.tokens.get(&t).ok_or(None)? {
            0 => {}
            1 => return Err(Some(code::TOKEN_DOES_NOT_PARSE)),
            _ => return Err(Some(code::NOT_TRANSFERABLE)),
        }
    }
    Ok(())
}

fn state_of<'a>(ev: &'a Ev, v: &D32) -> Result<&'a State, Option<u8>> {
    match ev.states.get(v) {
        None => Err(None),
        Some(None) => Err(Some(code::NOT_ITS_CLASS)),
        Some(Some(s)) => Ok(s),
    }
}

/// `VaultTerms::resolve(..).and_then(market)`: the pair and the fee.
fn market_of(ev: &Ev, v: &D32) -> Result<(D32, D32), Option<u8>> {
    match ev.terms.get(v).ok_or(None)? {
        Terms::Market { token_a, token_b, .. } => Ok((*token_a, *token_b)),
        Terms::Escrow { .. } => Err(Some(code::NOT_A_MARKET)),
        Terms::PolicyDoesNotDecode { .. } => Err(Some(code::POLICY_DOES_NOT_DECODE)),
        Terms::TermsDoNotDecode => Err(Some(code::TERMS_DO_NOT_DECODE)),
    }
}

/// The vault side's fact, then the fold's.
fn vault_side(ev: &Ev, v: &D32) -> Check {
    match ev.vault_sides.get(v) {
        None => Err(None),
        Some(&(.., c)) => req(c == 0, c),
    }
}

fn fold_of(ev: &Ev, v: &D32) -> Check {
    match ev.folds.get(v) {
        None | Some(&code::FOLD_LEAF_MISSING) => Err(None),
        Some(&c) => req(c == 0, c),
    }
}

/// `trader_pre_balances`: each stated balance's pre value (none absent), keyed.
fn pre_balances(op: &Op, ev: &Ev) -> Result<BTreeMap<D32, Option<(D32, u64)>>, Option<u8>> {
    let stated: Vec<(D32, Option<D32>)> = op.entries.iter().filter_map(|e| Some((e.key()?, e.stated()?.0))).collect();
    let present = stated.iter().filter(|(_, v)| v.is_some()).count();
    req(op.named.len() == present, code::PB_SET)?;
    let mut acc = Acc::default();
    let mut held = BTreeMap::new();
    for a in &op.named {
        match ev.pre_balances.get(a) {
            None => acc.missing = true,
            Some(None) => acc.note(false, code::PB_DOES_NOT_DECODE),
            Some(Some(pb)) => {
                if pb.genesis != op.genesis || pb.device != op.device {
                    acc.note(false, code::PB_NOT_THIS_TRADER);
                    continue;
                }
                held.insert(balance_key(&op.genesis, &op.device, &pb.token), (pb.token, pb.amount));
            }
        }
    }
    if let Some(c) = acc.invalid {
        return Err(Some(c));
    }
    if acc.missing {
        return Err(None);
    }
    let mut out = BTreeMap::new();
    for (key, value) in stated {
        let pre = match (value, held.remove(&key)) {
            (None, None) => None,
            (Some(_), Some(b)) => Some(b),
            _ => return Err(Some(code::PB_SET)),
        };
        out.insert(key, pre);
    }
    Ok(out)
}

/// `check_trader_balances`.
fn trader_balances(op: &Op, pre: &BTreeMap<D32, Option<(D32, u64)>>, moves: &[(D32, u64, u64)], rels: usize) -> Check {
    req(op.entries.len() == moves.len() + rels, code::WRITE_SET)?;
    for (token, credit, debit) in moves {
        let key = balance_key(&op.genesis, &op.device, token);
        let entry = op.entries.iter().find(|e| e.key() == Some(key)).ok_or(Some(code::WRITE_SET))?;
        let held = pre.get(&key).ok_or(Some(code::WRITE_SET))?;
        let before = match held {
            Some((t, _)) if t != token => return Err(Some(code::LEAF_PRE)),
            Some((_, a)) => *a,
            None => 0,
        };
        let after = before.checked_add(*credit).and_then(|v| v.checked_sub(*debit)).ok_or(Some(code::CHECKED))?;
        let want_pre = held.map(|(t, a)| balance_value(&t, a));
        let want_post = (after != 0).then(|| balance_value(token, after));
        let (got_pre, got_post) = entry.stated().expect("a balance entry");
        req(got_pre == want_pre, code::LEAF_PRE)?;
        req(got_post == want_post, code::LEAF_POST)?;
    }
    Ok(())
}

/// The trader's relationship with one vault (the close's and release's arm; a swap's runs per hop).
fn relationship(op: &Op, acc: &mut Acc, v: &D32, core: Option<&Core>) {
    match op.bases().get(v) {
        None => acc.note(false, code::WRITE_SET),
        Some((g, d, base)) => {
            acc.note(*g == op.genesis && *d == op.device, code::CORE_IDENTITY);
            if let Some(c) = core {
                acc.note(c.genesis == op.genesis && c.device == op.device, code::CORE_IDENTITY);
                acc.note(c.base == *base, code::REL_BASE);
            }
        }
    }
}

fn realize(op: &Op, acc: &mut Acc) {
    match op.fold {
        None => acc.note(false, code::CORE_DOES_NOT_FOLD),
        Some(r) => acc.note(r == op.realize_root, code::REALIZE_ROOT),
    }
}

/// Core's conjunction, setups aside (`validate_each_setup` with every setup valid), in Core's order.
pub fn rule(op: &Op, ev: &Ev) -> Outcome {
    let mut acc = Acc::default();
    // Admissible: at most ROUTE_MAX_LEGS hops; a close's owner authority activated.
    let legs = op.leg_count();
    if legs > ROUTE_MAX_LEGS {
        acc.note(false, code::TOO_MANY_LEGS);
    } else if let Body::Close { activated, .. } = &op.body {
        acc.note(*activated, code::AUTHORITY);
    }
    acc.note(
        op.t_genesis == op.genesis && op.t_device == op.device && op.position.checked_add(1) == Some(op.t_position),
        code::CORE_IDENTITY,
    );
    acc.note(op.t_pre_root == op.void_root, code::VOID_ROOT);
    acc.note(op.member, code::PARENT_NOT_IN_CLOSURE);
    acc.res(core_references(op));
    for core in &op.cores {
        acc.res(tokens_permitted(core, ev));
    }
    match &op.body {
        Body::Swap { token_in, amount_in, token_out, exact_out, hops, .. } => {
            swap(op, ev, &mut acc, (token_in, *amount_in, token_out, *exact_out), hops)
        }
        Body::Close { leg, reserve_a, reserve_b, .. } => close(op, ev, &mut acc, &leg.vault, *reserve_a, *reserve_b),
        Body::Release { leg, cell, outcome, amount, .. } => release(op, ev, &mut acc, &leg.vault, cell, outcome, *amount),
    }
    match acc {
        Acc { invalid: Some(c), .. } => Outcome::Invalid(c),
        Acc { missing: true, .. } => Outcome::Missing,
        _ => Outcome::Valid,
    }
}

/// `check_settlement_core_references`.
fn core_references(op: &Op) -> Check {
    let r = code::CORE_REFERENCE;
    match &op.body {
        Body::Swap { hops, trader_ref, core_refs, .. } => {
            req(*trader_ref == op.t_digest, r)?;
            req(core_refs.len() == op.cores.len() && core_refs.len() == hops.len(), r)?;
            for (x, c) in core_refs.iter().zip(&op.cores) {
                req(*x == c.digest, r)?;
            }
            Ok(())
        }
        Body::Close { leg, trader_ref, core_ref, .. } | Body::Release { leg, trader_ref, core_ref, .. } => {
            req(*trader_ref == op.t_digest, r)?;
            let core = op.cores.first().ok_or(Some(r))?;
            req(op.cores.len() == 1 && *core_ref == core.digest, r)?;
            req(core.vault == leg.vault, r)?;
            let p = op.leg_of(&leg.vault).ok_or(Some(code::LEGS))?;
            req(leg.parent == p.parent && leg.setup == p.setup, r)?;
            req(core.pre_root == leg.parent, r)
        }
    }
}

fn swap(op: &Op, ev: &Ev, acc: &mut Acc, intent: (&D32, u64, &D32, u64), hops: &[Hop]) {
    let (tin, ain, tout, xout) = intent;
    acc.note(tin != tout, code::ROUTE_DOES_NOT_CHAIN);
    let split = hops.len() >= 2 && hops.iter().all(|h| h.token_in == *tin && h.token_out == *tout);
    if split {
        let sum = |f: fn(&Hop) -> u64| hops.iter().try_fold(0u64, |s, h| s.checked_add(f(h)));
        acc.res(match (sum(|h| h.amount_in), sum(|h| h.amount_out)) {
            (None, _) | (_, None) => Err(Some(code::CHECKED)),
            (Some(i), Some(o)) => req(i == ain && o == xout, code::SPLIT_DOES_NOT_SUM),
        });
    } else if let (Some(first), Some(last)) = (hops.first(), hops.last()) {
        acc.note(first.token_in == *tin && first.amount_in == ain, code::ROUTE_DOES_NOT_CHAIN);
        acc.note(last.token_out == *tout && last.amount_out == xout, code::ROUTE_DOES_NOT_CHAIN);
        for w in hops.windows(2) {
            acc.note(w[0].token_out == w[1].token_in && w[0].amount_out == w[1].amount_in, code::ROUTE_DOES_NOT_CHAIN);
        }
    } else {
        acc.note(false, code::ROUTE_DOES_NOT_CHAIN);
        return;
    }
    acc.note(op.legs.len() == hops.len(), code::LEGS);
    for hop in hops {
        acc.note(op.leg_of(&hop.leg.vault).is_some_and(|l| l.parent == hop.leg.parent && l.setup == hop.leg.setup), code::LEGS);
    }
    for hop in hops {
        let Some(core) = op.core_of(&hop.leg.vault) else {
            acc.note(false, code::LEGS);
            continue;
        };
        acc.note(core.genesis == op.genesis && core.device == op.device, code::CORE_IDENTITY);
        acc.note(core.pre_root == hop.leg.parent, code::LEGS);
        let state = match state_of(ev, &hop.leg.vault) {
            Ok(s) => Some(s),
            Err(e) => {
                acc.res(Err(e));
                None
            }
        };
        if let Some(s) = state {
            acc.note(s.status == STATUS_ACTIVE, code::NOT_ACTIVE);
            acc.note(s.storage_set == op.storage_set, code::SCOPE);
            match market_of(ev, &hop.leg.vault) {
                Ok(_) => acc.res(vault_side(ev, &hop.leg.vault)),
                Err(e) => acc.res(Err(e)),
            }
        }
        acc.res(fold_of(ev, &core.vault));
    }
    let bases = op.bases();
    acc.note(bases.len() == hops.len(), code::WRITE_SET);
    for hop in hops {
        let Some((g, d, base)) = bases.get(&hop.leg.vault) else {
            acc.note(false, code::WRITE_SET);
            continue;
        };
        acc.note(*g == op.genesis && *d == op.device, code::CORE_IDENTITY);
        acc.res(op.core_of(&hop.leg.vault).ok_or(Some(code::LEGS)).and_then(|c| req(c.base == *base, code::REL_BASE)));
    }
    acc.res(pre_balances(op, ev).and_then(|pre| trader_balances(op, &pre, &[(*tout, xout, 0), (*tin, 0, ain)], hops.len())));
    realize(op, acc);
}

fn close(op: &Op, ev: &Ev, acc: &mut Acc, v: &D32, ra: u64, rb: u64) {
    acc.note(op.legs.len() == 1 && op.legs[0].vault == *v, code::LEGS);
    let state = match state_of(ev, v) {
        Ok(s) => Some(s),
        Err(e) => {
            acc.res(Err(e));
            None
        }
    };
    if let Some(s) = state {
        acc.note(op.genesis == s.owner_genesis && op.device == s.owner_device, code::NOT_THE_OWNER);
        acc.note(vault_id(&s.owner_genesis, &s.owner_device, s.create_position) == *v, code::VAULT_ID);
        acc.note(s.storage_set == op.storage_set, code::SCOPE);
        acc.note(s.status == STATUS_ACTIVE, code::NOT_ACTIVE);
        acc.note(s.reserve_a == ra && s.reserve_b == rb, code::CLOSE_NOT_EXACT);
    }
    let core = op.cores.first();
    if let (Some(c), Some(_)) = (core, state) {
        acc.note(op.cores.len() == 1 && c.vault == *v, code::LEGS);
        acc.res(vault_side(ev, &c.vault));
    }
    if let Some(c) = core {
        acc.res(fold_of(ev, &c.vault));
    }
    if state.is_some() {
        match market_of(ev, v) {
            Ok((ta, tb)) => acc.res(pre_balances(op, ev).and_then(|pre| trader_balances(op, &pre, &[(ta, ra, 0), (tb, rb, 0)], 1))),
            Err(e) => acc.res(Err(e)),
        }
    }
    relationship(op, acc, v, core);
    realize(op, acc);
}

#[allow(clippy::too_many_arguments)]
fn release(op: &Op, ev: &Ev, acc: &mut Acc, v: &D32, cell: &D32, outcome: &[u8], amount: u64) {
    let _ = outcome;
    acc.note(op.legs.len() == 1 && op.legs[0].vault == *v, code::LEGS);
    let state = match state_of(ev, v) {
        Ok(s) => Some(s),
        Err(e) => {
            acc.res(Err(e));
            None
        }
    };
    if let Some(s) = state {
        acc.note(vault_id(&s.owner_genesis, &s.owner_device, s.create_position) == *v, code::VAULT_ID);
        acc.note(s.storage_set == op.storage_set, code::SCOPE);
        acc.note(s.status == STATUS_ACTIVE, code::NOT_ACTIVE);
        acc.note(amount > 0 && s.reserve_a == amount && s.reserve_b == 0, code::NOT_WHOLE);
    }
    if state.is_some() {
        match ev.terms.get(v) {
            None => acc.missing = true,
            Some(Terms::Market { .. }) => acc.note(false, code::NOT_ESCROW),
            Some(Terms::PolicyDoesNotDecode { .. }) => acc.note(false, code::POLICY_DOES_NOT_DECODE),
            Some(Terms::TermsDoNotDecode) => acc.note(false, code::TERMS_DO_NOT_DECODE),
            Some(Terms::Escrow { token, cell: bound, recipient }) => {
                acc.note(bound == cell, code::CELL);
                match recipient {
                    None => acc.note(false, code::NO_BRANCH),
                    Some((g, d)) => acc.note(*g == op.genesis && *d == op.device, code::NOT_RECIPIENT),
                }
                acc.res(pre_balances(op, ev).and_then(|pre| trader_balances(op, &pre, &[(*token, amount, 0)], 1)));
            }
        }
    }
    let core = op.cores.first();
    if let (Some(c), Some(_)) = (core, state) {
        acc.note(op.cores.len() == 1 && c.vault == *v, code::LEGS);
        acc.res(vault_side(ev, &c.vault));
    }
    if let Some(c) = core {
        acc.res(fold_of(ev, &c.vault));
    }
    relationship(op, acc, v, core);
    realize(op, acc);
}

// ── the vector's layouts ────────────────────────────────────────────────────────────────────────────────────────

struct R<'a> {
    b: &'a [u8],
    i: usize,
}

impl R<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Refused> {
        let s = self.b.get(self.i..self.i + n).ok_or("a field past the end")?;
        self.i += n;
        Ok(s)
    }
    fn d(&mut self) -> Result<D32, Refused> {
        Ok(self.take(32)?.try_into().expect("32"))
    }
    fn u64(&mut self) -> Result<u64, Refused> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn u32(&mut self) -> Result<usize, Refused> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize)
    }
    fn u16(&mut self) -> Result<u16, Refused> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }
    fn b(&mut self) -> Result<u8, Refused> {
        Ok(self.take(1)?[0])
    }
    fn leg(&mut self) -> Result<Leg, Refused> {
        Ok(Leg { vault: self.d()?, parent: self.d()?, setup: self.d()? })
    }
    fn end(&self) -> Result<(), Refused> {
        if self.i == self.b.len() { Ok(()) } else { Err("trailing bytes") }
    }
}

/// `{row}_in` (`reserve_vectors/tests/sofi_val_vectors.rs`), with the parent bit `member` (`{row}_member`).
pub fn op_of(b: &[u8], member: bool) -> Result<Op, Refused> {
    let mut r = R { b, i: 0 };
    let (genesis, device, position) = (r.d()?, r.d()?, r.u64()?);
    let (void_root, storage_set, realize_root) = (r.d()?, r.d()?, r.d()?);
    let legs = (0..r.u32()?).map(|_| r.leg()).collect::<Result<_, _>>()?;
    let body = match r.b()? {
        0 => {
            let (token_in, amount_in, token_out, exact_out) = (r.d()?, r.u64()?, r.d()?, r.u64()?);
            let hops = (0..r.u32()?)
                .map(|_| Ok(Hop { leg: r.leg()?, token_in: r.d()?, amount_in: r.u64()?, token_out: r.d()?, amount_out: r.u64()? }))
                .collect::<Result<_, Refused>>()?;
            let trader_ref = r.d()?;
            let core_refs = (0..r.u32()?).map(|_| r.d()).collect::<Result<_, _>>()?;
            Body::Swap { token_in, amount_in, token_out, exact_out, hops, trader_ref, core_refs }
        }
        1 => Body::Close {
            leg: r.leg()?,
            activated: r.b()? == 1,
            reserve_a: r.u64()?,
            reserve_b: r.u64()?,
            trader_ref: r.d()?,
            core_ref: r.d()?,
        },
        2 => {
            let (leg, cell) = (r.leg()?, r.d()?);
            let n = r.u32()?;
            let outcome = r.take(n)?.to_vec();
            Body::Release { leg, cell, outcome, amount: r.u64()?, trader_ref: r.d()?, core_ref: r.d()? }
        }
        _ => return Err("a branch"),
    };
    let (t_genesis, t_device, t_position, t_pre_root) = (r.d()?, r.d()?, r.u64()?, r.d()?);
    let entries = (0..r.u32()?)
        .map(|_| {
            Ok(match r.b()? {
                0 => Entry::Mutation { key: r.d()?, pre: r.d()?, post: r.d()? },
                1 => Entry::Read { key: r.d()?, value: r.d()? },
                2 => Entry::Relationship { genesis: r.d()?, device: r.d()?, vault: r.d()?, base: r.d()? },
                _ => return Err("an entry"),
            })
        })
        .collect::<Result<_, Refused>>()?;
    let t_digest = r.d()?;
    let fold = if r.b()? == 1 { Some(r.d()?) } else { None };
    let cores = (0..r.u32()?)
        .map(|_| Ok(Core { vault: r.d()?, pre_root: r.d()?, genesis: r.d()?, device: r.d()?, base: r.d()?, digest: r.d()? }))
        .collect::<Result<_, Refused>>()?;
    let named = (0..r.u32()?).map(|_| r.d()).collect::<Result<_, _>>()?;
    r.end()?;
    Ok(Op { genesis, device, position, void_root, storage_set, realize_root, legs, body, t_genesis, t_device, t_position, t_pre_root, entries, t_digest, fold, cores, named, member })
}

/// `{row}_ev`.
pub fn ev_of(b: &[u8]) -> Result<Ev, Refused> {
    let mut r = R { b, i: 0 };
    let mut ev = Ev::default();
    for _ in 0..r.u32()? {
        let v = r.d()?;
        let s = match r.b()? {
            0 => Some(State {
                owner_genesis: r.d()?,
                owner_device: r.d()?,
                create_position: r.u64()?,
                slots: [r.d()?, r.d()?, r.d()?],
                storage_set: r.d()?,
                generation: r.u64()?,
                reserve_a: r.u64()?,
                reserve_b: r.u64()?,
                status: r.u16()?,
            }),
            _ => None,
        };
        ev.states.insert(v, s);
    }
    for _ in 0..r.u32()? {
        let v = r.d()?;
        let t = match r.b()? {
            0 => Terms::Market { token_a: r.d()?, token_b: r.d()?, fee_bps: r.u32()? as u32 },
            1 => {
                let (token, cell, found, g, d) = (r.d()?, r.d()?, r.b()?, r.d()?, r.d()?);
                Terms::Escrow { token, cell, recipient: (found == 1).then_some((g, d)) }
            }
            2 => Terms::PolicyDoesNotDecode { class: r.u16()? },
            _ => Terms::TermsDoNotDecode,
        };
        ev.terms.insert(v, t);
    }
    for _ in 0..r.u32()? {
        let c = r.d()?;
        ev.tokens.insert(c, r.b()?);
    }
    for _ in 0..r.u32()? {
        let a = r.d()?;
        let pb = match r.b()? {
            0 => Some(PreBalance { genesis: r.d()?, device: r.d()?, token: r.d()?, amount: r.u64()? }),
            _ => None,
        };
        ev.pre_balances.insert(a, pb);
    }
    for _ in 0..r.u32()? {
        let v = r.d()?;
        let side = (r.u64()?, r.u64()?, r.u64()?, r.u16()?, r.b()?);
        ev.vault_sides.insert(v, side);
    }
    for _ in 0..r.u32()? {
        let v = r.d()?;
        ev.folds.insert(v, r.b()?);
    }
    r.end()?;
    Ok(ev)
}

// ── the fingerprints' elements ──────────────────────────────────────────────────────────────────────────────────

/// `x0 + al x1 + .. + al^(n-1) x(n-1)`.
pub fn horner(al: F128, c: &[F128]) -> F128 {
    c.iter().rev().fold(F128::new(0, 0), |acc, &x| acc * al + x)
}

fn int(v: u64) -> F128 {
    F128::new(v, 0)
}

fn d2(out: &mut Vec<F128>, d: &D32) {
    out.extend(cells(d));
}

/// The product of (z + element) over `elements`.
pub fn fingerprint(z: F128, elements: &[F128]) -> F128 {
    elements.iter().fold(F128::new(1, 0), |acc, &e| acc * (z + e))
}

/// The outcome's first 64 bytes as four cells, zero-padded, and g^(its length).
fn outcome_cells(o: &[u8]) -> Vec<F128> {
    let mut b = [0u8; 64];
    let n = o.len().min(64);
    b[..n].copy_from_slice(&o[..n]);
    let mut out: Vec<F128> = b.chunks(16).map(crate::program::cell).collect();
    out.push(gp(o.len() as u64));
    out
}

impl Op {
    /// The operation's elements, each `horner(al, [tag, ..cells])`, tags 1..9: P's head (G, DevID, position, void
    /// root, storage set, realize root, g^|legs|), each leg (g^j, vault, parent, setup), B's head (by branch), each
    /// hop (g^i, vault, parent, setup, token in, amount in, token out, amount out), each of a swap's core references
    /// (g^i, the reference), T°'s head (G, DevID, position, pre-root, c_T, folds, the fold, g^|entries|,
    /// g^|cores|, g^|named|), each entry (g^k, g^kind, four values), each core (g^j, vault, pre-root, G, DevID,
    /// base, c_V), each named pre-balance (g^j, its address); then tag 11, the parent bit (whether `𝒞_E^pre` carries
    /// P's parent reference). Integers are their cells (`F128::new(v, 0)`).
    pub fn elements(&self, al: F128) -> Vec<F128> {
        let mut out = vec![];
        let mut e = |c: Vec<F128>| out.push(horner(al, &c));
        let mut c = vec![int(1)];
        for d in [&self.genesis, &self.device] {
            d2(&mut c, d);
        }
        c.push(int(self.position));
        for d in [&self.void_root, &self.storage_set, &self.realize_root] {
            d2(&mut c, d);
        }
        c.push(gp(self.legs.len() as u64));
        e(c);
        for (j, l) in self.legs.iter().enumerate() {
            let mut c = vec![int(2), gp(j as u64)];
            for d in [&l.vault, &l.parent, &l.setup] {
                d2(&mut c, d);
            }
            e(c);
        }
        let mut c = vec![int(3)];
        match &self.body {
            Body::Swap { token_in, amount_in, token_out, exact_out, hops, trader_ref, core_refs } => {
                c.push(gp(0));
                d2(&mut c, token_in);
                c.push(int(*amount_in));
                d2(&mut c, token_out);
                c.push(int(*exact_out));
                c.push(gp(hops.len() as u64));
                d2(&mut c, trader_ref);
                c.push(gp(core_refs.len() as u64));
                e(c);
                for (i, hp) in hops.iter().enumerate() {
                    let mut c = vec![int(4), gp(i as u64)];
                    for d in [&hp.leg.vault, &hp.leg.parent, &hp.leg.setup, &hp.token_in] {
                        d2(&mut c, d);
                    }
                    c.push(int(hp.amount_in));
                    d2(&mut c, &hp.token_out);
                    c.push(int(hp.amount_out));
                    e(c);
                }
                for (i, r) in core_refs.iter().enumerate() {
                    let mut c = vec![int(5), gp(i as u64)];
                    d2(&mut c, r);
                    e(c);
                }
            }
            Body::Close { leg, activated, reserve_a, reserve_b, trader_ref, core_ref } => {
                c.push(gp(1));
                for d in [&leg.vault, &leg.parent, &leg.setup] {
                    d2(&mut c, d);
                }
                c.push(int(u64::from(*activated)));
                c.push(int(*reserve_a));
                c.push(int(*reserve_b));
                d2(&mut c, trader_ref);
                d2(&mut c, core_ref);
                e(c);
            }
            Body::Release { leg, cell, outcome, amount, trader_ref, core_ref } => {
                c.push(gp(2));
                for d in [&leg.vault, &leg.parent, &leg.setup, cell] {
                    d2(&mut c, d);
                }
                c.extend(outcome_cells(outcome));
                c.push(int(*amount));
                d2(&mut c, trader_ref);
                d2(&mut c, core_ref);
                e(c);
            }
        }
        let mut c = vec![int(6)];
        d2(&mut c, &self.t_genesis);
        d2(&mut c, &self.t_device);
        c.push(int(self.t_position));
        d2(&mut c, &self.t_pre_root);
        d2(&mut c, &self.t_digest);
        c.push(int(u64::from(self.fold.is_some())));
        d2(&mut c, &self.fold.unwrap_or([0; 32]));
        c.push(gp(self.entries.len() as u64));
        c.push(gp(self.cores.len() as u64));
        c.push(gp(self.named.len() as u64));
        e(c);
        for (k, en) in self.entries.iter().enumerate() {
            let (kind, vals) = match en {
                Entry::Mutation { key, pre, post } => (0, [*key, *pre, *post, [0; 32]]),
                Entry::Read { key, value } => (1, [*key, *value, [0; 32], [0; 32]]),
                Entry::Relationship { genesis, device, vault, base } => (2, [*genesis, *device, *vault, *base]),
            };
            let mut c = vec![int(7), gp(k as u64), gp(kind)];
            for d in &vals {
                d2(&mut c, d);
            }
            e(c);
        }
        for (j, co) in self.cores.iter().enumerate() {
            let mut c = vec![int(8), gp(j as u64)];
            for d in [&co.vault, &co.pre_root, &co.genesis, &co.device, &co.base, &co.digest] {
                d2(&mut c, d);
            }
            e(c);
        }
        for (j, a) in self.named.iter().enumerate() {
            let mut c = vec![int(9), gp(j as u64)];
            d2(&mut c, a);
            e(c);
        }
        e(vec![int(11), int(u64::from(self.member))]);
        out
    }
}

impl Ev {
    /// The evidence's elements, tags 16..21, one for each fact held: a vault's state (vault, 0 and its fields, or
    /// 1 for a leaf of another class), its terms (vault, g^kind, two values, a cell, whether found, recipient G
    /// and DevID), a token policy verdict (vault, commit, g^code: one for each token of each vault's terms), a
    /// pre-balance (address, 0 and its fields or 1), a vault side (vault, g^code), a fold (vault, g^code). The
    /// tokens' elements are those of the vaults' terms in `vaults`' order.
    pub fn elements(&self, al: F128, vaults: &[D32]) -> Vec<F128> {
        let mut out = vec![];
        let mut e = |c: Vec<F128>| out.push(horner(al, &c));
        for v in vaults {
            if let Some(s) = self.states.get(v) {
                let mut c = vec![int(16)];
                d2(&mut c, v);
                match s {
                    Some(s) => {
                        c.push(int(0));
                        d2(&mut c, &s.owner_genesis);
                        d2(&mut c, &s.owner_device);
                        c.push(int(s.create_position));
                        for d in s.slots.iter().chain([&s.storage_set]) {
                            d2(&mut c, d);
                        }
                        c.extend([int(s.generation), int(s.reserve_a), int(s.reserve_b), int(u64::from(s.status))]);
                    }
                    None => c.push(int(1)),
                }
                e(c);
            }
            if let Some(t) = self.terms.get(v) {
                let (kind, a, b, x, found, rg, rd) = match t {
                    Terms::Market { token_a, token_b, fee_bps } => (0, *token_a, *token_b, u64::from(*fee_bps), 0, [0; 32], [0; 32]),
                    Terms::Escrow { token, cell, recipient } => {
                        let (g, d) = recipient.unwrap_or(([0; 32], [0; 32]));
                        (1, *token, *cell, 0, u64::from(recipient.is_some()), g, d)
                    }
                    Terms::PolicyDoesNotDecode { class } => (2, [0; 32], [0; 32], u64::from(*class), 0, [0; 32], [0; 32]),
                    Terms::TermsDoNotDecode => (3, [0; 32], [0; 32], 0, 0, [0; 32], [0; 32]),
                };
                let mut c = vec![int(17)];
                d2(&mut c, v);
                c.push(gp(kind));
                d2(&mut c, &a);
                d2(&mut c, &b);
                c.extend([int(x), int(found)]);
                d2(&mut c, &rg);
                d2(&mut c, &rd);
                e(c);
                let toks = match kind {
                    0 => vec![a, b],
                    1 => vec![a],
                    _ => vec![],
                };
                for tk in toks {
                    if let Some(code) = self.tokens.get(&tk) {
                        let mut c = vec![int(18)];
                        d2(&mut c, v);
                        d2(&mut c, &tk);
                        c.push(gp(u64::from(*code)));
                        e(c);
                    }
                }
            }
            if let Some(&(.., code)) = self.vault_sides.get(v) {
                let mut c = vec![int(20)];
                d2(&mut c, v);
                c.push(gp(u64::from(code)));
                e(c);
            }
            if let Some(code) = self.folds.get(v) {
                let mut c = vec![int(21)];
                d2(&mut c, v);
                c.push(gp(u64::from(*code)));
                e(c);
            }
        }
        for (a, pb) in &self.pre_balances {
            let mut c = vec![int(19)];
            d2(&mut c, a);
            match pb {
                Some(pb) => {
                    c.push(int(0));
                    for d in [&pb.genesis, &pb.device, &pb.token] {
                        d2(&mut c, d);
                    }
                    c.push(int(pb.amount));
                }
                None => c.push(int(1)),
            }
            e(c);
        }
        out
    }
}

// ── the program (`guests/sofi_val.py`, mark 30) ─────────────────────────────────────────────────────────────────

pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::stream_cells;
use crate::successor_stream::Hash;

pub const SOURCE: &str = include_str!("../../../guests/sofi_val.py");

const CONSTANTS: &str = "# ======================================================================== sofi val: constants";
const FUNCTIONS: &str = "# ======================================================================== sofi val: functions";

/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-val/v1";
/// The digest the one segment states it starts from.
pub const TAG_START: &[u8] = b"DSM/economic-proof/sofi-val/start/v1";
/// The economic kind's mark.
pub const MARK: u64 = 30;

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| crate::program::literal(*c)).collect::<Vec<_>>().join(", "))
}

fn leaf_value_stream() -> Hash {
    let mut s = Hash::tagged(TAG_LEAF_STATE);
    s.absorb(&[&CLASS_BALANCE.to_be_bytes()[..], &1u16.to_be_bytes()].concat());
    s
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), crate::program::literal(a)), (format!("{name}1_PLACEHOLDER"), crate::program::literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("VA_START", &h(TAG_START, &[])));
    out.extend(pair("VA_KFACT", &h(TAG_FACT, &[])));
    out.insert("VA_BK0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(crate::econ::TAG_BALANCE_KEY))));
    out.insert("VA_LV0_PLACEHOLDER".into(), cell_list(&stream_cells(&leaf_value_stream())));
    out.insert("VA_VI0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(crate::reference::TAG_VAULT_ID))));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the policy-object program's
/// source with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::sofi_object_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> isa::Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi validation program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// What the program states: F's identity's cells (z, al), the outcome (Valid or Invalid), FP_op and FP_ev.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub z: F128,
    pub al: F128,
    pub outcome: Outcome,
    pub fp_op: F128,
    pub fp_ev: F128,
    /// A release's outcome, `horner(al, [its first 64 bytes as four cells, g^len])` (zero for a swap or a close): the
    /// conditional carry's ladder holds it to the escrow terms' query, or the duel's label, of the release's vault.
    pub outcome_element: F128,
    /// B's branch: 0 a swap, 1 a close, 2 a release.
    pub branch: u8,
}

/// `horner(al, [o0, o1, o2, o3, g^len])` of a release's outcome (its first 64 bytes, zero-padded, and g^its length);
/// zero for another branch.
pub fn outcome_element(op: &Op, al: F128) -> F128 {
    match &op.body {
        Body::Release { outcome, .. } => horner(al, &outcome_cells(outcome)),
        _ => F128::new(0, 0),
    }
}

/// B's branch number.
pub fn branch(op: &Op) -> u8 {
    match &op.body {
        Body::Swap { .. } => 0,
        Body::Close { .. } => 1,
        Body::Release { .. } => 2,
    }
}

impl Resolved {
    /// F_val's 10 cells: the key, z, al, valid (1) or not (0), the reason (Core's discriminant, 0 when valid), FP_op,
    /// FP_ev, the release's outcome element ([`outcome_element`]), g^branch.
    pub fn fact_cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        let (valid, reason) = match self.outcome {
            Outcome::Invalid(r) => (0, u64::from(r)),
            _ => (1, 0),
        };
        c.extend([self.z, self.al, int(valid), int(reason), self.fp_op, self.fp_ev, self.outcome_element, gp(u64::from(self.branch))]);
        c
    }

    /// F_val: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }
}

/// The digest the one segment starts from.
pub fn start() -> D32 {
    h(TAG_START, &[])
}

/// The segment's statement cells: 30, 0, the start digest, the fact, first, last.
pub fn statement(fact: &D32) -> [F128; 8] {
    let ([i0, i1], [o0, o1]) = (cells(&h(TAG_START, &[])), cells(fact));
    [int(MARK), int(0), i0, i1, o0, o1, int(1), int(1)]
}

/// The vault records in the program's order (every vault any fact names, ascending), each the program's 41 cells.
pub fn records(ev: &Ev) -> Vec<(D32, [F128; 41])> {
    let mut vaults: Vec<D32> = ev.states.keys().chain(ev.terms.keys()).chain(ev.vault_sides.keys()).chain(ev.folds.keys()).copied().collect();
    vaults.sort();
    vaults.dedup();
    let z = int(0);
    vaults
        .into_iter()
        .map(|v| {
            let mut r = [z; 41];
            r[..2].copy_from_slice(&cells(&v));
            match ev.states.get(&v) {
                Some(Some(s)) => {
                    r[20] = int(1);
                    r[3..5].copy_from_slice(&cells(&s.owner_genesis));
                    r[5..7].copy_from_slice(&cells(&s.owner_device));
                    r[7] = int(s.create_position);
                    for (k, sl) in s.slots.iter().enumerate() {
                        r[8 + 2 * k..10 + 2 * k].copy_from_slice(&cells(sl));
                    }
                    r[14..16].copy_from_slice(&cells(&s.storage_set));
                    r[16] = int(s.generation);
                    r[17] = int(s.reserve_a);
                    r[18] = int(s.reserve_b);
                    r[19] = int(u64::from(s.status));
                }
                Some(None) => {
                    r[20] = int(1);
                    r[2] = int(1);
                }
                None => {}
            }
            r[21] = gp(0);
            r[34] = gp(0);
            r[36] = gp(0);
            r[38] = gp(0);
            r[40] = gp(0);
            if let Some(t) = ev.terms.get(&v) {
                let (kind, a, b, x, found, rg, rd) = match t {
                    Terms::Market { token_a, token_b, fee_bps } => (0, *token_a, *token_b, u64::from(*fee_bps), false, [0; 32], [0; 32]),
                    Terms::Escrow { token, cell, recipient } => {
                        let (g, d) = recipient.unwrap_or(([0; 32], [0; 32]));
                        (1, *token, *cell, 0, recipient.is_some(), g, d)
                    }
                    Terms::PolicyDoesNotDecode { class } => (2, [0; 32], [0; 32], u64::from(*class), false, [0; 32], [0; 32]),
                    Terms::TermsDoNotDecode => (3, [0; 32], [0; 32], 0, false, [0; 32], [0; 32]),
                };
                r[32] = int(1);
                r[21] = gp(kind);
                r[22..24].copy_from_slice(&cells(&a));
                r[24..26].copy_from_slice(&cells(&b));
                r[26] = int(x);
                r[27] = int(u64::from(found));
                r[28..30].copy_from_slice(&cells(&rg));
                r[30..32].copy_from_slice(&cells(&rd));
                let toks: Vec<D32> = match kind {
                    0 => vec![a, b],
                    1 => vec![a],
                    _ => vec![],
                };
                for (i, tk) in toks.iter().enumerate() {
                    if let Some(code) = ev.tokens.get(tk) {
                        r[33 + 2 * i] = int(1);
                        r[34 + 2 * i] = gp(u64::from(*code));
                    }
                }
            }
            if let Some(&(.., code)) = ev.vault_sides.get(&v) {
                r[37] = int(1);
                r[38] = gp(u64::from(code));
            }
            if let Some(code) = ev.folds.get(&v) {
                r[39] = int(1);
                r[40] = gp(u64::from(*code));
            }
            (v, r)
        })
        .collect()
}

/// The pre-balance records, ascending by address, each the program's 10 cells.
pub fn pre_balance_records(ev: &Ev) -> Vec<(D32, [F128; 10])> {
    ev.pre_balances
        .iter()
        .map(|(a, pb)| {
            let mut r = [int(0); 10];
            r[..2].copy_from_slice(&cells(a));
            match pb {
                Some(pb) => {
                    r[3..5].copy_from_slice(&cells(&pb.genesis));
                    r[5..7].copy_from_slice(&cells(&pb.device));
                    r[7..9].copy_from_slice(&cells(&pb.token));
                    r[9] = int(pb.amount);
                }
                None => r[2] = int(1),
            }
            (*a, r)
        })
        .collect()
}

/// A forged hint, for the refusal tests: the k-th comparison's bit flipped (a which-cell bit is not one: either
/// differing cell is a true witness), or the k-th lookup's index moved.
#[derive(Clone, Copy, Debug)]
pub enum Forge {
    Bit(usize),
    Index(usize),
}

/// The hints' bit and index streams as the program pops them.
#[derive(Default)]
struct W {
    b: Vec<Vec<F128>>,
    j: Vec<Vec<F128>>,
    forge: Option<Forge>,
    /// The comparisons' bits so far.
    nv: usize,
}

/// Core's Verdict as the program keeps it.
#[derive(Clone, Copy, Default)]
struct V {
    s: bool,
    a: u8,
    m: bool,
}

impl V {
    fn note(&mut self, ok: bool, c: u8) {
        if !ok && !self.s {
            self.s = true;
            self.a = c;
        }
    }
    fn miss(&mut self, x: bool) {
        self.m |= x;
    }
    /// A `?` chain's result.
    fn res(&mut self, r: Check) {
        match r {
            Ok(()) => {}
            Err(Some(c)) => self.note(false, c),
            Err(None) => self.m = true,
        }
    }
}

/// A `?` chain as the program runs it.
#[derive(Clone, Copy)]
struct Q(Check);

impl Q {
    fn new() -> Self {
        Q(Ok(()))
    }
    fn done(&self) -> bool {
        self.0.is_err()
    }
    fn si(&mut self, ok: bool, c: u8) {
        if !self.done() && !ok {
            self.0 = Err(Some(c));
        }
    }
    fn sm(&mut self, miss: bool) {
        if !self.done() && miss {
            self.0 = Err(None);
        }
    }
}

fn glog(x: F128) -> u64 {
    (0..4096).find(|&k| gp(k) == x).unwrap_or(0)
}

fn dd(c: &[F128]) -> D32 {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&cell_bytes(&c[0]));
    out[16..].copy_from_slice(&cell_bytes(&c[1]));
    out
}

impl W {
    /// A comparison's bit.
    fn bit(&mut self, x: bool) {
        let mut v = x;
        if matches!(self.forge, Some(Forge::Bit(k)) if k == self.nv) {
            v = !v;
        }
        self.nv += 1;
        self.b.push(vec![int(u64::from(v))]);
    }
    fn eq1(&mut self, a: F128, b: F128) -> bool {
        let e = a == b;
        self.bit(e);
        e
    }
    /// Which cell differs.
    fn ne2(&mut self, a: &[F128], b: &[F128]) {
        self.b.push(vec![int(u64::from(a[0] == b[0]))]);
    }
    fn eq2(&mut self, a: &[F128], b: &[F128]) -> bool {
        let e = a[..2] == b[..2];
        self.bit(e);
        if !e {
            self.ne2(a, b);
        }
        e
    }
    fn idx(&mut self, j: usize) {
        let mut v = j as u64;
        if matches!(self.forge, Some(Forge::Index(k)) if k == self.j.len()) {
            v = if v == 0 { 1 } else { 0 };
        }
        self.j.push(vec![gp(v)]);
    }
    /// `va_find`: the row whose first two cells are `k`, or none (each differs).
    fn find<const N: usize>(&mut self, rows: &[[F128; N]], k: &[F128]) -> Option<usize> {
        match rows.iter().position(|r| r[..2] == k[..2]) {
            Some(j) => {
                self.idx(j);
                Some(j)
            }
            None => {
                self.idx(rows.len());
                for r in rows {
                    self.ne2(&r[..2], k);
                }
                None
            }
        }
    }
    fn get<const N: usize>(&mut self, rows: &[[F128; N]], k: &[F128]) -> usize {
        let j = rows.iter().position(|r| r[..2] == k[..2]).expect("a row the program reads");
        self.idx(j);
        j
    }
    /// `va_norel` from entry `st` on.
    fn norel(&mut self, en: &[[F128; 9]], st: usize, v: &[F128]) {
        for e in &en[st..] {
            if e[0] == gp(2) {
                self.ne2(&e[5..7], v);
            }
        }
    }
    /// `va_lastrel`.
    fn lastrel(&mut self, en: &[[F128; 9]], v: &[F128]) -> Option<usize> {
        match en.iter().rposition(|e| e[0] == gp(2) && e[5..7] == v[..2]) {
            Some(j) => {
                self.idx(j);
                self.norel(en, j + 1, v);
                Some(j)
            }
            None => {
                self.idx(en.len());
                self.norel(en, 0, v);
                None
            }
        }
    }
    /// `va_ekey`.
    fn ekey(&mut self, en: &[[F128; 9]], k: &[F128]) -> Option<usize> {
        match en.iter().position(|e| e[0] != gp(2) && e[1..3] == k[..2]) {
            Some(j) => {
                self.idx(j);
                Some(j)
            }
            None => {
                self.idx(en.len());
                for e in en {
                    if e[0] != gp(2) {
                        self.ne2(&e[1..3], k);
                    }
                }
                None
            }
        }
    }
    /// `va_relcount`.
    fn relcount(&mut self, en: &[[F128; 9]]) -> u64 {
        let mut n = 0;
        for (k, e) in en.iter().enumerate() {
            if e[0] == gp(2) {
                let mut last = true;
                for l in &en[k + 1..] {
                    if l[0] == gp(2) && self.eq2(&l[5..7], &e[5..7]) {
                        last = false;
                    }
                }
                n += u64::from(last);
            }
        }
        n
    }
    /// `va_side`: (bad, code, missing).
    fn side(&mut self, r: &[F128; 41]) -> (bool, u8, bool) {
        let ok = self.eq1(r[38], gp(0));
        let w = r[37] == int(1);
        (w && !ok, glog(r[38]) as u8, !w)
    }
    /// `va_fold`.
    fn fold(&mut self, r: &[F128; 41]) -> (bool, u8, bool) {
        let lm = self.eq1(r[40], gp(255));
        let ok = self.eq1(r[40], gp(0));
        let miss = !(r[39] == int(1) && !lm);
        (!miss && !ok, glog(r[40]) as u8, miss)
    }
}

/// `va_market` (no hints).
fn market(r: &[F128; 41]) -> (bool, u8, bool) {
    let th = r[32] == int(1);
    let k = glog(r[21]);
    let c = [0, code::NOT_A_MARKET, code::POLICY_DOES_NOT_DECODE, code::TERMS_DO_NOT_DECODE][k as usize & 3];
    (th && k != 0, c, !th)
}

/// `va_tokens` (no hints).
fn tokens(r: &[F128; 41]) -> Check {
    let mut q = Q::new();
    let one = int(1);
    q.sm(r[20] != one);
    q.si(r[2] != one, code::NOT_ITS_CLASS);
    q.sm(r[32] != one);
    let k = glog(r[21]);
    q.si(k != 2, code::POLICY_DOES_NOT_DECODE);
    q.si(k != 3, code::TERMS_DO_NOT_DECODE);
    let me = k <= 1;
    for (i, on) in [(0, me), (1, k == 0)] {
        let has = r[33 + 2 * i] == one;
        let c = glog(r[34 + 2 * i]);
        q.sm(on && !has);
        q.si(!(on && has && c == 1), code::TOKEN_DOES_NOT_PARSE);
        q.si(!(on && has && c == 2), code::NOT_TRANSFERABLE);
    }
    q.0
}

/// The operation's rows as the program holds them.
struct Rows {
    hd: [F128; 12],
    bd: [F128; 20],
    tt: [F128; 15],
    legs: Vec<[F128; 6]>,
    hops: Vec<[F128; 12]>,
    crefs: Vec<[F128; 2]>,
    entries: Vec<[F128; 9]>,
    cores: Vec<[F128; 12]>,
    named: Vec<[F128; 2]>,
    recs: Vec<[F128; 41]>,
    pbs: Vec<[F128; 10]>,
    /// The parent bit (`va_m`).
    member: bool,
}

fn put(dst: &mut [F128], at: usize, d: &D32) {
    dst[at..at + 2].copy_from_slice(&cells(d));
}

fn rows_of(op: &Op, ev: &Ev) -> Rows {
    let z = int(0);
    let mut hd = [z; 12];
    put(&mut hd, 0, &op.genesis);
    put(&mut hd, 2, &op.device);
    hd[4] = int(op.position);
    put(&mut hd, 5, &op.void_root);
    put(&mut hd, 7, &op.storage_set);
    put(&mut hd, 9, &op.realize_root);
    hd[11] = gp(op.legs.len() as u64);
    let leg = |l: &Leg| {
        let mut r = [z; 6];
        put(&mut r, 0, &l.vault);
        put(&mut r, 2, &l.parent);
        put(&mut r, 4, &l.setup);
        r
    };
    let mut bd = [z; 20];
    let (mut hops, mut crefs) = (vec![], vec![]);
    match &op.body {
        Body::Swap { token_in, amount_in, token_out, exact_out, hops: hs, trader_ref, core_refs } => {
            bd[0] = gp(0);
            put(&mut bd, 1, token_in);
            bd[3] = int(*amount_in);
            put(&mut bd, 4, token_out);
            bd[6] = int(*exact_out);
            bd[7] = gp(hs.len() as u64);
            put(&mut bd, 8, trader_ref);
            bd[10] = gp(core_refs.len() as u64);
            for hp in hs {
                let mut r = [z; 12];
                r[..6].copy_from_slice(&leg(&hp.leg));
                put(&mut r, 6, &hp.token_in);
                r[8] = int(hp.amount_in);
                put(&mut r, 9, &hp.token_out);
                r[11] = int(hp.amount_out);
                hops.push(r);
            }
            crefs = core_refs.iter().map(cells).collect();
        }
        Body::Close { leg: l, activated, reserve_a, reserve_b, trader_ref, core_ref } => {
            bd[0] = gp(1);
            bd[1..7].copy_from_slice(&leg(l));
            bd[7] = int(u64::from(*activated));
            bd[8] = int(*reserve_a);
            bd[9] = int(*reserve_b);
            put(&mut bd, 10, trader_ref);
            put(&mut bd, 12, core_ref);
        }
        Body::Release { leg: l, cell, outcome, amount, trader_ref, core_ref } => {
            bd[0] = gp(2);
            bd[1..7].copy_from_slice(&leg(l));
            put(&mut bd, 7, cell);
            bd[9..14].copy_from_slice(&outcome_cells(outcome));
            bd[14] = int(*amount);
            put(&mut bd, 15, trader_ref);
            put(&mut bd, 17, core_ref);
        }
    }
    let mut tt = [z; 15];
    put(&mut tt, 0, &op.t_genesis);
    put(&mut tt, 2, &op.t_device);
    tt[4] = int(op.t_position);
    put(&mut tt, 5, &op.t_pre_root);
    put(&mut tt, 7, &op.t_digest);
    tt[9] = int(u64::from(op.fold.is_some()));
    put(&mut tt, 10, &op.fold.unwrap_or([0; 32]));
    tt[12] = gp(op.entries.len() as u64);
    tt[13] = gp(op.cores.len() as u64);
    tt[14] = gp(op.named.len() as u64);
    let entries = op
        .entries
        .iter()
        .map(|e| {
            let (kind, vals) = match e {
                Entry::Mutation { key, pre, post } => (0, [*key, *pre, *post, [0; 32]]),
                Entry::Read { key, value } => (1, [*key, *value, [0; 32], [0; 32]]),
                Entry::Relationship { genesis, device, vault, base } => (2, [*genesis, *device, *vault, *base]),
            };
            let mut r = [z; 9];
            r[0] = gp(kind);
            for (k, v) in vals.iter().enumerate() {
                put(&mut r, 1 + 2 * k, v);
            }
            r
        })
        .collect();
    let cores = op
        .cores
        .iter()
        .map(|c| {
            let mut r = [z; 12];
            for (k, v) in [&c.vault, &c.pre_root, &c.genesis, &c.device, &c.base, &c.digest].into_iter().enumerate() {
                put(&mut r, 2 * k, v);
            }
            r
        })
        .collect();
    Rows {
        hd,
        bd,
        tt,
        legs: op.legs.iter().map(leg).collect(),
        hops,
        crefs,
        entries,
        cores,
        named: op.named.iter().map(cells).collect(),
        recs: records(ev).into_iter().map(|(_, r)| r).collect(),
        pbs: pre_balance_records(ev).into_iter().map(|(_, r)| r).collect(),
        member: op.member,
    }
}

fn zero_rec() -> [F128; 41] {
    [int(0); 41]
}

/// The program's walk over the rows: its hints, in order, and the outcome it reaches.
struct Walk<'a> {
    w: W,
    r: &'a Rows,
}

impl Walk<'_> {
    fn rec(&mut self, v: &[F128]) -> [F128; 41] {
        let r = self.r;
        self.w.find(&r.recs, v).map_or_else(zero_rec, |j| r.recs[j])
    }

    fn g(&self) -> (D32, D32) {
        (dd(&self.r.hd[0..2]), dd(&self.r.hd[2..4]))
    }

    /// `va_named`: (invalid code, missing), and each named's (key, token, amount) when it decodes and is the trader's.
    fn named(&mut self) -> (Option<u8>, bool, Vec<Option<(D32, D32, u64)>>) {
        let (g, d) = self.g();
        let mut acc = V::default();
        let mut out = vec![];
        for a in self.r.named.clone() {
            let found = self.w.find(&self.r.pbs, &a);
            let rec = found.map(|j| self.r.pbs[j]);
            let decodes = rec.is_some_and(|r| r[2] == int(0));
            let mut this = false;
            if decodes {
                let r = rec.expect("held");
                let x = self.w.eq2(&r[3..5], &self.r.hd[0..2]);
                let y = self.w.eq2(&r[5..7], &self.r.hd[2..4]);
                this = x && y;
            }
            if this {
                let r = rec.expect("held");
                let t = dd(&r[7..9]);
                out.push(Some((balance_key(&g, &d, &t), t, r[9].c0)));
            } else {
                out.push(None);
            }
            acc.note(!(found.is_some() && !decodes), code::PB_DOES_NOT_DECODE);
            acc.note(!(decodes && !this), code::PB_NOT_THIS_TRADER);
            acc.miss(found.is_none());
        }
        (acc.s.then_some(acc.a), acc.m, out)
    }

    /// `va_balances`.
    fn balances(&mut self, moves: &[(D32, u64, u64)], want: u64) -> Check {
        let en = self.r.entries.clone();
        let mut pr = vec![];
        for e in &en {
            pr.push(e[0] != gp(2) && !self.w.eq2(&e[3..5], &[int(0), int(0)]));
        }
        let present = pr.iter().filter(|p| **p).count() as u64;
        let mut q = Q::new();
        q.si(self.w.eq1(gp(present), gp(self.r.named.len() as u64)), code::PB_SET);
        if q.done() {
            return q.0;
        }
        let (inv, miss, nk) = self.named();
        q.si(inv.is_none(), inv.unwrap_or(0));
        q.sm(miss);
        if q.done() {
            return q.0;
        }
        let keys: Vec<[F128; 2]> = nk.iter().map(|x| x.map_or([int(0); 2], |(k, ..)| cells(&k))).collect();
        let mut held = true;
        for (k, e) in en.iter().enumerate() {
            if !held {
                break;
            }
            if e[0] != gp(2) {
                held = self.w.find(&keys, &e[1..3]).is_some() == pr[k];
            }
        }
        q.si(held, code::PB_SET);
        q.si(self.w.eq1(gp(en.len() as u64), gp(want)), code::WRITE_SET);
        let (g, d) = self.g();
        for (token, credit, debit) in moves {
            if q.done() {
                break;
            }
            let key = balance_key(&g, &d, token);
            let kc = cells(&key);
            let je = self.w.ekey(&en, &kc);
            q.si(je.is_some(), code::WRITE_SET);
            if q.done() {
                break;
            }
            let e = en[je.expect("found")];
            let p = pr[je.expect("found")];
            let (mut before, mut bv) = (0u64, [int(0); 2]);
            let mut tok_ok = true;
            if p {
                let jn = self.w.get(&keys, &kc);
                let (_, t, a) = nk[jn].expect("a held pre-balance");
                tok_ok = self.w.eq2(&cells(&t), &cells(token));
                before = a;
                bv = cells(&balance_value(&t, a));
            }
            q.si(tok_ok, code::LEAF_PRE);
            let after = before.checked_add(*credit).and_then(|v| v.checked_sub(*debit));
            q.si(after.is_some(), code::CHECKED);
            if !q.done() && p {
                let ok = self.w.eq2(&e[3..5], &bv);
                q.si(ok, code::LEAF_PRE);
            }
            if !q.done() {
                let after = after.expect("checked");
                let got = if e[0] == gp(1) { &e[3..5] } else { &e[5..7] };
                let az = self.w.eq1(int(after), int(0));
                let want = if az { [int(0); 2] } else { cells(&balance_value(token, after)) };
                let ok = self.w.eq2(got, &want);
                q.si(ok, code::LEAF_POST);
            }
        }
        q.0
    }

    fn realize(&mut self, v: &mut V) {
        let fo = self.r.tt[9] == int(1);
        let e = fo && self.w.eq2(&self.r.tt[10..12], &self.r.hd[9..11]);
        v.note(fo, code::CORE_DOES_NOT_FOLD);
        v.note(!fo || e, code::REALIZE_ROOT);
    }

    fn coreref(&mut self, isw: bool, trp: usize, cfp: usize) -> Check {
        let r = self.r;
        let (bd, tt, co) = (&r.bd, &r.tt, &r.cores);
        let mut q = Q::new();
        let x = self.w.eq2(&bd[trp..trp + 2], &tt[7..9]);
        q.si(x, code::CORE_REFERENCE);
        if isw {
            let (nh, ncr, nc) = (r.hops.len(), r.crefs.len(), co.len());
            if !q.done() {
                let a = self.w.eq1(gp(ncr as u64), gp(nc as u64));
                let b = self.w.eq1(gp(ncr as u64), gp(nh as u64));
                q.si(a && b, code::CORE_REFERENCE);
            }
            if !q.done() && nh >= 1 {
                let e = self.w.eq2(&r.crefs[0], &co[0][10..12]);
                q.si(e, code::CORE_REFERENCE);
            }
            if !q.done() && nh == 2 {
                let e = self.w.eq2(&r.crefs[1], &co[1][10..12]);
                q.si(e, code::CORE_REFERENCE);
            }
        } else {
            if !q.done() {
                let a = self.w.eq1(gp(co.len() as u64), gp(1));
                let b = self.w.eq2(&bd[cfp..cfp + 2], &co[0][10..12]);
                q.si(a && b, code::CORE_REFERENCE);
            }
            if !q.done() {
                let e = self.w.eq2(&co[0][0..2], &bd[1..3]);
                q.si(e, code::CORE_REFERENCE);
            }
            let mut jl = None;
            if !q.done() {
                jl = self.w.find(&r.legs, &bd[1..3]);
                q.si(jl.is_some(), code::LEGS);
            }
            if !q.done() {
                let p = r.legs[jl.expect("found")];
                let a = self.w.eq2(&bd[3..5], &p[2..4]);
                let b = self.w.eq2(&bd[5..7], &p[4..6]);
                q.si(a && b, code::CORE_REFERENCE);
            }
            if !q.done() {
                let e = self.w.eq2(&co[0][2..4], &bd[3..5]);
                q.si(e, code::CORE_REFERENCE);
            }
        }
        q.0
    }

    fn hop_legs(&mut self, v: &mut V, h: &[F128; 12]) {
        let r = self.r;
        let e = match self.w.find(&r.legs, &h[0..2]) {
            Some(j) => {
                let a = self.w.eq2(&r.legs[j][2..4], &h[2..4]);
                let b = self.w.eq2(&r.legs[j][4..6], &h[4..6]);
                a && b
            }
            None => false,
        };
        v.note(e, code::LEGS);
    }

    fn hop_core(&mut self, v: &mut V, h: &[F128; 12]) {
        let r = self.r;
        let Some(j) = self.w.find(&r.cores, &h[0..2]) else {
            v.note(false, code::LEGS);
            return;
        };
        let c = r.cores[j];
        let x1 = self.w.eq2(&c[4..6], &r.hd[0..2]);
        let x2 = self.w.eq2(&c[6..8], &r.hd[2..4]);
        v.note(x1 && x2, code::CORE_IDENTITY);
        let y = self.w.eq2(&c[2..4], &h[2..4]);
        v.note(y, code::LEGS);
        let rc = self.rec(&h[0..2]);
        let (sh, so) = (rc[20] == int(1), rc[2] == int(1));
        let st = sh && !so;
        let (mut q0, mut q1, mut mk3) = (true, true, (false, 0, false));
        if st {
            q0 = self.w.eq1(rc[19], int(1));
            q1 = self.w.eq2(&rc[14..16], &r.hd[7..9]);
            mk3 = market(&rc);
        }
        v.note(!(sh && so), code::NOT_ITS_CLASS);
        v.note(q0, code::NOT_ACTIVE);
        v.note(q1, code::SCOPE);
        let mk = st && !mk3.0 && !mk3.2;
        let mut w = (false, 0, false);
        if mk {
            w = self.w.side(&rc);
        }
        v.note(!mk3.0, mk3.1);
        v.note(!w.0, w.1);
        v.miss(!sh || (st && mk3.2) || (mk && w.2));
        let f = self.w.fold(&rc);
        v.note(!f.0, f.1);
        v.miss(f.2);
    }

    fn hop_base(&mut self, v: &mut V, h: &[F128; 12]) {
        let r = self.r;
        match self.w.lastrel(&r.entries, &h[0..2]) {
            Some(j) => {
                let e = r.entries[j];
                let x1 = self.w.eq2(&e[1..3], &r.hd[0..2]);
                let x2 = self.w.eq2(&e[3..5], &r.hd[2..4]);
                v.note(x1 && x2, code::CORE_IDENTITY);
                let jc = self.w.find(&r.cores, &h[0..2]);
                let y = match jc {
                    Some(jc) => self.w.eq2(&r.cores[jc][8..10], &e[7..9]),
                    None => true,
                };
                v.note(jc.is_some(), code::LEGS);
                v.note(y, code::REL_BASE);
            }
            None => v.note(false, code::WRITE_SET),
        }
    }

    fn swap(&mut self, v: &mut V) {
        let r = self.r;
        let bd = r.bd;
        let x = self.w.eq2(&bd[1..3], &bd[4..6]);
        v.note(!x, code::ROUTE_DOES_NOT_CHAIN);
        let nh = r.hops.len();
        let split = if nh == 2 {
            let (h0, h1) = (r.hops[0], r.hops[1]);
            let a = self.w.eq2(&h0[6..8], &bd[1..3]);
            let b = self.w.eq2(&h0[9..11], &bd[4..6]);
            let c = self.w.eq2(&h1[6..8], &bd[1..3]);
            let d = self.w.eq2(&h1[9..11], &bd[4..6]);
            a && b && c && d
        } else {
            false
        };
        if split {
            let (h0, h1) = (r.hops[0], r.hops[1]);
            let si = h0[8].c0.checked_add(h1[8].c0);
            let so = h0[11].c0.checked_add(h1[11].c0);
            let ov = si.is_none() || so.is_none();
            let mut q = true;
            if !ov {
                let a = self.w.eq1(int(si.expect("sum")), bd[3]);
                let b = self.w.eq1(int(so.expect("sum")), bd[6]);
                q = a && b;
            }
            v.note(!ov, code::CHECKED);
            v.note(q, code::SPLIT_DOES_NOT_SUM);
        } else if nh >= 1 {
            let (h0, hl) = (r.hops[0], r.hops[nh - 1]);
            let a = self.w.eq2(&h0[6..8], &bd[1..3]);
            let b = self.w.eq1(h0[8], bd[3]);
            v.note(a && b, code::ROUTE_DOES_NOT_CHAIN);
            let a = self.w.eq2(&hl[9..11], &bd[4..6]);
            let b = self.w.eq1(hl[11], bd[6]);
            v.note(a && b, code::ROUTE_DOES_NOT_CHAIN);
            let mut wn = true;
            if nh == 2 {
                let h1 = r.hops[1];
                let a = self.w.eq2(&h0[9..11], &h1[6..8]);
                let b = self.w.eq1(h0[11], h1[8]);
                wn = a && b;
            }
            v.note(wn, code::ROUTE_DOES_NOT_CHAIN);
        } else {
            v.note(false, code::ROUTE_DOES_NOT_CHAIN);
            return;
        }
        let e = self.w.eq1(gp(r.legs.len() as u64), gp(nh as u64));
        v.note(e, code::LEGS);
        for h in &r.hops {
            self.hop_legs(v, h);
        }
        for h in &r.hops {
            self.hop_core(v, h);
        }
        let n = self.w.relcount(&r.entries);
        let e = self.w.eq1(gp(n), gp(nh as u64));
        v.note(e, code::WRITE_SET);
        for h in &r.hops {
            self.hop_base(v, h);
        }
        let (tin, tout) = (dd(&bd[1..3]), dd(&bd[4..6]));
        let res = self.balances(&[(tout, bd[6].c0, 0), (tin, 0, bd[3].c0)], nh as u64 + 2);
        v.res(res);
        self.realize(v);
    }

    fn relationship(&mut self, v: &mut V) {
        let r = self.r;
        match self.w.lastrel(&r.entries, &r.bd[1..3]) {
            Some(j) => {
                let e = r.entries[j];
                let x1 = self.w.eq2(&e[1..3], &r.hd[0..2]);
                let x2 = self.w.eq2(&e[3..5], &r.hd[2..4]);
                v.note(x1 && x2, code::CORE_IDENTITY);
                let c = r.cores[0];
                let y1 = self.w.eq2(&c[4..6], &r.hd[0..2]);
                let y2 = self.w.eq2(&c[6..8], &r.hd[2..4]);
                v.note(y1 && y2, code::CORE_IDENTITY);
                let w = self.w.eq2(&c[8..10], &e[7..9]);
                v.note(w, code::REL_BASE);
            }
            None => v.note(false, code::WRITE_SET),
        }
    }

    fn terminal(&mut self, v: &mut V, rel: bool) {
        let r = self.r;
        let (bd, hd) = (r.bd, r.hd);
        let a = self.w.eq1(gp(r.legs.len() as u64), gp(1));
        let b = self.w.eq2(&r.legs[0][0..2], &bd[1..3]);
        v.note(a && b, code::LEGS);
        let rc = self.rec(&bd[1..3]);
        let (sh, so) = (rc[20] == int(1), rc[2] == int(1));
        let st = sh && !so;
        v.miss(!sh);
        v.note(!(sh && so), code::NOT_ITS_CLASS);
        let mut q = [true; 5];
        if st {
            if !rel {
                let x = self.w.eq2(&hd[0..2], &rc[3..5]);
                let y = self.w.eq2(&hd[2..4], &rc[5..7]);
                q[0] = x && y;
            }
            let id = vault_id(&dd(&rc[3..5]), &dd(&rc[5..7]), rc[7].c0);
            q[1] = self.w.eq2(&cells(&id), &bd[1..3]);
            q[2] = self.w.eq2(&rc[14..16], &hd[7..9]);
            q[3] = self.w.eq1(rc[19], int(1));
            q[4] = if !rel {
                let x = self.w.eq1(bd[8], rc[17]);
                let y = self.w.eq1(bd[9], rc[18]);
                x && y
            } else {
                let x = self.w.eq1(bd[14], int(0));
                let y = self.w.eq1(rc[17], bd[14]);
                let z = self.w.eq1(rc[18], int(0));
                !x && y && z
            };
        }
        v.note(q[0], code::NOT_THE_OWNER);
        v.note(q[1], code::VAULT_ID);
        v.note(q[2], code::SCOPE);
        v.note(q[3], code::NOT_ACTIVE);
        v.note(q[4], if rel { code::NOT_WHOLE } else { code::CLOSE_NOT_EXACT });
        if rel && st {
            let th = rc[32] == int(1);
            let k = glog(rc[21]);
            let bad = th && k != 1;
            let c = [code::NOT_ESCROW, 0, code::POLICY_DOES_NOT_DECODE, code::TERMS_DO_NOT_DECODE][k as usize & 3];
            v.note(!bad, c);
            if th && k == 1 {
                let e0 = self.w.eq2(&rc[24..26], &bd[7..9]);
                let fd = rc[27] == int(1);
                let mut e1 = true;
                if fd {
                    let x = self.w.eq2(&rc[28..30], &hd[0..2]);
                    let y = self.w.eq2(&rc[30..32], &hd[2..4]);
                    e1 = x && y;
                }
                let res = self.balances(&[(dd(&rc[22..24]), bd[14].c0, 0)], 2);
                v.note(e0, code::CELL);
                v.note(fd, code::NO_BRANCH);
                v.note(e1, code::NOT_RECIPIENT);
                v.res(res);
            } else {
                v.miss(!th);
            }
        }
        let co = r.cores[0];
        if st {
            let y = self.w.eq2(&co[0..2], &bd[1..3]);
            v.note(y, code::LEGS);
            let cr = self.rec(&co[0..2]);
            let w = self.w.side(&cr);
            v.note(!w.0, w.1);
            v.miss(w.2);
        }
        let fr = self.rec(&co[0..2]);
        let f = self.w.fold(&fr);
        v.note(!f.0, f.1);
        v.miss(f.2);
        if !rel && st {
            let (mb, mc, mm) = market(&rc);
            v.note(!mb, mc);
            if !mb && !mm {
                let res = self.balances(&[(dd(&rc[22..24]), bd[8].c0, 0), (dd(&rc[24..26]), bd[9].c0, 0)], 3);
                v.res(res);
            } else {
                v.miss(mm);
            }
        }
        self.relationship(v);
        self.realize(v);
    }

    fn rule(&mut self) -> Outcome {
        let r = self.r;
        let (hd, bd, tt) = (r.hd, r.bd, r.tt);
        let branch = glog(bd[0]);
        let (isw, icl) = (branch == 0, branch == 1);
        let (trp, cfp) = match branch {
            0 => (8, 8),
            1 => (10, 12),
            _ => (15, 17),
        };
        let tm = isw && r.hops.len() > ROUTE_MAX_LEGS;
        self.w.bit(tm);
        if tm {
            return Outcome::Invalid(code::TOO_MANY_LEGS);
        }
        let mut v = V::default();
        v.note(!icl || bd[7] == int(1), code::AUTHORITY);
        let pos = hd[4].c0;
        let x1 = self.w.eq2(&tt[0..2], &hd[0..2]);
        let x2 = self.w.eq2(&tt[2..4], &hd[2..4]);
        let y = match pos.checked_add(1) {
            Some(p) => self.w.eq1(int(p), tt[4]),
            None => {
                self.w.eq1(int(0), tt[4]);
                false
            }
        };
        v.note(x1 && x2 && y, code::CORE_IDENTITY);
        let e = self.w.eq2(&tt[5..7], &hd[5..7]);
        v.note(e, code::VOID_ROOT);
        v.note(r.member, code::PARENT_NOT_IN_CLOSURE);
        let c = self.coreref(isw, trp, cfp);
        v.res(c);
        let rc = self.rec(&r.cores[0][0..2]);
        v.res(tokens(&rc));
        if r.cores.len() == 2 {
            let rc = self.rec(&r.cores[1][0..2]);
            v.res(tokens(&rc));
        }
        if isw {
            self.swap(&mut v);
        } else {
            self.terminal(&mut v, !icl);
        }
        match v {
            V { s: true, a, .. } => Outcome::Invalid(a),
            V { m: true, .. } => Outcome::Missing,
            _ => Outcome::Valid,
        }
    }
}

/// How many comparisons' bits and lookups' indices the program takes for `op` and `ev`.
pub fn forgeable(op: &Op, ev: &Ev) -> (usize, usize) {
    let rows = rows_of(op, ev);
    let mut wk = Walk { w: W::default(), r: &rows };
    wk.rule();
    (wk.w.nv, wk.w.j.len())
}

/// The program's hints for `op` and `ev` with F's identity `fid` (z, al its cells), the outcome its rule reaches, and
/// what it states. `forge` (refusal tests only) forges one hint.
pub fn walk(op: &Op, ev: &Ev, fid: &D32, forge: Option<Forge>) -> (Streams, Resolved) {
    let rows = rows_of(op, ev);
    let [z, al] = cells(fid);
    let mut wk = Walk { w: W { forge, ..W::default() }, r: &rows };
    let outcome = wk.rule();
    let mut s = Streams::default();
    let r = &rows;
    let n = |x: usize| gp(x as u64);
    s.push(
        "va_n",
        vec![n(r.legs.len()), n(r.hops.len()), n(r.crefs.len()), n(r.entries.len()), n(r.cores.len()), n(r.named.len()), n(r.recs.len()), n(r.pbs.len())],
    );
    s.push("va_z", vec![z, al]);
    s.push("va_h", r.hd.to_vec());
    s.push("va_body", r.bd.to_vec());
    s.push("va_t", r.tt.to_vec());
    s.push("va_m", vec![int(u64::from(r.member))]);
    for x in &r.legs {
        s.push("va_leg", x.to_vec());
    }
    for x in &r.hops {
        s.push("va_hop", x.to_vec());
    }
    for x in &r.crefs {
        s.push("va_cr", x.to_vec());
    }
    for x in &r.entries {
        s.push("va_e", x.to_vec());
    }
    for x in &r.cores {
        s.push("va_c", x.to_vec());
    }
    for x in &r.named {
        s.push("va_nm", x.to_vec());
    }
    for x in &r.recs {
        s.push("va_v", x.to_vec());
    }
    for x in &r.pbs {
        s.push("va_p", x.to_vec());
    }
    let W { b, j, .. } = wk.w;
    for x in b {
        s.push("va_b", x);
    }
    for x in j {
        s.push("va_j", x);
    }
    let vaults: Vec<D32> = records(ev).into_iter().map(|(v, _)| v).collect();
    let resolved = Resolved {
        z,
        al,
        outcome,
        fp_op: fingerprint(z, &op.elements(al)),
        fp_ev: fingerprint(z, &ev.elements(al, &vaults)),
        outcome_element: outcome_element(op, al),
        branch: branch(op),
    };
    (s, resolved)
}
