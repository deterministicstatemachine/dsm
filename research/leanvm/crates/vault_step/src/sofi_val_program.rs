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
//! - Not decided here (Core decides them, and an operation failing them has no proof: the exercise reader refuses
//!   it): `PreimageTooLarge`, `ExternalCommitmentMismatch`, `ParentReferenceNotInClosure`.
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

/// `{row}_in` (`reserve_vectors/tests/sofi_val_vectors.rs`).
pub fn op_of(b: &[u8]) -> Result<Op, Refused> {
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
    Ok(Op { genesis, device, position, void_root, storage_set, realize_root, legs, body, t_genesis, t_device, t_position, t_pre_root, entries, t_digest, fold, cores, named })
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
    /// base, c_V), each named pre-balance (g^j, its address). Integers are their cells (`F128::new(v, 0)`).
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
