//! The SoFi ladder (`guests/sofi_ladder.py`, mark 41, research build): what discharges a conditional carry (mark 18)
//! to owing nothing. The carry names, in its anchor (cells 14-15), the cells the ladder needs that the carry's own
//! statement does not hold: P* (F_val's FP_op less P's legs' elements), g^legs and P's legs' items, the exercise's DLV
//! folds, trader balances and cores' products, and F's attempts' digest.
//!
//! Three kinds of node of the third program, each verifying two children and reading no bytes of its own:
//! - the head ([`head`]): the carry and F_val's whole run. It opens the anchor and F_val, holds F_val's identity to
//!   F's, F_val valid, and F_val's FP_op to P* times each leg's element (tag 2); it opens the DLV folds (every core's
//!   relationships g^0 or g^1, every core folding: piece 4's fold element (21, vault, g^0) per core) and the cores'
//!   products (P_j per core); it opens F's attempts over P's legs' vaults and says whether every attempt is zero.
//! - an ingest node ([`apply`]): the ladder state and one fact's whole run (F_rv, F_ws, F_obj, F_terms, F_tp, F_bal,
//!   F_verdict), or ERA's token verdict (no fact). Each multiplies piece 4's evidence elements the fact supplies into
//!   `acc`, and the objects and fact digests it requires or supplies into four products the discharge holds equal.
//! - the discharge ([`discharge`]): the carry and the ladder's last state. `acc` is F_val's FP_ev, the objects
//!   required are the objects supplied, the facts F_bal took are facts the ladder took, F_rv and F_bal were taken.
//!   It states the carry with owed zero when every attempt is zero, else owed `H(KAL || owed)` (AttemptLive, never
//!   zero).
//!
//! The ladder state (mark 41, cells after mark and cell 1): 2 owed, 4 the anchor (the carry's, by which the
//! discharge finds it), 6 z, 7 al, 8 acc, 9 F_val's FP_ev, 10 g^branch, 11 F_val's outcome element, 12 P_0, 13 P_1,
//! 14 g^cores, 15 objects required, 16 supplied, 17 F_bal's facts (its list), 18 facts supplied, 19 F_rv taken, 20
//! F_bal taken, 21 every attempt zero, 22 g^legs, 24 the balances digest, 26 G, 28 DevID, 30 the carry's Dv, 32 the
//! verdict taken (once), 35 the branch the carry states (1 Realized: C_q's realize root; 0 Void: its void root), 36 the
//! verdict taken is lost; 23, 33, 34 and 37 zero.
//!
//! The branch (Core's `resolve_position`, dsm/src/sofi/resolution.rs 603-637): the head opens the carry's owed digest
//! (`sofi_carry_program::owed`) to the branch it states. Both branches need every static fact (rungs 1, 2 and 4:
//! the parent's root, F_val Valid, F_rv Valid). A signed Release's verdict decides between them (`VerdictStanding`,
//! escrow.rs 410-423): on the release's outcome (`Ingest::Verdict`, Dv's) it permits the consumption (rung 3,
//! `consumed_route` 503-517: Realized); on another outcome (`Ingest::VerdictLost`) it is lost (rung 5: Void). The
//! discharge holds the stated branch to it: Realized with no verdict lost, Void with one. The cells' finality is not
//! read here: Core reads it live once when the step is made, and later steps inherit it. A computed escrow leg has no
//! carry (`sofi_carry_program::check_creation`): its branch is its outcome program's to decide.
use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
use crate::sofi_bal_program as bl;
use crate::sofi_carry_program as ca;
use crate::sofi_claim_program as claim;
use crate::sofi_exercise_program as exercise;
use crate::sofi_object_program as obj;
use crate::sofi_rv_program as rv;
use crate::sofi_terms_program as tp;
use crate::sofi_tpol_program as tq;
use crate::sofi_verdict_program as vd;
use crate::sofi_val_program::{self as vp, horner};
use crate::sofi_ws_program as ws;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_ladder.py");

const CONSTANTS: &str =
    "# ======================================================================== sofi ladder: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi ladder: functions";

/// The anchor's key: `H(tag || 0)`.
pub const TAG_ANCHOR: &[u8] = b"DSM/economic-proof/sofi-ladder/anchor/v1";

/// Dv's key: `H(tag || 0)` ([`verdict_digest`]).
pub const TAG_VERDICT: &[u8] = b"DSM/economic-proof/sofi-carry/signed-verdict/v1";
/// AttemptLive's key: owed after the ladder when an attempt is above zero is `H(KAL || owed)`.
pub const TAG_KAL: &[u8] = b"DSM/economic-proof/sofi-carry/attempt-live/v1";
/// The ladder state's mark.
pub const MARK: u64 = 41;
/// The most fact digests F_bal's list holds: a close's market fact or a release's terms fact, and a pre-balance for
/// each named address (at most 64, piece 4's bound).
pub const BMAX: usize = 65;
/// The elements' tags outside piece 4's: a policy object (50), an escrow vault's terms address (51), a fact digest
/// F_bal took (52).
pub const TAG_OBJ: u64 = 50;
pub const TAG_ESC: u64 = 51;
pub const TAG_BAL: u64 = 52;

pub type Refused = &'static str;

fn int(v: u64) -> F128 {
    F128::new(v, 0)
}

fn one() -> F128 {
    F128::new(1, 0)
}

fn zero() -> F128 {
    F128::new(0, 0)
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

fn plain(cs: &[F128]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    for c in cs {
        hasher.update(&cell_bytes(c));
    }
    *hasher.finalize().as_bytes()
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// ERA's policy commit, the one built-in token (`builtin_token_id_for_policy_commit`).
pub fn era() -> D32 {
    h(crate::econ::TAG_POLICY, &[&crate::econ::ERA_POLICY])
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("LD_KANC", &h(TAG_ANCHOR, &[])));
    out.extend(pair("LD_KVER", &h(TAG_VERDICT, &[])));
    out.extend(pair("LD_KKAL", &h(TAG_KAL, &[])));
    out.extend(pair("LD_ERA", &era()));
    out.extend(pair("LD_EMPTY", blake3::hash(&[]).as_bytes()));
    out
}

/// Dv, a signed escrow leg's verdict digest (the carry's cells 36-37): the plain BLAKE3 of nine 16-byte cells, the
/// key `H(TAG_VERDICT || 0)` (two cells), `K_verdict` (two cells, its 32 bytes in order), the queried outcome's
/// label zero-padded to 64 bytes (four cells, in order) and `g^len` (one cell: the field element g to the label's
/// length, as `F_terms` holds it). The ladder takes the same cells from `F_terms` (its cells 8-14).
pub fn verdict_digest(f: &tp::Resolved) -> D32 {
    let fc = f.fact_cells();
    let mut v = cells(&h(TAG_VERDICT, &[])).to_vec();
    v.extend_from_slice(&fc[8..15]);
    plain(&v)
}

/// The same digest from F_verdict's cells 4-10 (K_verdict, the outcome's four cells and g^len): what the verdict arm
/// (`ld_verdict`) holds to the carry's Dv.
pub fn verdict_digest_of_verdict(f: &vd::Resolved) -> D32 {
    let fc = f.fact_cells();
    let mut v = cells(&h(TAG_VERDICT, &[])).to_vec();
    v.extend_from_slice(&fc[4..11]);
    plain(&v)
}

// ── the anchor (the carry's cells 14-15) ─────────────────────────────────────────────────────────────────────────

/// The anchor's 24 cells: its key, P*, g^legs, P's legs' items (zeros for an absent second leg), the exercise's DLV
/// folds, trader balances and cores' products, F's attempts' digest.
pub fn anchor_cells(c: &claim::Resolved, x: &exercise::Resolved) -> Vec<F128> {
    let mut v = cells(&h(TAG_ANCHOR, &[])).to_vec();
    v.push(ca::partial_fp_op(c, x));
    v.push(gp(c.legs.len() as u64));
    v.extend(ca::legs_cells(c));
    for d in [&x.dlv_folds, &x.balances, &x.core_products, &c.attempts_digest] {
        v.extend(cells(d));
    }
    debug_assert_eq!(v.len(), 24);
    v
}

pub fn anchor(c: &claim::Resolved, x: &exercise::Resolved) -> D32 {
    plain(&anchor_cells(c, x))
}

// ── elements ─────────────────────────────────────────────────────────────────────────────────────────────────────

/// Piece 4's leg element (tag 2): g^j, the vault, the parent root, the setup reference.
pub fn leg_element(al: F128, j: usize, l: &claim::Leg) -> F128 {
    let mut e = vec![int(2), gp(j as u64)];
    for d in [&l.vault_id, &l.parent_root, &l.setup_ref] {
        e.extend(cells(d));
    }
    horner(al, &e)
}

/// Piece 4's fold element (tag 21) of a core that folds: the vault, g^0.
pub fn fold_element(al: F128, vault: &D32) -> F128 {
    let mut e = vec![int(21)];
    e.extend(cells(vault));
    e.push(gp(0));
    horner(al, &e)
}

/// A policy object as the ladder holds it (tag 50): F_obj's cells after its key (g^class, the address, decodes, the
/// content).
pub fn obj_element(al: F128, fact_cells: &[F128]) -> F128 {
    let mut e = vec![int(TAG_OBJ)];
    e.extend_from_slice(&fact_cells[2..14]);
    horner(al, &e)
}

/// The three policy objects a market vault's slots name, decoding, with the market's tokens and fee: market (class
/// index 0, token a, token b), fee (2, g^bps), release (1).
pub fn market_objects(al: F128, slots: &[D32; 3], a: &D32, b: &D32, fee: u32) -> [F128; 3] {
    let mk = |k: u64, slot: &D32, content: Vec<F128>| {
        let mut e = vec![int(TAG_OBJ), gp(k)];
        e.extend(cells(slot));
        e.push(one());
        let mut c = content;
        c.resize(8, zero());
        e.extend(c);
        horner(al, &e)
    };
    let mut ab = cells(a).to_vec();
    ab.extend(cells(b));
    [mk(0, &slots[0], ab), mk(2, &slots[1], vec![gp(u64::from(fee))]), mk(1, &slots[2], vec![])]
}

/// An escrow vault's terms address (tag 51): the address, the vault.
pub fn esc_element(al: F128, address: &D32, vault: &D32) -> F128 {
    let mut e = vec![int(TAG_ESC)];
    e.extend(cells(address));
    e.extend(cells(vault));
    horner(al, &e)
}

/// A fact digest F_bal took (tag 52).
pub fn bal_element(al: F128, d: &D32) -> F128 {
    let mut e = vec![int(TAG_BAL)];
    e.extend(cells(d));
    horner(al, &e)
}

/// Piece 4's market terms element (tag 17): the vault, g^0, token a, token b, the fee, 0, no recipient.
pub fn market_element(al: F128, vault: &D32, a: &D32, b: &D32, fee: u32) -> F128 {
    let mut e = vec![int(17)];
    e.extend(cells(vault));
    e.push(gp(0));
    e.extend(cells(a));
    e.extend(cells(b));
    e.extend([int(u64::from(fee)), zero(), zero(), zero(), zero(), zero()]);
    horner(al, &e)
}

/// Piece 4's escrow terms element (tag 17) from F_terms: the vault, g^1, the token, K_verdict, 0, found, the
/// recipient.
pub fn escrow_element(al: F128, vault: &D32, t: &tp::Resolved) -> F128 {
    let mut e = vec![int(17)];
    e.extend(cells(vault));
    e.push(gp(1));
    e.extend(cells(&t.token));
    e.extend(cells(&t.k_verdict));
    e.push(zero());
    e.push(int(u64::from(t.recipient.is_some())));
    let (g, d) = t.recipient.unwrap_or(([0; 32], [0; 32]));
    e.extend(cells(&g));
    e.extend(cells(&d));
    horner(al, &e)
}

/// Piece 4's token element (tag 18): the vault, the token, g^code.
pub fn token_element(al: F128, vault: &D32, token: &D32, code: u8) -> F128 {
    let mut e = vec![int(18)];
    e.extend(cells(vault));
    e.extend(cells(token));
    e.push(gp(u64::from(code)));
    horner(al, &e)
}

/// Piece 4's pre-balance element (tag 19) of a pre-balance that decodes: the address, 0, G, DevID, the token, the
/// amount.
pub fn pre_balance_element(al: F128, o: &obj::Resolved) -> F128 {
    let mut e = vec![int(19)];
    e.extend(cells(&o.address));
    e.push(zero());
    for d in [&o.genesis, &o.device, &o.commit] {
        e.extend(cells(d));
    }
    e.push(int(o.amount));
    horner(al, &e)
}

/// A query's horner, as F_val's outcome element: its first 64 bytes as four cells, g^len.
pub fn query_element(al: F128, t: &tp::Resolved) -> F128 {
    let c = t.fact_cells();
    horner(al, &c[10..15])
}

/// F_rv's FP_in when every fact is Valid: (1, 1, 0), (2, g^legs, 0, 0), (3, 1).
pub fn rv_fp_in(z: F128, al: F128, glegs: F128) -> F128 {
    let es = [
        horner(al, &[int(1), int(1), int(0)]),
        horner(al, &[int(2), glegs, int(0), int(0)]),
        horner(al, &[int(3), int(1)]),
    ];
    vp::fingerprint(z, &es)
}

// ── the ladder state ─────────────────────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub owed: D32,
    pub anchor: D32,
    pub z: F128,
    pub al: F128,
    pub acc: F128,
    pub fp_ev: F128,
    pub gbranch: F128,
    pub outcome: F128,
    pub products: [F128; 2],
    pub gcores: F128,
    pub r_obj: F128,
    pub s_obj: F128,
    pub r_bal: F128,
    pub s_bal: F128,
    pub rv: bool,
    pub bal: bool,
    pub az: bool,
    pub glegs: F128,
    pub balances: D32,
    pub genesis: D32,
    pub device: D32,
    /// The carry's Dv (cells 30-31).
    pub verdict: D32,
    /// Whether F_verdict was taken (cell 32; once).
    pub vtaken: bool,
    /// The branch the carry states, opened from its owed digest (true Realized, false Void); cell 35.
    pub realized: bool,
    /// The verdict taken is on another outcome than the release's (`VerdictStanding::Lost`); cell 36.
    pub lost: bool,
}

impl State {
    /// The 36 cells after the mark and cell 1.
    pub fn cells(&self) -> Vec<F128> {
        let bit = |b: bool| int(u64::from(b));
        let mut v = cells(&self.owed).to_vec();
        v.extend(cells(&self.anchor));
        v.extend([self.z, self.al, self.acc, self.fp_ev, self.gbranch, self.outcome]);
        v.extend(self.products);
        v.extend([self.gcores, self.r_obj, self.s_obj, self.r_bal, self.s_bal]);
        v.extend([bit(self.rv), bit(self.bal), bit(self.az), self.glegs, zero()]);
        for d in [&self.balances, &self.genesis, &self.device, &self.verdict] {
            v.extend(cells(d));
        }
        v.extend([bit(self.vtaken), zero(), zero(), bit(self.realized), bit(self.lost), zero()]);
        debug_assert_eq!(v.len(), 36);
        v
    }
}

/// What the head takes: the carry's statement, the claim and the exercise it was made of, F_val and the exercise's
/// DLV folds.
pub struct Head<'a> {
    pub carry: &'a ca::Carry,
    pub claim: &'a claim::Resolved,
    pub exercise: &'a exercise::Resolved,
    pub val: &'a vp::Resolved,
}

/// The DLV folds' items in cells: per core the vault, pre-root, post root, relationships' cell, fold cell.
pub fn fold_cells(x: &exercise::Resolved) -> Vec<F128> {
    x.folds.iter().flat_map(|f| crate::successor_seg_program::byte_cells(&f.item())).collect()
}

/// The cores' products' items (g^j, P_j).
pub fn product_cells(x: &exercise::Resolved) -> Vec<F128> {
    let [z, al] = cells(&x.fulfillment_id);
    x.operation.as_ref().map(|v| v.core_products(z, al)).unwrap_or_default()
}

/// Every comparison the head makes, in the guest's order, and the state it starts.
pub fn head(w: &Head<'_>) -> Result<State, Refused> {
    let (c, x, v) = (w.claim, w.exercise, w.val);
    let k = w.carry;
    let [z, al] = cells(&k.manifest);
    if k.anchor != anchor(c, x) {
        return Err("the anchor is not the carry's");
    }
    if v.z != z || v.al != al {
        return Err("F_val's identity is not F's");
    }
    if v.outcome != vp::Outcome::Valid {
        return Err("F_val is not Valid");
    }
    let legs = c.legs.iter().enumerate().fold(one(), |p, (j, l)| p * (z + leg_element(al, j, l)));
    if v.fp_op != ca::partial_fp_op(c, x) * legs {
        return Err("F_val's operation is not P's and P(E)'s (FP_op)");
    }
    let n = x.folds.len();
    if n == 0 || n > 2 {
        return Err("one or two DLV cores");
    }
    let mut acc = one();
    for f in &x.folds {
        if f.relationships > 1 {
            return Err("a core's relationship entry fails (Core: RelationshipIdentityMismatch or RelationshipBaseMismatch)");
        }
        if !f.folds {
            return Err("a core does not fold (Core: CoreDoesNotFold)");
        }
        acc = acc * (z + fold_element(al, &f.vault_id));
    }
    let pc = product_cells(x);
    if pc.len() != 2 * n {
        return Err("a product a core");
    }
    if attempts_digest(c, &leg_attempts(c)?) != c.attempts_digest {
        return Err("F's attempts are not over P's legs (Core: conformance item 4)");
    }
    let realized = branch_of(k, c, x)?;
    Ok(State {
        owed: k.owed,
        anchor: k.anchor,
        z,
        al,
        acc,
        fp_ev: v.fp_ev,
        gbranch: gp(u64::from(v.branch)),
        outcome: v.outcome_element,
        products: [pc[1], pc.get(3).copied().unwrap_or(zero())],
        gcores: gp(n as u64),
        r_obj: one(),
        s_obj: one(),
        r_bal: one(),
        s_bal: one(),
        rv: false,
        bal: false,
        az: c.attempts.iter().all(|a| a.1 == 0),
        glegs: gp(c.legs.len() as u64),
        balances: x.balances,
        genesis: c.genesis,
        device: c.device,
        verdict: k.verdict,
        vtaken: false,
        realized,
        lost: false,
    })
}

/// The branch the carry states, opened from its owed digest: `owed(true, ..)` Realized, `owed(false, ..)` Void.
pub fn branch_of(k: &ca::Carry, c: &claim::Resolved, x: &exercise::Resolved) -> Result<bool, Refused> {
    if k.owed == ca::owed(true, c, x) {
        Ok(true)
    } else if k.owed == ca::owed(false, c, x) {
        Ok(false)
    } else {
        Err("the carry's owed digest is not of this position")
    }
}

/// The five cells of an outcome as Dv and F_verdict hold it: the label zero-padded to 64 bytes (four cells) and g^len.
pub fn outcome_cells(f: &vd::Resolved) -> Vec<F128> {
    f.fact_cells()[6..11].to_vec()
}

/// One fact the ladder takes after the head.
#[derive(Clone, Debug)]
pub enum Ingest {
    Rv(rv::Resolved),
    /// F_ws of core `k`; whether the vault's slots name escrow terms; a close's market (hinted, held to the objects).
    Ws { f: ws::Resolved, k: usize, escrow: bool, market: Option<(D32, D32, u32)> },
    /// F_obj; whether F_bal took it.
    Obj { f: obj::Resolved, bal: bool },
    /// Signed escrow terms of `vault`; whether F_bal took them.
    Terms { f: tp::Resolved, vault: D32, bal: bool },
    /// A token's policy, a token of `vault`'s terms.
    Tp { f: tq::Resolved, vault: D32 },
    /// ERA's verdict (permitted, no fact), a token of `vault`'s terms.
    Era { vault: D32 },
    /// F_bal and the facts it took, in order.
    Bal { f: bl::Resolved, list: Vec<D32> },
    /// A signed escrow leg's verdict (F_verdict, mark 43) on the release's outcome (Dv's).
    Verdict(vd::Resolved),
    /// A signed escrow leg's verdict on another outcome (`VerdictStanding::Lost`): its K_verdict with `release` (the
    /// release's outcome, four cells and g^len, as F_terms holds it) is Dv, and its outcome is not `release`.
    VerdictLost { f: vd::Resolved, release: Vec<F128> },
}

/// Every comparison an ingest node makes, in the guest's order, and the state after it.
pub fn apply(s: &State, i: &Ingest) -> Result<State, Refused> {
    let (z, al) = (s.z, s.al);
    match i {
        Ingest::Rv(f) => {
            if f.z != z || f.al != al || !f.valid || !f.item6 || s.rv {
                return Err("F_rv is not Valid with item 6 for F");
            }
            if f.fp_in != rv_fp_in(z, al, s.glegs) {
                return Err("F_rv's facts are not F_val's, the setups' and the parent bit's");
            }
        }
        Ingest::Ws { f, k, escrow, market } => {
            if f.z != z || f.al != al || gp(u64::from(f.branch)) != s.gbranch || f.code != 0 {
                return Err("F_ws is not of F's branch with the side Valid");
            }
            let want = match k {
                0 => s.products[0],
                1 if s.gcores == gp(2) => s.products[1],
                _ => return Err("no such core"),
            };
            if f.fp_op != want {
                return Err("F_ws's core is not the exercise's (FP_op)");
            }
            if *escrow {
                if f.slots[0] != f.slots[1] || f.slots[1] != f.slots[2] {
                    return Err("escrow slots differ");
                }
            } else {
                let (_, _, fee) = if f.branch == 0 {
                    f.market.ok_or("a swap's side has its market")?
                } else {
                    market.ok_or("a close's market is hinted")?
                };
                if fee >= 1 << 14 {
                    return Err("a fee past 14 bits");
                }
            }
        }
        Ingest::Obj { f, .. } => {
            if f.class == 3 && !f.decodes {
                return Err("a pre-balance that does not decode");
            }
        }
        Ingest::Terms { f, .. } => {
            if !f.decodes || f.computed {
                return Err("signed escrow terms that decode");
            }
            if s.gbranch != gp(2) || query_element(al, f) != s.outcome {
                return Err("the release's outcome is not the terms' query");
            }
            if verdict_digest(f) != s.verdict {
                return Err("the carry's verdict digest (Dv) is not the signed terms' K_verdict and query");
            }
        }
        Ingest::Tp { .. } | Ingest::Era { .. } => {}
        Ingest::Verdict(_) | Ingest::VerdictLost { .. } if s.vtaken => {
            return Err("a signed escrow leg's verdict is taken once");
        }
        Ingest::Verdict(f) => {
            if verdict_digest_of_verdict(f) != s.verdict {
                return Err("the carry's verdict digest (Dv) is not the verdict's K_verdict and outcome");
            }
        }
        Ingest::VerdictLost { f, release } => {
            let mut v = cells(&h(TAG_VERDICT, &[])).to_vec();
            v.extend_from_slice(&f.fact_cells()[4..6]);
            v.extend_from_slice(release);
            if release.len() != 5 || plain(&v) != s.verdict {
                return Err("the carry's verdict digest (Dv) is not the verdict's K_verdict and the release's outcome");
            }
            if horner(al, &outcome_cells(f)) == horner(al, release) {
                return Err("a verdict lost on the release's own outcome");
            }
        }
        Ingest::Bal { f, list } => {
            if f.genesis != s.genesis || f.device != s.device || f.items != s.balances || s.bal {
                return Err("F_bal is not of P's trader over the exercise's balances");
            }
            if !matches!(f.outcome, bl::Outcome::Changes(_)) {
                return Err("F_bal is not Valid");
            }
            if list.len() > BMAX {
                return Err("F_bal took more facts than the ladder holds");
            }
            let mut hasher = blake3::Hasher::new();
            for d in list {
                hasher.update(d);
            }
            if *hasher.finalize().as_bytes() != f.facts {
                return Err("the list is not the facts F_bal took");
            }
        }
    }
    Ok(apply_unchecked(s, i))
}

/// The state after an ingest node, its comparisons not made: what a prover's hints claim, for a test to see the guest
/// refuse what the reference refuses.
pub fn apply_unchecked(s: &State, i: &Ingest) -> State {
    let (z, al) = (s.z, s.al);
    let mut n = s.clone();
    match i {
        Ingest::Rv(_) => n.rv = true,
        Ingest::Ws { f, escrow, market, .. } => {
            let mut side = vec![int(20)];
            side.extend(cells(&f.vault));
            side.push(gp(u64::from(f.code)));
            let mut m = f.fp_ev * (z + horner(al, &side));
            if *escrow {
                n.r_obj = s.r_obj * (z + esc_element(al, &f.slots[0], &f.vault));
            } else {
                let (a, b, fee) = if f.branch == 0 {
                    f.market.unwrap_or(([0; 32], [0; 32], 0))
                } else {
                    let mk = market.unwrap_or(([0; 32], [0; 32], 0));
                    m = m * (z + market_element(al, &f.vault, &mk.0, &mk.1, mk.2));
                    mk
                };
                n.r_obj = market_objects(al, &f.slots, &a, &b, fee).iter().fold(s.r_obj, |p, e| p * (z + *e));
            }
            n.acc = s.acc * m;
        }
        Ingest::Obj { f, bal } => {
            if f.class == 3 {
                n.acc = s.acc * (z + pre_balance_element(al, f));
            } else {
                n.s_obj = s.s_obj * (z + obj_element(al, &f.fact_cells()));
            }
            if *bal {
                n.s_bal = s.s_bal * (z + bal_element(al, &f.fact()));
            }
        }
        Ingest::Terms { f, vault, bal } => {
            n.acc = s.acc * (z + escrow_element(al, vault, f));
            n.s_obj = s.s_obj * (z + esc_element(al, &f.address, vault));
            if *bal {
                n.s_bal = s.s_bal * (z + bal_element(al, &f.fact()));
            }
        }
        Ingest::Tp { f, vault } => {
            n.acc = s.acc * (z + token_element(al, vault, &f.commit, if f.transferable { 0 } else { 2 }));
        }
        Ingest::Era { vault } => {
            n.acc = s.acc * (z + token_element(al, vault, &era(), 0));
        }
        Ingest::Bal { list, .. } => {
            n.r_bal = list.iter().fold(one(), |p, d| p * (z + bal_element(al, d)));
            n.bal = true;
        }
        Ingest::Verdict(_) => n.vtaken = !s.vtaken,
        Ingest::VerdictLost { .. } => {
            n.vtaken = !s.vtaken;
            n.lost = !s.lost;
        }
    }
    n
}

/// The discharge's comparisons and the carry it states: owed zero when every attempt is zero, else `H(KAL || owed)`.
pub fn discharge(k: &ca::Carry, s: &State) -> Result<ca::Carry, Refused> {
    if s.owed != k.owed || s.anchor != k.anchor {
        return Err("the ladder is another carry's");
    }
    if s.acc != s.fp_ev {
        return Err("the facts taken are not F_val's evidence (FP_ev)");
    }
    if s.r_obj != s.s_obj {
        return Err("the policy objects and terms required are not those supplied");
    }
    if s.r_bal != s.s_bal {
        return Err("F_bal's facts are not facts the ladder took");
    }
    if !s.rv || !s.bal {
        return Err("F_rv and F_bal are taken");
    }
    if s.verdict != k.verdict {
        return Err("the ladder is another carry's");
    }
    if s.verdict != [0; 32] && !s.vtaken {
        return Err("a signed escrow leg's verdict is taken once");
    }
    // The branch, by Core's rule: Realized (rung 3) never with a verdict lost; Void (rung 5) only with one.
    if s.realized && s.lost {
        return Err("a carry stating Realized over a verdict lost (Core: Void, rung 5)");
    }
    if !s.realized && !s.lost {
        return Err("a carry stating Void with nothing lost (Core: Realized at rung 3, or no position)");
    }
    let mut out = k.clone();
    out.owed = if s.az { [0; 32] } else { kal(&k.owed) };
    Ok(out)
}

/// Each leg's attempt, in P's legs' order (F's attempts cover the legs exactly: conformance item 4).
pub fn leg_attempts(c: &claim::Resolved) -> Result<Vec<u64>, Refused> {
    c.legs
        .iter()
        .map(|l| c.attempts.iter().find(|a| a.0 == l.vault_id).map(|a| a.1).ok_or("F names no attempt for a leg of P"))
        .collect()
}

/// Whether F's attempts list puts the second leg first (its vault the lower: the list ascends).
pub fn attempts_swapped(c: &claim::Resolved) -> bool {
    c.legs.len() == 2 && c.legs[1].vault_id < c.legs[0].vault_id
}

/// The attempts' digest the head opens: each leg's (vault, u64be attempt), ascending by vault, as F's list is.
pub fn attempts_digest(c: &claim::Resolved, att: &[u64]) -> D32 {
    let mut e: Vec<(D32, u64)> = c.legs.iter().zip(att).map(|(l, a)| (l.vault_id, *a)).collect();
    if attempts_swapped(c) {
        e.reverse();
    }
    let mut hasher = blake3::Hasher::new();
    for (v, a) in e {
        hasher.update(&v);
        hasher.update(&a.to_be_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// AttemptLive: `H(KAL || owed)` (the plain BLAKE3 of KAL's cells and owed's).
pub fn kal(owed: &D32) -> D32 {
    let mut cs = cells(&h(TAG_KAL, &[])).to_vec();
    cs.extend(cells(owed));
    plain(&cs)
}

// ── hints ────────────────────────────────────────────────────────────────────────────────────────────────────────

/// The head's hints (`ld_head`), the children's indices (the carry, F_val's run) given.
pub fn head_hints(w: &Head<'_>, children: [F128; 2]) -> Vec<(String, Vec<F128>)> {
    let (c, x) = (w.claim, w.exercise);
    let mut folds = fold_cells(x);
    folds.resize(16, zero());
    let mut prods = product_cells(x);
    prods.resize(4, zero());
    let mut att: Vec<F128> = leg_attempts(c).unwrap_or_default().into_iter().map(int).collect();
    att.resize(2, zero());
    let mut out = vec![
        ("ld_carry".to_string(), vec![children[0]]),
        ("ld_val".to_string(), vec![children[1]]),
        ("ld_fval".to_string(), w.val.fact_cells()),
        ("ld_anchor".to_string(), anchor_cells(c, x)),
        ("ld_nc".to_string(), vec![gp(x.folds.len() as u64)]),
        ("ld_folds".to_string(), folds),
        ("ld_prod".to_string(), prods),
    ];
    out.push(("ld_att".to_string(), att));
    out.push(("ld_aswap".to_string(), vec![int(u64::from(attempts_swapped(c)))]));
    out.push(("ld_az".to_string(), vec![int(u64::from(c.attempts.iter().all(|a| a.1 == 0)))]));
    // The owed digest's preimage past its key: the branch (as the carry's owed names it), E and P's legs' digest.
    let mut ow = vec![int(u64::from(branch_of(w.carry, c, x).unwrap_or(true)))];
    ow.extend(cells(&c.external_commitment));
    ow.extend(cells(&c.legs_digest));
    out.push(("ld_owed".to_string(), ow));
    out
}

/// The arm bits, in the guest's order: rv, ws, obj, terms, tp, era, bal, verdict.
fn arm(i: &Ingest) -> usize {
    match i {
        Ingest::Rv(_) => 0,
        Ingest::Ws { .. } => 1,
        Ingest::Obj { .. } => 2,
        Ingest::Terms { .. } => 3,
        Ingest::Tp { .. } => 4,
        Ingest::Era { .. } => 5,
        Ingest::Bal { .. } => 6,
        Ingest::Verdict(_) | Ingest::VerdictLost { .. } => 7,
    }
}

/// The fact an ingest takes (none for ERA).
pub fn fact_of(i: &Ingest) -> Option<D32> {
    Some(match i {
        Ingest::Rv(f) => f.fact(),
        Ingest::Ws { f, .. } => f.fact(),
        Ingest::Obj { f, .. } => f.fact(),
        Ingest::Terms { f, .. } => f.fact(),
        Ingest::Tp { f, .. } => f.fact(),
        Ingest::Era { .. } => return None,
        Ingest::Bal { f, .. } => f.fact(),
        Ingest::Verdict(f) | Ingest::VerdictLost { f, .. } => f.fact(),
    })
}

/// The economic kind's mark of the fact an ingest takes.
pub fn fact_mark(i: &Ingest) -> Option<u64> {
    Some(match i {
        Ingest::Rv(_) => rv::MARK,
        Ingest::Ws { .. } => ws::MARK,
        Ingest::Obj { .. } => 25,
        Ingest::Terms { .. } => 26,
        Ingest::Tp { .. } => 27,
        Ingest::Era { .. } => return None,
        Ingest::Bal { .. } => bl::MARK,
        Ingest::Verdict(_) | Ingest::VerdictLost { .. } => vd::MARK,
    })
}

/// An ingest node's hints (`ld_ingest`), the children's indices (the ladder state, the fact's run) given.
pub fn ingest_hints(i: &Ingest, prev: F128, fact: Option<F128>) -> Vec<(String, Vec<F128>)> {
    let mut bits = vec![zero(); 8];
    bits[arm(i)] = one();
    let mut out: Vec<(String, Vec<F128>)> =
        ["ld_irv", "ld_iws", "ld_iob", "ld_ite", "ld_itp", "ld_iera", "ld_ibal", "ld_ivd"].iter().zip(bits).map(|(n, b)| (n.to_string(), vec![b])).collect();
    out.push(("ld_prev".to_string(), vec![prev]));
    if let Some(x) = fact {
        out.push(("ld_fact".to_string(), vec![x]));
    }
    let bit = |b: bool| vec![int(u64::from(b))];
    match i {
        Ingest::Rv(f) => out.push(("ld_frv".to_string(), f.fact_cells())),
        Ingest::Ws { f, k, escrow, market } => {
            out.push(("ld_fws".to_string(), f.fact_cells()));
            out.push(("ld_wk".to_string(), vec![int(*k as u64)]));
            out.push(("ld_wesc".to_string(), bit(*escrow)));
            if !escrow {
                let (a, b, fee) = if f.branch == 0 { f.market.unwrap_or(([0; 32], [0; 32], 0)) } else { market.unwrap_or(([0; 32], [0; 32], 0)) };
                if f.branch != 0 {
                    let mut m = cells(&a).to_vec();
                    m.extend(cells(&b));
                    m.push(int(u64::from(fee)));
                    out.push(("ld_wmkt".to_string(), m));
                }
                out.push(("ld_wfee".to_string(), (0..14).map(|i| int(u64::from(fee >> i & 1))).collect()));
            }
        }
        Ingest::Obj { f, bal } => {
            out.push(("ld_fobj".to_string(), f.fact_cells()));
            out.push(("ld_ob".to_string(), bit(*bal)));
            if f.class == 3 {
                out.push(("ld_oam".to_string(), vec![int(f.amount)]));
            }
        }
        Ingest::Terms { f, vault, bal } => {
            out.push(("ld_fte".to_string(), f.fact_cells()));
            out.push(("ld_tv".to_string(), cells(vault).to_vec()));
            out.push(("ld_tb".to_string(), bit(*bal)));
        }
        Ingest::Tp { f, vault } => {
            out.push(("ld_ftp".to_string(), f.fact_cells()));
            out.push(("ld_pv".to_string(), cells(vault).to_vec()));
        }
        Ingest::Era { vault } => out.push(("ld_ev".to_string(), cells(vault).to_vec())),
        Ingest::Bal { f, list } => {
            out.push(("ld_fbal".to_string(), f.fact_cells()));
            let mut l: Vec<F128> = list.iter().flat_map(cells).collect();
            l.resize(2 * BMAX, zero());
            out.push(("ld_bl".to_string(), l));
            out.push(("ld_bm".to_string(), (0..BMAX).map(|j| int(u64::from(j < list.len()))).collect()));
        }
        Ingest::Verdict(f) => {
            out.push(("ld_fvd".to_string(), f.fact_cells()));
            out.push(("ld_vlost".to_string(), vec![zero()]));
        }
        Ingest::VerdictLost { f, release } => {
            out.push(("ld_fvd".to_string(), f.fact_cells()));
            out.push(("ld_vlost".to_string(), vec![one()]));
            out.push(("ld_vro".to_string(), release.clone()));
        }
    }
    out
}

/// The discharge's hints (`ld_disch`), the children's indices (the carry, the ladder's last state's node) given.
pub fn discharge_hints(children: [F128; 2]) -> Vec<(String, Vec<F128>)> {
    vec![("ld_dcarry".to_string(), vec![children[0]]), ("ld_dlad".to_string(), vec![children[1]])]
}

/// The bytes of a pre-balance or policy object's read (`obj::read_bytes`) from the ladder vector's `objs` list:
/// (class, address, bytes).
pub fn objs_of(b: &[u8]) -> Result<Vec<(u16, D32, Vec<u8>)>, Refused> {
    let n = u32::from_be_bytes(b.get(..4).ok_or("objs")?.try_into().expect("4")) as usize;
    let mut at = 4;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let k = u16::from_be_bytes(b.get(at..at + 2).ok_or("objs")?.try_into().expect("2"));
        let a: D32 = b.get(at + 2..at + 34).ok_or("objs")?.try_into().expect("32");
        let l = u32::from_be_bytes(b.get(at + 34..at + 38).ok_or("objs")?.try_into().expect("4")) as usize;
        let o = b.get(at + 38..at + 38 + l).ok_or("objs")?.to_vec();
        out.push((k, a, o));
        at += 38 + l;
    }
    if at != b.len() {
        return Err("objs: trailing bytes");
    }
    Ok(out)
}

/// The ladder vector's `tpols` list: (commit, policy bytes).
pub fn tpols_of(b: &[u8]) -> Result<Vec<(D32, Vec<u8>)>, Refused> {
    let n = u32::from_be_bytes(b.get(..4).ok_or("tpols")?.try_into().expect("4")) as usize;
    let mut at = 4;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let a: D32 = b.get(at..at + 32).ok_or("tpols")?.try_into().expect("32");
        let l = u32::from_be_bytes(b.get(at + 32..at + 36).ok_or("tpols")?.try_into().expect("4")) as usize;
        out.push((a, b.get(at + 36..at + 36 + l).ok_or("tpols")?.to_vec()));
        at += 36 + l;
    }
    if at != b.len() {
        return Err("tpols: trailing bytes");
    }
    Ok(out)
}

