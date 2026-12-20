//! The SoFi ladder (`guests/sofi_ladder.py`, mark 41, research build): what discharges a conditional carry (mark 18)
//! to owing nothing. The carry names, in its anchor (cells 14-15), the cells the ladder needs that the carry's own
//! statement does not hold: P* (F_val's FP_op less P's legs' elements), g^legs and P's legs' items, the exercise's DLV
//! folds, trader balances and cores' products, the computed leg's F_terms digest Dc (zeros without one) and F's
//! attempts' digest.
//!
//! Three kinds of node of the third program, each verifying two children and reading no bytes of its own:
//! - the head ([`head`]): the carry and F_val's whole run. It opens the anchor and F_val, holds F_val's identity to
//!   F's, F_val valid, and F_val's FP_op to P* times each leg's element (tag 2); it opens the DLV folds (every core's
//!   relationships g^0 or g^1, every core folding: piece 4's fold element (21, vault, g^0) per core), the cores'
//!   products (P_j per core) and Dc (F_terms opened: computed terms that decode, its query the release's outcome); it
//!   opens F's attempts over P's legs' vaults and says whether every attempt is zero.
//! - an ingest node ([`apply`]): the ladder state and one fact's whole run (F_rv, F_ws, F_obj, F_terms, F_tp, F_bal),
//!   or ERA's token verdict (no fact). Each multiplies piece 4's evidence elements the fact supplies into `acc`, and
//!   the objects and fact digests it requires or supplies into four products the discharge holds equal.
//! - the discharge ([`discharge`]): the carry and the ladder's last state. `acc` is F_val's FP_ev, the objects
//!   required are the objects supplied, the facts F_bal took are facts the ladder took, F_rv and F_bal were taken.
//!   It states the carry with owed zero when every attempt is zero, else owed `H(KAL || owed)` (AttemptLive, never
//!   zero).
//!
//! Cells (mark 42): the head also names every cell Core relies on for the position ([`required_cells`]) and starts
//! the cells owed (state cell 23) at the product of their elements; an ingest node taking F_cell's whole run
//! (`Ingest::Cell`) divides its element out; the discharge requires none owed. The fulfillment cell's and the verdict
//! cell's value ids are bound by tie elements ([`TIED_KINDS`]): the fact stating the value's entry id (F_claim's F's
//! envelope, `Ingest::Claim`; F_verdict's verdict, `Ingest::Verdict`) multiplies `(z + tie)` into the cells owed and
//! the cell's ingest divides `(z + tie)` of its value id out, so the discharge holds the two ids equal.
//!
//! Refusals: a cell whose leader holds earlier position-0 copies owes their values refused (F_cell's refusals owed,
//! each copy's value's entry id and leading bytes folded in arrival order, the value read once, by the cell reader).
//! Each is discharged by a refusal ingest of no child (`Ingest::Refusal`, `ld_refusal`) taken just before the cell:
//! the copy's id and head cell, the head no head of the cell kind's (`sofi_refusal_program`, `rf_refused`), folded into
//! state cells 36-37 as F_cell folds them, their kind in cell 35's g^8 term; the cell's ingest requires its refusals owed to be
//! exactly those, of its kind, then clears them. A refusal never counts as a cell's value: the cell's own F_cell still
//! binds the value Core accepts.
//!
//! The ladder state (mark 41, cells after mark and cell 1): 2 owed, 4 the anchor (the carry's, by which the
//! discharge finds it), 6 z, 7 al, 8 acc, 9 F_val's FP_ev, 10 g^branch, 11 F_val's outcome element, 12 P_0, 13 P_1,
//! 14 g^cores, 15 objects required, 16 supplied, 17 F_bal's facts (its list), 18 facts supplied, 19 F_rv taken, 20
//! F_bal taken, 21 every attempt zero, 22 g^legs, 23 the cells owed, 24 the balances digest, 26 G, 28 DevID, 30 the
//! carry's Dv, 32 the verdict taken, 33 the carry's claim (its cell-entry id, K_root's value), 35 the flags (packed:
//! the branch the carry states + g * the computed leg's verdict lost + g^2 * a verdict lost taken + g^8 * the refusals'
//! kind; see [`State::flags`]), 36 the refusals taken since the last cell.
//!
//! Cell 35 packs four values the state has no cell of its own for (the economic statement's 38 cells are shared with
//! V2): the branch bit (1 Realized: C_q's realize root; 0 Void: its void root), the computed leg's verdict lost bit
//! (its duel's label not the release's outcome), the signed verdict lost bit, and g^kind of the refusals taken (zero
//! for none). 1, g, g^2 and g^8..g^13 are distinct powers of a generator of the field, so independent over GF(2): every
//! node that reads the cell hints the four (`ld_flg`) and holds them to it, the bits bits and the kind zero or the one
//! its node names.
//!
//! The branch (Core's `resolve_position`, dsm/src/sofi/resolution.rs 603-637): the head opens the carry's owed digest
//! (`sofi_carry_program::owed`) to the branch it states. Both branches need every static fact (rungs 1, 2 and 4:
//! the parent's root, F_val Valid, F_rv Valid) and every cell the head names final, the attempt cells on this
//! exercise (rung 0's registration; rung 5's `storage_resolved`, `facts.rs` 520-521). A Release's verdict decides
//! between them (`VerdictStanding`, escrow.rs 410-423): on the release's outcome (`Ingest::Verdict`, Dv's) it permits
//! the consumption (rung 3, `consumed_route` 503-517: Realized); on another outcome (`Ingest::VerdictLost`) it is lost
//! (rung 5: Void). A computed leg's verdict is its duel's label (`ComputedCellRead::standing_for`, computed.rs
//! 1035-1064: a Withdraw settles `void`, a Start lets the match cell's occupant decide), which the carry's E64 holds
//! (the consumer, mark 36, states it beside the terms queried at the release's outcome): the head reads it, and it is
//! lost when it is not the release's outcome (cell 35's g term). The discharge holds the stated branch to them: Realized
//! with no verdict lost, Void with one.
use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
use crate::sofi_bal_program as bl;
use crate::sofi_carry_program as ca;
use crate::sofi_cell_program as sc;
use crate::sofi_claim_program as claim;
use crate::sofi_refusal_program as rf;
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
    out.extend(pair("LD_KCE", &h(sc::TAG_FACT, &[])));
    let list = |cs: Vec<F128>| format!("[{}]", cs.into_iter().map(literal).collect::<Vec<_>>().join(", "));
    out.insert("LD_NS_PLACEHOLDER".to_string(), list(CELL_NAMESPACES.iter().flat_map(|n| cells(blake3::hash(n).as_bytes())).collect()));
    out.insert("LD_TOW_PLACEHOLDER".to_string(), list(tag_cells(sc::TAG_OWED)));
    for (name, tag) in [
        ("LD_TRK", TAG_ROOT_KEY),
        ("LD_TPS", TAG_POSITION_SEED),
        ("LD_TFK", TAG_FUL_KEY),
        ("LD_TSC", crate::reference::TAG_SUCC_CELL_V2),
        ("LD_TSA", TAG_SUCC_ATTEMPT),
        ("LD_TSS", TAG_STORAGE_SEED),
        ("LD_TKS", crate::sofi_duel_program::TAG_START),
        ("LD_TST", TAG_START_SEED),
        ("LD_TMS", TAG_MATCH_SEED),
        ("LD_TVS", TAG_VERDICT_SEED),
    ] {
        out.insert(format!("{name}_PLACEHOLDER"), list(tag_cells(tag)));
    }
    out
}

/// A tag and its zero byte, zero-padded to whole cells, as the guest's `ld_th` takes it.
pub fn tag_cells(tag: &[u8]) -> Vec<F128> {
    let mut b = tag.to_vec();
    b.push(0);
    b.resize(b.len().div_ceil(16) * 16, 0);
    b.chunks(16).map(crate::program::cell).collect()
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

/// The computed leg's F_terms digest (Dc): the terms fact of the one computed escrow leg among `v`'s creations whose
/// consumer is held, zeros when there is none.
pub fn dc(v: &ca::Vaults) -> D32 {
    ca::dc_upto(v, v.creations.len())
}

/// The anchor's 26 cells: its key, P*, g^legs, P's legs' items (zeros for an absent second leg), the exercise's DLV
/// folds, trader balances and cores' products, Dc, F's attempts' digest.
pub fn anchor_cells(c: &claim::Resolved, x: &exercise::Resolved, dc: &D32) -> Vec<F128> {
    let mut v = cells(&h(TAG_ANCHOR, &[])).to_vec();
    v.push(ca::partial_fp_op(c, x));
    v.push(gp(c.legs.len() as u64));
    v.extend(ca::legs_cells(c));
    for d in [&x.dlv_folds, &x.balances, &x.core_products, dc, &c.attempts_digest] {
        v.extend(cells(d));
    }
    debug_assert_eq!(v.len(), 26);
    v
}

pub fn anchor(c: &claim::Resolved, x: &exercise::Resolved, dc: &D32) -> D32 {
    plain(&anchor_cells(c, x, dc))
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
    /// Cell 23: the cells still owed, the product of `(z + cell_element)` over the cells the head requires, divided by
    /// each cell an F_cell proves final (mark 42, `Ingest::Cell`); the discharge requires it to be one.
    pub cells: F128,
    /// Whether F_verdict was taken (cell 32; taken twice is not taken).
    pub vtaken: bool,
    /// The carry's claim's cell-entry id (cells 33-34, the carry's 30-31): F_claim's ingest is this claim's.
    pub claim: D32,
    /// The branch the carry states, opened from its owed digest (true Realized, false Void); cell 35's 1 term.
    pub realized: bool,
    /// A verdict on another outcome than the release's was taken (`VerdictStanding::Lost`; taken twice is not
    /// taken); cell 35's g^2 term.
    pub lost: bool,
    /// The computed leg's duel decides another label than the release's outcome (`VerdictStanding::Lost`,
    /// computed.rs 1035-1064), read by the head from the carry's E64; cell 35's g term.
    pub clost: bool,
    /// Cells 36-37: the refusals taken since the last cell, folded in arrival order as F_cell folds the refusals it
    /// owes (`sofi_cell_program::owed_digest`); zero for none. The next cell's ingest owes exactly these.
    pub refusals: D32,
    /// g^kind of the refusals taken (zero for none): every refusal the next cell takes is of its kind; cell 35's g^8
    /// term.
    pub rkind: F128,
}

impl State {
    /// The 36 cells after the mark and cell 1.
    pub fn cells(&self) -> Vec<F128> {
        let mut v = cells(&self.owed).to_vec();
        v.extend(cells(&self.anchor));
        v.extend([self.z, self.al, self.acc, self.fp_ev, self.gbranch, self.outcome]);
        v.extend(self.products);
        v.extend([self.gcores, self.r_obj, self.s_obj, self.r_bal, self.s_bal]);
        v.extend([int(u64::from(self.rv)), int(u64::from(self.bal)), int(u64::from(self.az)), self.glegs, self.cells]);
        for d in [&self.balances, &self.genesis, &self.device, &self.verdict] {
            v.extend(cells(d));
        }
        v.push(int(u64::from(self.vtaken)));
        v.extend(cells(&self.claim));
        v.push(self.flags());
        v.extend(cells(&self.refusals));
        debug_assert_eq!(v.len(), 36);
        v
    }

    /// Cell 35: realized + g clost + g^2 lost + g^8 rkind.
    pub fn flags(&self) -> F128 {
        int(u64::from(self.realized)) + gp(1) * int(u64::from(self.clost)) + gp(2) * int(u64::from(self.lost)) + gp(8) * self.rkind
    }

    /// The hint `ld_flg` a node reading cell 35 takes: realized, clost, lost, and 1 when a refusal's kind is held.
    pub fn flag_hint(&self) -> Vec<F128> {
        let bit = |b: bool| int(u64::from(b));
        vec![bit(self.realized), bit(self.clost), bit(self.lost), bit(self.rkind != zero())]
    }
}

/// What the head takes: the carry's statement, the claim and the exercise it was made of, F_val, the exercise's DLV
/// folds, the computed leg's F_terms (with Dc), and the carry's link products (its cells 26-27).
pub struct Head<'a> {
    pub carry: &'a ca::Carry,
    pub claim: &'a claim::Resolved,
    pub exercise: &'a exercise::Resolved,
    pub val: &'a vp::Resolved,
    pub dc_terms: Option<&'a tp::Resolved>,
    /// What the head needs beyond these to name the cells the position relies on.
    pub needs: &'a Needs,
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
    if k.anchor != anchor(c, x, &k.dc) {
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
    let mut acc = cells(&k.links)[0];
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
    let (mut s_obj, mut s_bal) = (one(), one());
    if k.dc != [0; 32] {
        let t = w.dc_terms.ok_or("Dc names an F_terms not held")?;
        if t.fact() != k.dc || !t.decodes || !t.computed {
            return Err("Dc is not computed terms that decode");
        }
        if v.branch != 2 || query_element(al, t) != v.outcome_element {
            return Err("the release's outcome is not the computed terms' query");
        }
        s_obj = z + esc_element(al, &t.address, &c.legs[0].vault_id);
        s_bal = z + bal_element(al, &k.dc);
    }
    let owed_cells = required_cells(w)?.iter().fold(one(), |p, n| p * (z + cell_element(al, &k.network, n)));
    let clost = computed_lost(w)?;
    match w.needs.claim_lost {
        Some(false) if clost => return Err("a computed verdict lost read as not lost (its label is not the release's outcome)"),
        Some(true) if !clost => return Err("a computed verdict read as lost on the release's own outcome"),
        _ => {}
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
        s_obj,
        r_bal: one(),
        s_bal,
        rv: false,
        bal: false,
        az: c.attempts.iter().all(|a| a.1 == 0),
        glegs: gp(c.legs.len() as u64),
        balances: x.balances,
        genesis: c.genesis,
        device: c.device,
        verdict: k.verdict,
        cells: owed_cells,
        vtaken: false,
        claim: k.claim,
        realized,
        lost: false,
        clost,
        refusals: [0; 32],
        rkind: zero(),
    })
}

/// Whether the computed leg's verdict is lost (`ComputedCellRead::standing_for`, computed.rs 1035-1064): the duel's
/// label, as E64 holds it, is not the release's outcome (Dc's query, held to F_val's outcome element). False without a
/// computed leg.
pub fn computed_lost(w: &Head<'_>) -> Result<bool, Refused> {
    if w.carry.dc == [0; 32] {
        return Ok(false);
    }
    let t = w.dc_terms.ok_or("Dc names an F_terms not held")?;
    let l = w.needs.label.as_ref().ok_or("a computed leg names its duel's label")?;
    Ok(ca::label_cells(l) != t.fact_cells()[10..15])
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
    /// F_cell (mark 42): a cell the position relies on, read Final.
    Cell(sc::Finality),
    /// A signed escrow leg's verdict (F_verdict, mark 43) on the release's outcome (Dv's).
    Verdict(vd::Resolved),
    /// A signed escrow leg's verdict on another outcome (`VerdictStanding::Lost`): its K_verdict with `release` (the
    /// release's outcome, four cells and g^len, as F_terms holds it) is Dv, and its outcome is not `release`.
    VerdictLost { f: vd::Resolved, release: Vec<F128> },
    /// The carry's claim (F_claim, mark 16), for F's envelope's entry id (the fulfillment cell's value).
    Claim(claim::Resolved),
    /// A refused copy the next cell's leader holds before its link (one of F_cell's refusals owed: its value's id and
    /// head), its head no head of the cell kind's; no fact, no child.
    Refusal(rf::Refusal),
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
        Ingest::Cell(f) => {
            let Some(kind) = cell_kind(&f.namespace) else {
                return Err("F_cell is of no cell kind the ladder reads");
            };
            if sc::owed_digest(&f.refused_owed) != s.refusals {
                return Err("F_cell owes refusals");
            }
            if s.rkind != zero() && s.rkind != gp(u64::from(kind)) {
                return Err("a refusal taken is of another cell kind");
            }
        }
        Ingest::Refusal(f) => {
            rf::refused_head(f.kind, &f.owed.head).map_err(|e| e.0)?;
            if s.rkind != zero() && s.rkind != gp(u64::from(f.kind)) {
                return Err("a refusal taken is of another cell kind");
            }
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
        Ingest::Claim(f) => {
            if f.claim_id != s.claim {
                return Err("F_claim is not the carry's claim");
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
        Ingest::Cell(f) => {
            // A namespace of no kind: the guest has no arm for it (the reference refuses it in `apply`).
            let kind = cell_kind(&f.namespace).unwrap_or(0);
            let tag = tie_tag(kind);
            let need = Need { kind, key: f.key, seed: f.seed, value: tag.is_none().then_some(f.value_id) };
            let tie = tag.map_or(one(), |t| z + tie_element(al, t, &f.value_id));
            n.cells = s.cells * ((z + cell_element(al, &f.set_id, &need)) * tie).inv();
            n.refusals = [0; 32];
            n.rkind = zero();
        }
        Ingest::Refusal(f) => {
            n.refusals = sc::owed_next(&s.refusals, &f.owed);
            n.rkind = gp(u64::from(f.kind));
        }
        Ingest::Verdict(f) => {
            n.vtaken = !s.vtaken;
            n.cells = s.cells * (z + tie_element(al, TAG_TIE_VERDICT, &f.entry_id));
        }
        Ingest::VerdictLost { f, .. } => {
            n.vtaken = !s.vtaken;
            n.lost = !s.lost;
            n.cells = s.cells * (z + tie_element(al, TAG_TIE_VERDICT, &f.entry_id));
        }
        Ingest::Claim(f) => n.cells = s.cells * (z + tie_element(al, TAG_TIE_FULFILLMENT, &f.envelope_id)),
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
    if s.cells != one() {
        return Err("the cells the position relies on are not those proven final (F_cell)");
    }
    // The branch, by Core's rule: Realized (rung 3) never with a verdict lost (signed or computed); Void (rung 5) only
    // with one.
    if s.realized && (s.lost || s.clost) {
        return Err("a carry stating Realized over a verdict lost (Core: Void, rung 5)");
    }
    if !s.realized && !s.lost && !s.clost {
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

// ── the cells the position relies on (mark 42's F_cell, `Ingest::Cell`) ─────────────────────────────────────────

/// The cell kinds, by index: the fulfillment cell `K_ful(q)`, the root cell `K_root(q)`, a leg's attempt cell, the
/// computed escrow's start and match cells, the signed escrow's verdict cell. Each is the namespace Core routes it in.
pub const CELL_NAMESPACES: [&[u8]; 6] = [
    b"DSM/sofi/fulfillment/v1",
    b"DSM/trader-economic-root-register-key/v1",
    b"DSM/sofi/succ-cell/v2",
    b"DSM/escrow/computed-start/v1",
    b"DSM/escrow/computed-match/v1",
    b"DSM/escrow/verdict-cell/v1",
];
pub const CELL_FULFILLMENT: u8 = 0;
pub const CELL_ROOT: u8 = 1;
pub const CELL_ATTEMPT: u8 = 2;
pub const CELL_START: u8 = 3;
pub const CELL_MATCH: u8 = 4;
pub const CELL_VERDICT: u8 = 5;
/// The kinds whose value id the head cannot name: their element carries zeros in its place, and a tie element binds
/// the value id instead ([`tie_element`], [`tie_tag`]):
/// - the fulfillment cell: its value is F's envelope, whose entry id F_claim (mark 16) states; `Ingest::Claim` (F_claim
///   of the carry's claim, K_root's value) multiplies `(z + tie(55, the envelope's id))` into the cells owed;
/// - the verdict cell: its value is the verdict, whose entry id F_verdict (mark 43) states; `Ingest::Verdict` (held to
///   Dv) multiplies `(z + tie(54, the verdict's id))`.
/// The cell's ingest divides `(z + tie)` of its own value id out besides its element (key, seed and set bound), so the
/// cells owed are one only when the fact's id is the cell's value id.
pub const TIED_KINDS: [u8; 2] = [CELL_FULFILLMENT, CELL_VERDICT];
/// The tie elements' tags: the verdict cell's, the fulfillment cell's.
pub const TAG_TIE_VERDICT: u64 = 54;
pub const TAG_TIE_FULFILLMENT: u64 = 55;

/// A tied kind's tag ([`TIED_KINDS`]).
pub fn tie_tag(kind: u8) -> Option<u64> {
    match kind {
        CELL_FULFILLMENT => Some(TAG_TIE_FULFILLMENT),
        CELL_VERDICT => Some(TAG_TIE_VERDICT),
        _ => None,
    }
}

/// A tie element: `horner(al, [tag, value id])`.
pub fn tie_element(al: F128, tag: u64, value: &D32) -> F128 {
    let mut e = vec![int(tag)];
    e.extend(cells(value));
    horner(al, &e)
}
/// A cell's element's tag, outside piece 4's and the ladder's other tags.
pub const TAG_CELL: u64 = 53;

pub const TAG_ROOT_KEY: &[u8] = b"DSM/trader-economic-root-register-key/v1";
pub const TAG_POSITION_SEED: &[u8] = b"DSM/economic/position-seed/v1";
pub const TAG_FUL_KEY: &[u8] = b"DSM/sofi/fulfillment/v1";
pub const TAG_SUCC_ATTEMPT: &[u8] = b"DSM/sofi/succ-attempt/v1";
pub const TAG_STORAGE_SEED: &[u8] = b"DSM/sofi/storage-seed/v4";
pub const TAG_START_SEED: &[u8] = b"DSM/escrow/computed-start-seed/v1";
pub const TAG_MATCH_SEED: &[u8] = b"DSM/escrow/computed-match-seed/v1";
pub const TAG_VERDICT_SEED: &[u8] = b"DSM/escrow/verdict-seed/v1";

/// The kind of a cell by its namespace.
pub fn cell_kind(namespace: &[u8]) -> Option<u8> {
    CELL_NAMESPACES.iter().position(|n| *n == namespace).map(|k| k as u8)
}

/// `K_root(q) = H(root-register-key ‖ G ‖ DevID ‖ u64be(q))` (Core's `economic_root_register_key`).
pub fn root_key(g: &D32, d: &D32, q: u64) -> D32 {
    h(TAG_ROOT_KEY, &[g, d, &q.to_be_bytes()])
}

/// `K_ful(q) = H(fulfillment ‖ G ‖ DevID ‖ u64be(q))` (Core's `fulfillment_register_key`).
pub fn ful_key(g: &D32, d: &D32, q: u64) -> D32 {
    h(TAG_FUL_KEY, &[g, d, &q.to_be_bytes()])
}

/// `s(q) = H(position-seed ‖ G ‖ DevID ‖ u64be(q) ‖ R_p)`: both position cells' seed (Core's `position_seed`).
pub fn position_seed(g: &D32, d: &D32, q: u64, root_prev: &D32) -> D32 {
    h(TAG_POSITION_SEED, &[g, d, &q.to_be_bytes(), root_prev])
}

/// `K^(a)` of a leg's vault at its parent root (Core's `successor_attempt_key`).
pub fn attempt_key(vault: &D32, parent_root: &D32, attempt: u64) -> D32 {
    let base = h(crate::reference::TAG_SUCC_CELL_V2, &[vault, parent_root]);
    if attempt == 0 { base } else { h(TAG_SUCC_ATTEMPT, &[&base, &attempt.to_be_bytes()]) }
}

/// `s_{v,n} = H(storage-seed/v4 ‖ v ‖ R_n)`: an attempt cell's seed (Core's `storage_seed`).
pub fn storage_seed(vault: &D32, parent_root: &D32) -> D32 {
    h(TAG_STORAGE_SEED, &[vault, parent_root])
}

/// One cell the ladder requires: its kind, key, seed and the value id it must hold (`None` for a tied kind).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Need {
    pub kind: u8,
    pub key: D32,
    pub seed: D32,
    pub value: Option<D32>,
}

/// What the head takes beyond the carry, the claim, the exercise, F_val and Dc to name the cells: the computed leg's
/// start and match cells' entry ids (the match's `None` after a Withdraw), which the carry's E64 (cell 27) holds; the
/// signed leg's terms, whose K_verdict and query the carry's Dv (cells 36-37) holds.
#[derive(Clone, Debug, Default)]
pub struct Needs {
    pub duel: Option<(D32, Option<D32>)>,
    pub signed: Option<tp::Resolved>,
    /// The computed leg's duel's label (`sofi_carry_program::pair_label` of its duel facts), which E64 holds.
    pub label: Option<Vec<u8>>,
    /// A prover's claim of the computed leg's lost bit (`ld_clost`) in place of the one the facts give: forged hints
    /// for a test to see the guest refuse them. None for an honest prover.
    pub claim_lost: Option<bool>,
}

/// The cell element (tag 53): g^kind, the pinned set's id, the key, the seed, the value id (zeros for a tied kind).
pub fn cell_element(al: F128, set: &D32, n: &Need) -> F128 {
    let mut e = vec![int(TAG_CELL), gp(u64::from(n.kind))];
    for d in [set, &n.key, &n.seed, &n.value.unwrap_or([0; 32])] {
        e.extend(cells(d));
    }
    horner(al, &e)
}

/// F_cell's 14 cells as `Plan::fact` hashes them: its key, the set's id, the namespace's plain BLAKE3, the key, the
/// seed, the value's entry id, the refusals owed (`sofi_cell_program::owed_digest`, zeros for none).
pub fn cell_fact_cells(f: &sc::Finality) -> Vec<F128> {
    let mut v = cells(&h(sc::TAG_FACT, &[])).to_vec();
    for d in [&f.set_id, blake3::hash(&f.namespace).as_bytes(), &f.key, &f.seed, &f.value_id, &sc::owed_digest(&f.refused_owed)] {
        v.extend(cells(d));
    }
    v
}

pub fn cell_fact(f: &sc::Finality) -> D32 {
    plain(&cell_fact_cells(f))
}

/// The computed leg's outcome element (E64, the carry's cell 27 factor): the vault, the duel's label (four cells and
/// g^len, `sofi_carry_program::label_cells`), K_start, the start's and match's entry ids.
pub fn e64(al: F128, vault: &D32, t: &tp::Resolved, label: &[u8], start: &D32, matched: &D32) -> F128 {
    let mut e = vec![int(ca::TAG_OUTCOME_ELEMENT)];
    e.extend(cells(vault));
    e.extend(ca::label_cells(label));
    for d in [&crate::sofi_duel_program::start_cell(&t.k_verdict), start, matched] {
        e.extend(cells(d));
    }
    horner(al, &e)
}

/// Every cell Core relies on for the position, with each comparison the head makes to name them, in the guest's
/// order: K_ful(q) and K_root(q) of the trader at q routed from the root before (the root cell holding the claim's
/// cell-entry id, cell 30); each leg's attempt cell at its attempt (holding the exercise, cell 16); for the computed
/// leg the start cell (K_start from the terms' K_match) and, after a Start, the match cell, their ids E64's (cell 27);
/// for the signed leg the verdict cell (K_verdict, Dv's).
pub fn required_cells(w: &Head<'_>) -> Result<Vec<Need>, Refused> {
    let (k, c) = (w.carry, w.claim);
    let [_, al] = cells(&k.manifest);
    let z = cells(&k.manifest)[0];
    let (g, d, q) = (&k.genesis, &k.device, k.position);
    let s = position_seed(g, d, q, &k.root_prev);
    let mut out = vec![
        Need { kind: CELL_FULFILLMENT, key: ful_key(g, d, q), seed: s, value: None },
        Need { kind: CELL_ROOT, key: root_key(g, d, q), seed: s, value: Some(k.claim) },
    ];
    let att = leg_attempts(c)?;
    for (l, a) in c.legs.iter().zip(att) {
        out.push(Need { kind: CELL_ATTEMPT, key: attempt_key(&l.vault_id, &l.parent_root, a), seed: storage_seed(&l.vault_id, &l.parent_root), value: Some(k.operation) });
    }
    let p2 = cells(&k.links)[1];
    if k.dc != [0; 32] {
        let t = w.dc_terms.ok_or("Dc names an F_terms not held")?;
        let (start, matched) = w.needs.duel.ok_or("a computed leg names its start and match cells")?;
        let label = w.needs.label.as_ref().ok_or("a computed leg names its duel's label")?;
        if p2 != z + e64(al, &c.legs[0].vault_id, t, label, &start, &matched.unwrap_or([0; 32])) {
            return Err("the start and match cells are not the carry's (E64)");
        }
        let ks = crate::sofi_duel_program::start_cell(&t.k_verdict);
        out.push(Need { kind: CELL_START, key: ks, seed: h(TAG_START_SEED, &[&ks]), value: Some(start) });
        if let Some(m) = matched {
            out.push(Need { kind: CELL_MATCH, key: t.k_verdict, seed: h(TAG_MATCH_SEED, &[&t.k_verdict]), value: Some(m) });
        }
    } else if p2 != one() {
        return Err("a computed leg's E64 without Dc");
    }
    if k.verdict != [0; 32] {
        let t = w.needs.signed.as_ref().ok_or("a signed leg names its verdict cell")?;
        if verdict_digest(t) != k.verdict {
            return Err("the verdict cell is not the carry's (Dv)");
        }
        out.push(Need { kind: CELL_VERDICT, key: t.k_verdict, seed: h(TAG_VERDICT_SEED, &[&t.k_verdict]), value: None });
    }
    Ok(out)
}

/// The head's hints for the cells (`ld_head`): the computed leg's start and match ids and whether it was withdrawn;
/// the signed leg's K_verdict, query cells and g^len.
pub fn cells_hints(w: &Head<'_>) -> Vec<(String, Vec<F128>)> {
    let mut out = vec![];
    if w.carry.dc != [0; 32] {
        let (s, m) = w.needs.duel.unwrap_or(([0; 32], None));
        let mut v = cells(&s).to_vec();
        v.extend(cells(&m.unwrap_or([0; 32])));
        out.push(("ld_cdid".to_string(), v));
        out.push(("ld_cwd".to_string(), vec![int(u64::from(m.is_none()))]));
        let l = w.needs.label.clone().unwrap_or_default();
        out.push(("ld_clab".to_string(), ca::label_cells(&l)));
        let lost = w.needs.claim_lost.unwrap_or_else(|| computed_lost(w).unwrap_or(false));
        out.push(("ld_clost".to_string(), vec![int(u64::from(lost))]));
    }
    let sg = w.carry.verdict != [0; 32];
    out.push(("ld_csg".to_string(), vec![int(u64::from(sg))]));
    if let (true, Some(t)) = (sg, w.needs.signed.as_ref()) {
        out.push(("ld_cver".to_string(), t.fact_cells()[8..15].to_vec()));
    }
    out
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
        ("ld_anchor".to_string(), anchor_cells(c, x, &w.carry.dc)),
        ("ld_nc".to_string(), vec![gp(x.folds.len() as u64)]),
        ("ld_folds".to_string(), folds),
        ("ld_prod".to_string(), prods),
        ("ld_dcb".to_string(), vec![int(u64::from(w.carry.dc != [0; 32]))]),
    ];
    if let Some(t) = w.dc_terms.filter(|_| w.carry.dc != [0; 32]) {
        out.push(("ld_dterms".to_string(), t.fact_cells()));
    }
    out.push(("ld_att".to_string(), att));
    out.push(("ld_aswap".to_string(), vec![int(u64::from(attempts_swapped(c)))]));
    out.push(("ld_az".to_string(), vec![int(u64::from(c.attempts.iter().all(|a| a.1 == 0)))]));
    // The owed digest's preimage past its key: the branch (as the carry's owed names it), E and P's legs' digest.
    let mut ow = vec![int(u64::from(branch_of(w.carry, c, x).unwrap_or(true)))];
    ow.extend(cells(&c.external_commitment));
    ow.extend(cells(&c.legs_digest));
    out.push(("ld_owed".to_string(), ow));
    out.extend(cells_hints(w));
    out
}

/// The arm bits, in the guest's order: rv, ws, obj, terms, tp, era, bal, cell, verdict, claim, refusal.
fn arm(i: &Ingest) -> usize {
    match i {
        Ingest::Rv(_) => 0,
        Ingest::Ws { .. } => 1,
        Ingest::Obj { .. } => 2,
        Ingest::Terms { .. } => 3,
        Ingest::Tp { .. } => 4,
        Ingest::Era { .. } => 5,
        Ingest::Bal { .. } => 6,
        Ingest::Cell(_) => 7,
        Ingest::Verdict(_) | Ingest::VerdictLost { .. } => 8,
        Ingest::Claim(_) => 9,
        Ingest::Refusal(_) => 10,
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
        Ingest::Cell(f) => cell_fact(f),
        Ingest::Verdict(f) | Ingest::VerdictLost { f, .. } => f.fact(),
        Ingest::Claim(f) => f.fact(),
        Ingest::Refusal(_) => return None,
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
        Ingest::Cell(_) => 42,
        Ingest::Verdict(_) | Ingest::VerdictLost { .. } => vd::MARK,
        Ingest::Claim(_) => 16,
        Ingest::Refusal(_) => return None,
    })
}

/// An ingest node's hints (`ld_ingest`), the children's indices (the ladder state, the fact's run) given.
pub fn ingest_hints(i: &Ingest, s: &State, prev: F128, fact: Option<F128>) -> Vec<(String, Vec<F128>)> {
    let mut bits = vec![zero(); 11];
    bits[arm(i)] = one();
    let mut out: Vec<(String, Vec<F128>)> =
        ["ld_irv", "ld_iws", "ld_iob", "ld_ite", "ld_itp", "ld_iera", "ld_ibal", "ld_ice", "ld_ivd", "ld_icl", "ld_irf"].iter().zip(bits).map(|(n, b)| (n.to_string(), vec![b])).collect();
    out.push(("ld_prev".to_string(), vec![prev]));
    if matches!(i, Ingest::Cell(_) | Ingest::Refusal(_)) {
        out.push(("ld_flg".to_string(), s.flag_hint()));
    }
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
        Ingest::Cell(f) => {
            out.push(("ld_fce".to_string(), cell_fact_cells(f)));
            out.push(("ld_cek".to_string(), vec![gp(u64::from(cell_kind(&f.namespace).unwrap_or(0)))]));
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
        Ingest::Claim(f) => out.push(("ld_fcl".to_string(), f.fact_cells())),
        Ingest::Refusal(f) => {
            out.push(("ld_rfk".to_string(), vec![gp(u64::from(f.kind))]));
            let mut rd = cells(&f.owed.id).to_vec();
            rd.push(f.owed.head_cell());
            out.push(("ld_rid".to_string(), rd));
            if f.owed.head.len() == 2 {
                out.push(("ld_rfd".to_string(), vec![int(rf::named_byte(&f.owed.head))]));
            }
        }
    }
    out
}

/// The discharge's hints (`ld_disch`), the ladder's last state and the children's indices (the carry, that state's
/// node) given.
pub fn discharge_hints(s: &State, children: [F128; 2]) -> Vec<(String, Vec<F128>)> {
    vec![
        ("ld_dcarry".to_string(), vec![children[0]]),
        ("ld_dlad".to_string(), vec![children[1]]),
        ("ld_flg".to_string(), s.flag_hint()),
        ("ld_drk".to_string(), vec![if s.rkind == zero() { one() } else { s.rkind }]),
    ]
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

