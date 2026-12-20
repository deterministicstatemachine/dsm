//! The SoFi conditional carry (`guests/sofi_carry.py`, mark 18, research build, design (b)): what a node of the
//! third program states of a conditional position q from three facts its children prove (F_claim, the exercise at
//! the first leg's attempt cell, the setups the validation fetches) and the trader's parent at p = q - 1 named by
//! its fields.
//!
//! The reference here, [`check`], is every comparison the guest makes, in the guest's order, and [`Carry`] the
//! statement it makes. Nothing of the second program is verified in the third: the parent (DSM Amendment A14, one
//! hop) is named by its root (C_q's void root), its history root and its authority fact, which acceptance compares
//! with the parent carry it checks beside this one. A carry exists only for a position Core resolves Realized or Void
//! (`sofi::resolution::effect_of`: Invalid installs nothing), so conformance and the validation's setup checks must
//! both be Valid. Which of Realized and Void, and the facts that decide it (each leg's attempt cell final on E for
//! Realized, the lost fact for Void, the rest of validation: policy objects, escrow terms, computed escrow), are the
//! ladder's: the carry owes them in `owed`, never zero, and acceptance takes no carry owing anything.
//!
//! Each leg's vault is bound to its creation (S1b, `vault_creation_interface.md` sections 2 and 2a) in the legs'
//! creations chain, one child a node, sized for Core's worst case (ROUTE_MAX_LEGS escrow legs): leg j's values node
//! (mark 32, [`values_cells`]) opens the values digest `X` with its preimage, the head's own fields, and checks the
//! genesis state generation zero, active and pinned to the network's set (what Core's genesis acceptance checks and the
//! creation step does not) and an escrow's class ([`check_creation`]); leg j's statement node (mark 33,
//! [`statement_cells`]) opens the creation step's statement `T` (the anchors of the owner's carry after the creation)
//! over it. A computed escrow leg owes its consumer (S1c) and has no statement node until one clears it. The carry
//! takes the chain's end, holds each leg's vault to `X`'s, and states `W` = the plain BLAKE3 of its key, the pinned set
//! and each leg's `T` (zeros for an absent second leg) as its witness: acceptance holds each `T` to the anchors of an
//! owner carry it verifies and the pinned set to the network's.

use crate::econ::TAG_SOFI_VALUES;
use crate::econ_sofi_program::TAG_SOFI_STATEMENT;
use crate::facts::TAG_AUTHORITY;
use crate::history::{self, Entry, FixedWitness};
use crate::program::{cells, literal};
use crate::reference::{D32, h};
use crate::sofi_claim_program as claim;
use crate::sofi_duel_program as dp;
use crate::sofi_exercise_program as exercise;
use crate::sofi_setups_program as setups;
use crate::sofi_terms_program as tp;
use crate::spx::PK_BYTES;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_carry.py");

const CONSTANTS: &str =
    "# ======================================================================== sofi carry: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi carry: functions";

/// The owed digest's key: `H(tag || 0)`.
pub const TAG_OWED: &[u8] = b"DSM/economic-proof/sofi-carry/owed/v1";

/// The creations digest's key: `H(tag || 0)`.
pub const TAG_CREATIONS: &[u8] = b"DSM/economic-proof/sofi-carry/creations/v1";

/// The trader's parent block's key: `H(tag || 0)`. The legs' creations chain carries the trader's parent carry's
/// network, G, DevID, root, authority fact and history as the plain BLAKE3 of this key and those twelve cells
/// ([`trader_parent_digest`]), its position in the clear.
pub const TAG_TRADER_PARENT: &[u8] = b"DSM/economic-proof/sofi-carry/trader-parent/v1";

/// The most legs a route has (Core's `ROUTE_MAX_LEGS`; validation finds a longer route Invalid).
pub const ROUTE_MAX_LEGS: usize = 2;

/// Why the carry has no proof.
pub type Refused = &'static str;

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("CA_KOWED", &h(TAG_OWED, &[])));
    out.extend(pair("CA_KAUTH", &h(TAG_AUTHORITY, &[])));
    out.extend(pair("CA_NET", &crate::facts::network(crate::facts::NETWORK)));
    out.extend(pair("CA_KCRE", &h(TAG_CREATIONS, &[])));
    out.extend(pair("CA_KPAR", &h(TAG_TRADER_PARENT, &[])));
    let tag = |t: &[u8]| {
        let mut d = [0u8; 32];
        d[..t.len()].copy_from_slice(t);
        d
    };
    out.extend(pair("CA_XM", &tag(TAG_SOFI_VALUES[1])));
    out.extend(pair("CA_XE", &tag(TAG_SOFI_VALUES[2])));
    out.extend(pair("CA_TS", &tag(TAG_SOFI_STATEMENT)));
    let mut kst = [0u8; 32];
    kst[..dp::TAG_START.len()].copy_from_slice(dp::TAG_START);
    out.extend(pair("CA_KST", &kst));
    for (name, l) in [("CA_LAW", LABEL_A), ("CA_LBW", LABEL_B), ("CA_LVD", LABEL_VOID)] {
        out.insert(format!("{name}_PLACEHOLDER"), literal(byte_cell(&l[..l.len().min(16)])));
    }
    out
}

/// The authority fact's preimage after its key (`facts::authority`): what the parent carry names as its authority
/// fact, opened by the carry so that F's key is the device key it proves.
#[derive(Clone, Debug)]
pub struct Authority {
    pub addr: D32,
    pub genesis: D32,
    pub device: D32,
    pub position: D32,
    pub network: D32,
    pub key: [u8; PK_BYTES],
    pub root_key: [u8; PK_BYTES],
    pub delegated_key: [u8; PK_BYTES],
    pub dd: D32,
    pub td: D32,
}

impl Authority {
    pub fn fact(&self) -> D32 {
        crate::facts::authority(
            &self.addr,
            &self.genesis,
            &self.device,
            &self.position,
            &self.network,
            &self.key,
            &self.root_key,
            &self.delegated_key,
            &self.dd,
            &self.td,
        )
    }

    /// The preimage's 28 cells, the key first, as the guest hashes them.
    pub fn cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_AUTHORITY, &[])).to_vec();
        for d in [&self.addr, &self.genesis, &self.device, &self.position, &self.network] {
            c.extend(cells(d));
        }
        for k in [&self.key, &self.root_key, &self.delegated_key] {
            c.extend(cells(&k[..32].try_into().expect("32")));
            c.extend(cells(&k[32..].try_into().expect("32")));
        }
        c.extend(cells(&self.dd));
        c.extend(cells(&self.td));
        c
    }
}

/// The trader's parent at p, named by its fields: its history root (positions 1 ..= p, the one the setups' claims are
/// read under, with leaf q empty) and the siblings of leaf q under it, and its authority fact.
#[derive(Clone, Debug)]
pub struct Parent {
    pub history: D32,
    pub siblings: FixedWitness,
    pub authority: Authority,
}

/// A leg's vault's creation as the owner's carry after it names it (`vault_creation_interface.md` 2 and 2a): the
/// values digest X's body (the read's, the head's own fields) and the step statement T's other fields.
#[derive(Clone, Debug)]
pub struct Creation {
    /// A market vault's (X's tag `m`, a 510-byte body) or an escrow vault's (`e`, 546 bytes).
    pub market: bool,
    pub body: Vec<u8>,
    /// T's fields other than G, D, the position and X, in T's order: root_prev, root, manifest, od, C, signed,
    /// successor_addr, authority_position, authority_addr, witness_addr.
    pub rest: [D32; 10],
    /// A computed escrow vault's consumer (S1c), without which its leg is not done.
    pub consumer: Option<Consumer>,
}

fn byte_cell(b: &[u8]) -> F128 {
    let mut p = [0u8; 16];
    p[..b.len()].copy_from_slice(b);
    F128::new(u64::from_le_bytes(p[..8].try_into().expect("8")), u64::from_le_bytes(p[8..].try_into().expect("8")))
}

impl Creation {
    /// The creation of the vault whose creating operation's head is `head` (its bytes from the tag, section 3), X's body
    /// laid out as the successor read lays it (`econ::sofi_values`), T's other fields given.
    pub fn of_head(head: &[u8], rest: [D32; 10]) -> Self {
        let v = crate::econ::sofi_values(head);
        let market = head.first() == Some(&crate::econ::OP_SOFI_VAULT_CREATE);
        let at = |from: usize, n: usize| &head[from..from + n];
        let body = if market {
            [at(9, 72), at(319, 80), at(479, 32), at(515, 32), at(81, 230), &v.leaf, &v.aux].concat()
        } else {
            [at(9, 72), at(319, 80), at(407, 32), &[0u8; 32], at(81, 230), at(403, 4), at(439, 32), &v.leaf, &v.aux].concat()
        };
        Self { market, body, rest, consumer: None }
    }

    fn at(&self, from: usize, n: usize) -> &[u8] {
        &self.body[from..from + n]
    }

    fn d32(&self, from: usize) -> D32 {
        self.at(from, 32).try_into().expect("32")
    }

    /// X: `H(tag_k || 0 || body_k)`.
    pub fn values(&self) -> D32 {
        h(TAG_SOFI_VALUES[if self.market { 1 } else { 2 }], &[&self.body])
    }

    /// T, the creation step's statement (`econ_sofi_program::sofi_statement`): what the owner's carry after the
    /// creation names as its anchors.
    pub fn statement(&self) -> D32 {
        let r = &self.rest;
        let x = self.values();
        h(
            TAG_SOFI_STATEMENT,
            &[self.at(0, 32), self.at(32, 32), self.at(64, 8), &r[0], &r[1], &r[2], &r[3], &x, &r[4], &r[5], &r[6], &r[7], &r[8], &r[9]],
        )
    }

    pub fn vault_id(&self) -> D32 {
        self.d32(72)
    }

    pub fn storage_set(&self) -> D32 {
        self.d32(388)
    }

    pub fn generation(&self) -> u64 {
        u64::from_be_bytes(self.at(420, 8).try_into().expect("8"))
    }

    pub fn status(&self) -> u16 {
        u16::from_be_bytes(self.at(444, 2).try_into().expect("2"))
    }

    /// Whether the body is laid out as the creation step builds X: its length the kind's, the genesis state's envelope
    /// VaultStateLeaf v1, its owner and position X's, its reserves the amounts (the guest takes each from one cell).
    fn laid_out(&self) -> bool {
        self.body.len() == if self.market { 510 } else { 546 }
            && self.at(216, 4) == [0, 0x4B, 0, 1]
            && self.at(220, 72) == self.at(0, 72)
            && self.at(428, 16) == self.at(136, 16)
    }

    /// X's cells as the guest holds them: `ca_vx` (cells 3 ..= 17: G, D, p, v, R_0, a, b, the funded commits) and
    /// `ca_vy` (cells 19 ..= 35: the three slots, the storage set, generation, status, an escrow's class and Y, the leaf
    /// value and the state leaf value).
    pub fn cells(&self) -> (Vec<F128>, Vec<F128>) {
        let mut x = Vec::new();
        for (from, n) in [(0, 32), (32, 32)] {
            x.extend(cells(&self.at(from, n).try_into().expect("32")));
        }
        x.push(byte_cell(self.at(64, 8)));
        for from in [72, 104] {
            x.extend(cells(&self.d32(from)));
        }
        x.push(byte_cell(self.at(136, 8)));
        x.push(byte_cell(self.at(144, 8)));
        for from in [152, 184] {
            x.extend(cells(&self.d32(from)));
        }
        let mut y = Vec::new();
        for from in [292, 324, 356, 388] {
            y.extend(cells(&self.d32(from)));
        }
        y.push(byte_cell(self.at(420, 8)));
        y.push(byte_cell(self.at(444, 2)));
        let tail = if self.market { 446 } else { 482 };
        if self.market {
            y.push(F128::new(0, 0));
            y.extend([F128::new(0, 0); 2]);
        } else {
            y.push(byte_cell(self.at(446, 4)));
            y.extend(cells(&self.d32(450)));
        }
        y.extend(cells(&self.d32(tail)));
        y.extend(cells(&self.d32(tail + 32)));
        (x, y)
    }
}

/// The legs' vaults' creations, in P's leg order, and the network's pinned storage set.
#[derive(Clone, Debug)]
pub struct Vaults {
    pub pinned: D32,
    pub creations: Vec<Creation>,
}

/// The creations digest W: the plain BLAKE3 of its key's cells, the pinned set and each leg's T (zeros for an absent
/// second leg).
pub fn creations_digest(v: &Vaults) -> D32 {
    let mut cs = cells(&h(TAG_CREATIONS, &[])).to_vec();
    cs.extend(cells(&v.pinned));
    for j in 0..ROUTE_MAX_LEGS {
        cs.extend(cells(&v.creations.get(j).map_or([0u8; 32], Creation::statement)));
    }
    plain(&cs)
}

/// An escrow's class and schema: signed (`EscrowTerms`) and computed (`ComputedEscrowTerms`).
pub const CLASS_SIGNED: [u8; 4] = [0x00, 0x63, 0x00, 0x01];
pub const CLASS_COMPUTED: [u8; 4] = [0x00, 0x67, 0x00, 0x02];

impl Creation {
    /// An escrow's class and schema (none for a market vault).
    pub fn class(&self) -> Option<[u8; 4]> {
        (!self.market).then(|| self.at(446, 4).try_into().expect("4"))
    }

    /// Whether this is a computed escrow vault (its consumer, S1c, is owed before its leg is done).
    pub fn computed(&self) -> bool {
        self.class() == Some(CLASS_COMPUTED)
    }

    /// An escrow's external commitment Y (zeros for a market vault).
    pub fn commitment(&self) -> D32 {
        if self.market { [0; 32] } else { self.d32(450) }
    }

    /// The genesis state's market slot: an escrow's terms address (the read holds all three slots to it).
    pub fn terms_address(&self) -> D32 {
        self.d32(292)
    }
}

/// The comparisons a leg's values node (mark 32) makes of its creation: X laid out as the creation step lays it, the
/// genesis state generation zero, active and pinned to the network's set (Core's genesis acceptance; the creation step
/// does not check these), an escrow's class signed or computed.
pub fn check_creation(cr: &Creation, pinned: &D32) -> Result<(), Refused> {
    if !cr.laid_out() {
        return Err("X is not laid out as a creation's values");
    }
    if cr.generation() != 0 {
        return Err("the vault's genesis is not generation zero (Core: NotGenerationZero)");
    }
    if cr.status() != 1 {
        return Err("the vault's genesis is not active (Core: NotActive)");
    }
    if cr.storage_set() != *pinned {
        return Err("the vault's genesis is not pinned to the network's set (Core: NotThePinnedSet)");
    }
    match cr.class() {
        None | Some(CLASS_SIGNED) | Some(CLASS_COMPUTED) => Ok(()),
        Some(_) => Err("an escrow's class is neither signed nor computed terms"),
    }
}

/// The comparisons the carry makes between P's legs and their vaults' creations (with the chain's: each creation
/// checked, no computed escrow's consumer left owed).
pub fn check_vaults(c: &claim::Resolved, v: &Vaults) -> Result<(), Refused> {
    if c.legs.is_empty() || c.legs.len() > ROUTE_MAX_LEGS {
        return Err("more legs than a route runs (Core: ROUTE_MAX_LEGS)");
    }
    if v.creations.len() != c.legs.len() {
        return Err("a leg without its vault's creation");
    }
    for (leg, cr) in c.legs.iter().zip(&v.creations) {
        check_creation(cr, &v.pinned)?;
        if cr.computed() {
            check_bind(cr)?;
        }
        if cr.vault_id() != leg.vault_id {
            return Err("a leg's vault is not its creation's");
        }
    }
    Ok(())
}

/// The legs' creations chain's cells (marks 32, 33 and 34) after their mark and cell 1 (zero), from cell 2: the setups'
/// fact, g^(legs done), the pinned set, the legs' vaults (the first `values` legs'), the done legs' T, then for a values
/// node its leg's pending values (whether its consumer is owed, X, X's G, D and p, an escrow's class, Y and terms
/// address), cells 28-31 z and al (F's identity's cells, `za`) and the link products of the computed legs done
/// ([`links`]), and for a values node the other two slots at 32-35; zeros after. A binding node (`bind`) states its
/// values node's cells with the consumer cleared and its leg's links in the products.
fn chain_cells(fact: &D32, za: [F128; 2], v: &Vaults, done: usize, values: usize, pending: Option<&Creation>, bind: bool) -> Vec<F128> {
    let z = F128::new(0, 0);
    let mut out = cells(fact).to_vec();
    out.push(crate::program::gp(done as u64));
    out.extend(cells(&v.pinned));
    for j in 0..ROUTE_MAX_LEGS {
        out.extend(cells(&if j < values { v.creations[j].vault_id() } else { [0; 32] }));
    }
    for j in 0..ROUTE_MAX_LEGS {
        out.extend(cells(&if j < done { v.creations[j].statement() } else { [0; 32] }));
    }
    if let Some(cr) = pending {
        out.push(F128::new(u64::from(cr.computed() && !bind), 0));
        out.extend(cells(&cr.values()));
        let (x, y) = cr.cells();
        out.extend_from_slice(&x[..5]);
        out.extend_from_slice(&y[10..13]);
        out.extend_from_slice(&y[..2]);
    }
    out.resize(26, z);
    out.extend(za);
    let upto = if bind { values } else { done };
    let (p1, p2) = links(za, &v.creations[..upto]);
    out.extend([p1, p2]);
    if let Some(cr) = pending {
        let (_, y) = cr.cells();
        out.extend_from_slice(&y[2..6]);
    }
    // Dc, the computed leg's F_terms digest: a statement node's at 32-33, a values or binding node's at 36-37 (a
    // values node's the legs' before it, a binding's its own leg's).
    let dc = dc_upto(v, if bind || pending.is_none() { upto.max(done) } else { done });
    if pending.is_none() {
        out.resize(30, z);
    } else {
        out.resize(34, z);
    }
    out.extend(cells(&dc));
    out.resize(36, z);
    out
}

/// Dc over the first `upto` legs: the F_terms digest of the computed leg among them whose consumer is held, zeros
/// when there is none.
pub fn dc_upto(v: &Vaults, upto: usize) -> D32 {
    v.creations[..upto.min(v.creations.len())]
        .iter()
        .find_map(|cr| if cr.computed() { cr.consumer.as_ref().map(|c| c.terms.fact()) } else { None })
        .unwrap_or([0; 32])
}

/// What leg `j`'s values node (mark 32, `ca_xnode`) states: the chain with legs before `j` done and leg `j`'s values
/// pending.
pub fn values_cells(fact: &D32, za: [F128; 2], v: &Vaults, j: usize) -> Vec<F128> {
    chain_cells(fact, za, v, j, j + 1, Some(&v.creations[j]), false)
}

/// What a computed leg `j`'s binding node (mark 34, `ca_bind`) states: its values node's cells, the consumer no longer
/// owed and the leg's links multiplied in.
pub fn bind_cells(fact: &D32, za: [F128; 2], v: &Vaults, j: usize) -> Vec<F128> {
    chain_cells(fact, za, v, j, j + 1, Some(&v.creations[j]), true)
}

/// What leg `j`'s statement node (mark 33, `ca_tnode`) states: the chain with legs `0 ..= j` done.
pub fn statement_cells(fact: &D32, za: [F128; 2], v: &Vaults, j: usize) -> Vec<F128> {
    chain_cells(fact, za, v, j + 1, j + 1, None, false)
}

/// Leg `j`'s values node's hints (`ca_xnode`), its child's index given (the setups' whole run for the first leg,
/// leg `j - 1`'s statement node after); the first leg's names z and al.
pub fn values_hints(v: &Vaults, za: [F128; 2], j: usize, child: F128) -> Vec<(String, Vec<F128>)> {
    let cr = &v.creations[j];
    let (x, y) = cr.cells();
    let mut out = vec![
        ("ca_xprev".to_string(), vec![child]),
        ("ca_vk".to_string(), vec![F128::new(u64::from(cr.market), 0)]),
        ("ca_vx".to_string(), x),
        ("ca_vy".to_string(), y),
        ("ca_vcomp".to_string(), vec![F128::new(u64::from(cr.computed()), 0)]),
    ];
    if j == 0 {
        out.push(("ca_pin".to_string(), cells(&v.pinned).to_vec()));
        out.push(("ca_zal".to_string(), za.to_vec()));
    }
    out
}

/// Leg `j`'s statement node's hints (`ca_tnode`), its child's index (leg `j`'s values node, or its binding node for a
/// computed leg) given.
pub fn statement_hints(v: &Vaults, j: usize, child: F128) -> Vec<(String, Vec<F128>)> {
    vec![("ca_tprev".to_string(), vec![child]), ("ca_vt".to_string(), v.creations[j].rest.iter().flat_map(cells).collect())]
}

// ── S1c: a computed escrow leg's consumer ───────────────────────────────────────────────────────────────────────

/// wildstate-duel's labels (no draw), as Core's `standing_for` compares them with a release's outcome.
pub const LABEL_A: &[u8] = b"a-wins";
pub const LABEL_B: &[u8] = b"b-wins";
pub const LABEL_VOID: &[u8] = b"void";

/// The outcome element's tag (S1c), outside piece 4's tags 1-21.
pub const TAG_OUTCOME_ELEMENT: u64 = 64;

/// A computed escrow leg's consumer: the facts its three nodes open (F_duel at the start cell, at the match cell after
/// a Start, F_terms of the vault's terms queried at the label they decide).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consumer {
    pub start: dp::Resolved,
    pub matched: Option<dp::Resolved>,
    pub terms: tp::Resolved,
}

/// The label a release against the vault is released along, from the duel facts as Core's
/// `ComputedCellRead::standing_for` decides it: a Withdraw at the start cell is `void`; a Start lets the match cell's
/// occupant decide (`a-wins` or `b-wins`), both naming one K_match; a match-cell fact counts for nothing without a
/// Start (`MatchReadBeforeStart`). Whether each is final at its cell is not here (the cells' readings).
pub fn pair_label(start: &dp::Resolved, matched: Option<&dp::Resolved>) -> Result<&'static [u8], Refused> {
    match (start.kind, matched) {
        (dp::Kind::Withdraw, None) => Ok(LABEL_VOID),
        (dp::Kind::Withdraw, Some(_)) => Err("a Withdraw settles the vault: no match fact beside it"),
        (dp::Kind::Start, None) => Err("a Start settles nothing by itself: the match cell decides"),
        (dp::Kind::Start, Some(m)) => {
            if !matches!(m.kind, dp::Kind::Transcript | dp::Kind::Equivocation) {
                return Err("the match cell's fact is not a match result");
            }
            if m.match_cell != start.match_cell {
                return Err("the match cell's fact names another match than the Start (Core: NotThisMatch)");
            }
            Ok(if m.winner == 0 { LABEL_A } else { LABEL_B })
        }
        (dp::Kind::Transcript | dp::Kind::Equivocation, _) => {
            Err("no match fact counts without a Start (Core: MatchReadBeforeStart)")
        }
    }
}

/// A label as the duel pair and the outcome element hold it: zero-padded to 64 bytes (four cells) and g^len.
pub fn label_cells(l: &[u8]) -> Vec<F128> {
    let mut b = [0u8; 64];
    b[..l.len()].copy_from_slice(l);
    let mut out: Vec<F128> = b.chunks(16).map(byte_cell).collect();
    out.push(crate::program::gp(l.len() as u64));
    out
}

/// The duel pair's cells (mark 35) after its mark and cell 1: K_match, K_start, the start's and the match's cell-entry
/// ids (zeros after a Withdraw), the label (four cells, g^len); zeros after.
pub fn duel_pair_cells(start: &dp::Resolved, matched: Option<&dp::Resolved>, label: &[u8]) -> Vec<F128> {
    let mut out = cells(&start.match_cell).to_vec();
    out.extend(cells(&dp::start_cell(&start.match_cell)));
    out.extend(cells(&start.entry_id));
    out.extend(cells(&matched.map_or([0; 32], |m| m.entry_id)));
    out.extend(label_cells(label));
    out.resize(36, F128::new(0, 0));
    out
}

/// Every comparison the consumer's two nodes make (the duel pair, then the consumer over F_terms), and the label.
///
/// The terms are queried at the release's outcome (the ladder's head holds their query to F_val's outcome element),
/// which need not be the label the duel facts decide: Core's `ComputedCellRead::standing_for` (computed.rs 1035-1064)
/// reads a release whose outcome is not the duel's label as `VerdictStanding::Lost` (rung 5, Void), and one whose
/// outcome is the label as `Final` (rung 3, Realized). The consumer states both, the label (cells 14-18, the outcome
/// element's) and the terms (Dc); the ladder decides the branch from them (`sofi_ladder_program::head`, `clost`).
pub fn check_consumer(c: &Consumer) -> Result<&'static [u8], Refused> {
    let label = pair_label(&c.start, c.matched.as_ref())?;
    let t = &c.terms;
    if !t.decodes || !t.computed {
        return Err("the vault's terms are not computed escrow terms that decode");
    }
    if t.k_verdict != c.start.match_cell {
        return Err("the duel facts name another match than the vault's terms (Core: NotThisCell)");
    }
    if t.recipient.is_none() {
        return Err("the label has no branch in the terms (Core: OutcomeHasNoBranch)");
    }
    Ok(label)
}

/// The consumer's cells (mark 36) after its mark and cell 1: the terms' address, the token, the duel pair's K_match,
/// K_start and entry ids, its label, the branch's recipient G and DevID; zeros after.
pub fn consumer_cells(c: &Consumer, label: &[u8]) -> Vec<F128> {
    let pair = duel_pair_cells(&c.start, c.matched.as_ref(), label);
    let mut out = cells(&c.terms.address).to_vec();
    out.extend(cells(&c.terms.token));
    out.extend_from_slice(&pair[..8]);
    out.extend_from_slice(&pair[8..13]);
    let (g, d) = c.terms.recipient.unwrap_or(([0; 32], [0; 32]));
    out.extend(cells(&g));
    out.extend(cells(&d));
    out.extend(cells(&c.terms.fact()));
    out.resize(36, F128::new(0, 0));
    out
}

/// The binding's comparisons (mark 34): the leg's vault a computed escrow vault, the terms' address its genesis
/// state's three slots, and its consumer's.
pub fn check_bind(cr: &Creation) -> Result<&'static [u8], Refused> {
    if !cr.computed() {
        return Err("a consumer bound to a leg that is no computed escrow vault");
    }
    let c = cr.consumer.as_ref().ok_or("a computed escrow leg without its consumer")?;
    let label = check_consumer(c)?;
    let (_, y) = cr.cells();
    for k in 0..3 {
        if d32_of(y[2 * k], y[2 * k + 1]) != c.terms.address {
            return Err("the terms read are not the ones the vault's slots name (Core: NonVerifyingObject)");
        }
    }
    Ok(label)
}

fn horner(al: F128, c: &[F128]) -> F128 {
    c.iter().rev().fold(F128::new(0, 0), |acc, &x| acc * al + x)
}

/// Piece 4's terms element of a computed leg's vault (`sofi_val_program::Ev::elements`, tag 17): the vault, g^1, the
/// token, the cell (K_match), 0, found, the recipient's G and DevID.
pub fn terms_element(al: F128, vault: &D32, c: &Consumer) -> F128 {
    let mut e = vec![F128::new(17, 0)];
    e.extend(cells(vault));
    e.push(crate::program::gp(1));
    e.extend(cells(&c.terms.token));
    e.extend(cells(&c.terms.k_verdict));
    e.push(F128::new(0, 0));
    e.push(F128::new(u64::from(c.terms.recipient.is_some()), 0));
    let (g, d) = c.terms.recipient.unwrap_or(([0; 32], [0; 32]));
    e.extend(cells(&g));
    e.extend(cells(&d));
    horner(al, &e)
}

/// The outcome element (tag 64): the vault, the label (four cells, g^len), K_start, the start's and the match's
/// cell-entry ids: what the ladder holds to the release's vault and outcome and to the cells' readings.
pub fn outcome_element(al: F128, vault: &D32, c: &Consumer, label: &[u8]) -> F128 {
    let mut e = vec![F128::new(TAG_OUTCOME_ELEMENT, 0)];
    e.extend(cells(vault));
    let pair = duel_pair_cells(&c.start, c.matched.as_ref(), label);
    e.extend_from_slice(&pair[8..13]);
    e.extend_from_slice(&pair[2..8]);
    horner(al, &e)
}

/// The chain's link products over `za` = (z, al): the product of (z + terms element) and of (z + outcome element) over
/// the computed legs among `done` whose consumer checks (1, 1 when there is none).
pub fn links(za: [F128; 2], done: &[Creation]) -> (F128, F128) {
    let [z, al] = za;
    let (mut p1, mut p2) = (F128::new(1, 0), F128::new(1, 0));
    for cr in done {
        if let (true, Some(c)) = (cr.computed(), &cr.consumer) {
            let label = pair_label(&c.start, c.matched.as_ref()).unwrap_or(LABEL_VOID);
            p1 = p1 * (z + terms_element(al, &cr.vault_id(), c));
            p2 = p2 * (z + outcome_element(al, &cr.vault_id(), c, label));
        }
    }
    (p1, p2)
}

/// The duel pair's hints (`ca_dpair`): the start's run's index and, after a Start, the match's.
pub fn duel_pair_hints(c: &Consumer, children: (F128, Option<F128>)) -> Vec<(String, Vec<F128>)> {
    let wd = c.start.kind == dp::Kind::Withdraw;
    let mut out = vec![
        ("ca_dwd".to_string(), vec![F128::new(u64::from(wd), 0)]),
        ("ca_dstart".to_string(), vec![children.0]),
        ("ca_fds".to_string(), c.start.fact_cells()),
    ];
    if let (Some(m), Some(ix)) = (&c.matched, children.1) {
        out.push(("ca_dmatch".to_string(), vec![ix]));
        out.push(("ca_fdm".to_string(), m.fact_cells()));
    }
    out
}

/// The consumer's hints (`ca_cons`): the duel pair's index and the terms' run's.
pub fn consumer_hints(c: &Consumer, children: [F128; 2]) -> Vec<(String, Vec<F128>)> {
    vec![
        ("ca_cpair".to_string(), vec![children[0]]),
        ("ca_cterms".to_string(), vec![children[1]]),
        ("ca_fterms".to_string(), c.terms.fact_cells()),
    ]
}

/// The binding's hints (`ca_bind`): the leg's values node's index and its consumer's.
pub fn bind_hints(children: [F128; 2]) -> Vec<(String, Vec<F128>)> {
    vec![("ca_bvalues".to_string(), vec![children[0]]), ("ca_bcons".to_string(), vec![children[1]])]
}

/// P's legs' items as the carry opens them (`ca_legs`): each leg's vault id, parent root and setup reference, zeros for
/// an absent second leg.
pub fn legs_cells(c: &claim::Resolved) -> Vec<F128> {
    let mut legs = Vec::new();
    for l in &c.legs {
        for d in [&l.vault_id, &l.parent_root, &l.setup_ref] {
            legs.extend(cells(d));
        }
    }
    legs.resize(6 * ROUTE_MAX_LEGS, F128::new(0, 0));
    legs
}

/// The carry's statement, the second program's carry layout (`claims::EconomicStatement`): position q, network, G,
/// DevID, the root before (the parent's), the root after, P's parent digest (claim_prev), the exercise's cell-entry
/// id (operation), the parent's history root (anchors), F's identity (manifest), the authority fact, the claim's
/// cell-entry id (claim), owed and the history root after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Carry {
    pub position: u64,
    pub network: D32,
    pub genesis: D32,
    pub device: D32,
    pub root_prev: D32,
    pub root: D32,
    pub claim_prev: D32,
    pub operation: D32,
    /// W, the legs' vaults' creations digest ([`creations_digest`]).
    pub witness: D32,
    pub anchors: D32,
    pub manifest: D32,
    pub authority: D32,
    /// The chain's link products (S1c, [`links`]) as cells 26 and 27.
    pub links: D32,
    /// The ladder's anchor (cells 14-15, `sofi_ladder_program::anchor`) and the Dc it holds (the computed leg's
    /// F_terms digest, zeros without one).
    pub anchor: D32,
    pub dc: D32,
    pub claim: D32,
    pub owed: D32,
    pub history: D32,
    /// Dv, a signed escrow leg's verdict digest (cells 36-37, the statement's `keys`;
    /// `sofi_ladder_program::verdict_digest`): what the chain's statement node states for a signed leg, zeros
    /// otherwise. The ladder holds it to the signed terms it takes.
    pub verdict: D32,
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The trader's parent block as the chain carries it: the plain BLAKE3 of [`TAG_TRADER_PARENT`]'s key and the
/// parent carry's network, G, DevID (cells 2-7), root (10-11), authority fact (24-25) and history (34-35).
pub fn trader_parent_digest(parent: &[F128]) -> D32 {
    let mut v = cells(&h(TAG_TRADER_PARENT, &[])).to_vec();
    v.extend_from_slice(&parent[2..8]);
    v.extend_from_slice(&parent[10..12]);
    v.extend_from_slice(&parent[24..26]);
    v.extend_from_slice(&parent[34..36]);
    plain(&v)
}

fn plain(cs: &[F128]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    for c in cs {
        hasher.update(&cell_bytes(c));
    }
    *hasher.finalize().as_bytes()
}

/// The owed digest: the plain BLAKE3 of its key's cells, whether the prover says Realized, E, the exercise's id, F's
/// attempts' digest and P's legs' digest: the facts the ladder must supply for this position.
pub fn owed(realized: bool, c: &claim::Resolved, x: &exercise::Resolved) -> D32 {
    let mut cs = cells(&h(TAG_OWED, &[])).to_vec();
    cs.push(F128::new(u64::from(realized), 0));
    for d in [&c.external_commitment, &x.exercise_id, &c.attempts_digest, &c.legs_digest] {
        cs.extend(cells(d));
    }
    plain(&cs)
}

/// Every comparison the carry makes between the three facts and the parent's fields, in the guest's order, and the
/// statement it then makes.
/// The comparisons the carry's facts node (mark 19) makes between F_claim and the exercise.
pub fn check_pair(c: &claim::Resolved, x: &exercise::Resolved) -> Result<(), Refused> {
    x.binds(c)?;
    if x.external_commitment != c.external_commitment {
        return Err("the exercise's E is not the claim's");
    }
    if x.trader_genesis != c.genesis || x.trader_device != c.device || x.trader_position != c.position {
        return Err("T° is not P's trader at q (Core: CoreIdentityMismatch)");
    }
    if x.trader_pre_root != c.void_root {
        return Err("T°'s pre-root is not C_q's void root (Core: VoidRootIsNotThePreRoot)");
    }
    if x.realize_root != c.realize_root {
        return Err("the fold's root is not C_q's realize root");
    }
    Ok(())
}

/// The cells the carry's facts node states (`ca_pair`), after its mark and q: the claim's id, G, DevID, F's identity,
/// the realize and void roots, P's parent digest, E, the legs' and attempts' digests, the key, the exercise's id, p
/// and the closure setups' fingerprint, g^(parent conditional); zeros after.
pub fn pair_cells(c: &claim::Resolved, x: &exercise::Resolved) -> Vec<F128> {
    let mut v = Vec::new();
    for d in [&c.claim_id, &c.genesis, &c.device, &c.fulfillment_id, &c.realize_root, &c.void_root, &c.parent_digest] {
        v.extend(cells(d));
    }
    for d in [&c.external_commitment, &c.legs_digest, &c.attempts_digest] {
        v.extend(cells(d));
    }
    v.extend(cells(&c.key[..32].try_into().expect("32")));
    v.extend(cells(&c.key[32..].try_into().expect("32")));
    v.extend(cells(&x.exercise_id));
    v.push(F128::new(c.precommit_position, 0));
    v.push(x.setups_fingerprint);
    v.push(crate::program::gp(u64::from(c.parent_conditional)));
    v.push(partial_fp_op(c, x));
    for d in [&x.dlv_folds, &x.balances, &x.core_products] {
        v.extend(cells(d));
    }
    debug_assert_eq!(v.len(), 36);
    v
}

/// F_val's FP_op less P's legs' elements (tag 2): `(z + E1) FP_op(exercise) (z + 11 + al b)`, with E1 piece 4's tag 1
/// element (`sofi_val_program::Op::elements`) from the claim and the exercise and b the exercise's parent bit (its
/// 47th cell), so F_val's member is the exercise's.
pub fn partial_fp_op(c: &claim::Resolved, x: &exercise::Resolved) -> F128 {
    let [z, al] = cells(&c.fulfillment_id);
    let mut e1 = vec![F128::new(1, 0)];
    for d in [&c.genesis, &c.device] {
        e1.extend(cells(d));
    }
    e1.push(F128::new(c.precommit_position, 0));
    for d in [&c.void_root, &c.set_id, &c.realize_root] {
        e1.extend(cells(d));
    }
    e1.push(crate::program::gp(x.witnesses));
    (z + horner(al, &e1)) * x.fp_op * (z + horner(al, &[F128::new(11, 0), F128::new(u64::from(x.parent_in_closure), 0)]))
}

/// The 32 bytes `cells` reads back to `(a, b)`.
pub fn d32_of(a: F128, b: F128) -> D32 {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&cell_bytes(&a));
    out[16..].copy_from_slice(&cell_bytes(&b));
    out
}

/// Every comparison the carry makes (both nodes), in the guest's order, and the statement it then makes.
pub fn check(
    c: &claim::Resolved,
    x: &exercise::Resolved,
    s: &setups::Resolved,
    vaults: &Vaults,
    parent: &Parent,
    realized: bool,
) -> Result<Carry, Refused> {
    check_pair(c, x)?;
    let p = &s.trader;
    if p.genesis != c.genesis || p.device != c.device || p.position != c.precommit_position || p.key != c.key {
        return Err("the fetch is not of P's trader");
    }
    if s.legs_digest != c.legs_digest {
        return Err("the setups are not the ones P's legs name");
    }
    let [z, al] = cells(&c.fulfillment_id);
    if p.z != z || p.al != al {
        return Err("the fingerprints' challenge is not F's identity");
    }
    if s.setups_fingerprint != x.setups_fingerprint {
        return Err("the closure setups' fingerprints differ");
    }
    if s.conformance_invalid || s.validation_invalid {
        return Err("an Invalid position has no carry");
    }
    // Core: the claim binds the canonical set of the committed network (economic/claim.rs 177, 234;
    // economic/peer_lineage.rs 1244), and a leg's vault state is pinned to P's set (sofi/validation.rs 2804).
    if p.network != vaults.pinned {
        return Err("the setups' network is not the chain's pinned set");
    }
    check_vaults(c, vaults)?;
    if parent.history != p.history {
        return Err("the parent's history is not the one the setups were read under");
    }
    let a = &parent.authority;
    if a.genesis != c.genesis
        || a.device != c.device
        || a.key != c.key
        || a.network != crate::facts::network(crate::facts::NETWORK)
    {
        return Err("the authority fact is not of F's key for this register");
    }
    if history::fold([0u8; 32], c.position, &parent.siblings) != parent.history {
        return Err("leaf q is not empty under the parent's history");
    }
    Ok(statement(c, x, s, vaults, parent, realized))
}

/// The statement the carry makes of these facts, checked or not (a test that forges a carry the guest refuses builds
/// its hints from this).
pub fn statement(
    c: &claim::Resolved,
    x: &exercise::Resolved,
    s: &setups::Resolved,
    vaults: &Vaults,
    parent: &Parent,
    realized: bool,
) -> Carry {
    let p = &s.trader;
    let root = if realized { c.realize_root } else { c.void_root };
    let entry = Entry { network: p.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim_id, root };
    let history = history::fold(history::leaf(&entry), c.position, &parent.siblings);
    Carry {
        position: c.position,
        network: p.network,
        genesis: c.genesis,
        device: c.device,
        root_prev: c.void_root,
        root,
        claim_prev: c.parent_digest,
        operation: x.exercise_id,
        witness: creations_digest(vaults),
        anchors: parent.history,
        manifest: c.fulfillment_id,
        authority: parent.authority.fact(),
        links: {
            let (p1, p2) = links(cells(&c.fulfillment_id), &vaults.creations);
            d32_of(p1, p2)
        },
        anchor: crate::sofi_ladder_program::anchor(c, x, &dc_upto(vaults, vaults.creations.len())),
        dc: dc_upto(vaults, vaults.creations.len()),
        claim: c.claim_id,
        owed: owed(realized, c, x),
        history,
        verdict: [0; 32],
    }
}

/// The facts node's hints (`ca_pair`), the children's indices (F_claim's run, the exercise's) given.
pub fn pair_hints(c: &claim::Resolved, x: &exercise::Resolved, children: [F128; 2]) -> Vec<(String, Vec<F128>)> {
    vec![
        ("ca_claim".to_string(), vec![children[0]]),
        ("ca_exercise".to_string(), vec![children[1]]),
        ("ca_fclaim".to_string(), c.fact_cells()),
        ("ca_fexercise".to_string(), x.fact_cells()),
    ]
}

/// The carry node's hints (`ca_carry`), the children's indices (the facts node, the end of the legs' creations chain)
/// given.
pub fn hints(
    c: &claim::Resolved,
    s: &setups::Resolved,
    parent: &Parent,
    realized: bool,
    children: [F128; 2],
) -> Vec<(String, Vec<F128>)> {
    let mut out = vec![("ca_pair".to_string(), vec![children[0]]), ("ca_chain".to_string(), vec![children[1]])];
    out.push(("ca_fsetups".to_string(), s.fact_cells()));
    out.push(("ca_legs".to_string(), legs_cells(c)));
    out.push(("ca_history".to_string(), cells(&parent.history).to_vec()));
    out.push(("ca_fauth".to_string(), parent.authority.cells()));
    out.push(("ca_realized".to_string(), vec![F128::new(u64::from(realized), 0)]));
    for (name, v) in history::fixed_hints(c.position, &parent.siblings) {
        out.extend(v.into_iter().map(|e| (name.to_string(), e)));
    }
    out
}
