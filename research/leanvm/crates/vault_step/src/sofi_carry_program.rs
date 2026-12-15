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

use crate::facts::TAG_AUTHORITY;
use crate::history::{self, Entry, FixedWitness};
use crate::program::{cells, literal};
use crate::reference::{D32, h};
use crate::sofi_claim_program as claim;
use crate::sofi_exercise_program as exercise;
use crate::sofi_setups_program as setups;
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
    pub anchors: D32,
    pub manifest: D32,
    pub authority: D32,
    pub claim: D32,
    pub owed: D32,
    pub history: D32,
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
    v.resize(36, F128::new(0, 0));
    v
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
    if parent.history != p.history {
        return Err("the parent's history is not the one the setups were read under");
    }
    let a = &parent.authority;
    if a.genesis != c.genesis || a.device != c.device || a.key != c.key || a.network != p.network {
        return Err("the authority fact is not of F's key for this register");
    }
    if history::fold([0u8; 32], c.position, &parent.siblings) != parent.history {
        return Err("leaf q is not empty under the parent's history");
    }
    Ok(statement(c, x, s, parent, realized))
}

/// The statement the carry makes of these facts, checked or not (a test that forges a carry the guest refuses builds
/// its hints from this).
pub fn statement(
    c: &claim::Resolved,
    x: &exercise::Resolved,
    s: &setups::Resolved,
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
        anchors: parent.history,
        manifest: c.fulfillment_id,
        authority: parent.authority.fact(),
        claim: c.claim_id,
        owed: owed(realized, c, x),
        history,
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

/// The carry node's hints (`ca_carry`), the children's indices (the facts node, the setups' run) given.
pub fn hints(c: &claim::Resolved, s: &setups::Resolved, parent: &Parent, realized: bool, children: [F128; 2]) -> Vec<(String, Vec<F128>)> {
    let mut out = vec![
        ("ca_pair".to_string(), vec![children[0]]),
        ("ca_setups".to_string(), vec![children[1]]),
        ("ca_fsetups".to_string(), s.fact_cells()),
    ];
    out.push(("ca_history".to_string(), cells(&parent.history).to_vec()));
    out.push(("ca_fauth".to_string(), parent.authority.cells()));
    out.push(("ca_realized".to_string(), vec![F128::new(u64::from(realized), 0)]));
    for (name, v) in history::fixed_hints(c.position, &parent.siblings) {
        out.extend(v.into_iter().map(|e| (name.to_string(), e)));
    }
    out
}
