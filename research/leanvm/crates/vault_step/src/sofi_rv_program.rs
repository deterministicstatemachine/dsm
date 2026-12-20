//! SoFi route validation (piece 8 of V3's port of `sofi::validation`, research build): `RouteValidation(P, G, E)`, the
//! binary verdict `sofi::validation::route_validation` hands the resolution ladder, and conformance item 6
//! (`SetupRegistered` for every leg). [`rule`] is Core's, checked against Core's `route_validation` on every row of
//! `reserve_vectors/vectors/sofi_rv.bin`; [`walk`] gives the program's hints (`guests/sofi_rv.py`, mark 40); and
//! [`Resolved::fact`] is what the program states.
//!
//! What Core decides, and where this piece takes it from:
//! - `route_validation` is `validate` folded to Valid or Invalid: an Invalid note anywhere makes it Invalid, whatever
//!   is missing (`Verdict`); with nothing Invalid, anything missing is no verdict (the acquisition layer fetches); else
//!   Valid. Its notes come from three places, each a fact another proof states, taken here as an element:
//!   - tag 1, (valid, reason): piece 4's F_val (mark 30), every note but each leg's `setup_valid` (`validate`'s own
//!     checks after the setups never read a setup), `ParentReferenceNotInClosure` among them over the parent bit;
//!   - tag 2, (g^legs, conformance bit, validation bit): the setups' fact (mark 21). Its validation bit is set only by
//!     a genuine `setup_valid` Invalid (another trader, vault or key, or another claim than the one accepted at the
//!     setup's position), and clear means every leg's `setup_valid` holds only beside a clear conformance bit: a leg
//!     whose setup is not before P (conformance item 7) has no claim read, so its `setup_valid` is not known here;
//!   - tag 3, (member): whether `𝒞_E^pre` carries P's parent reference (Core's `ParentReferenceNotInClosure`): the
//!     exercise reader's parent bit (mark 20, F_ex's 47th cell), the bit piece 4 takes as its tag-11 element.
//! - Item 6 (`SetupRegistered(ρ)` for every leg: Valid, or the setup still missing; never Invalid) holds whenever the
//!   setups' fact exists: mark 21 states it only for a fetch whose every leg's setup is recognized under its
//!   reference (verified there, or carried by the closure and verified by the exercise reader).
//! - Item 5 (for every attempt above zero, `K^(a-1)` permanently resolved) waits on the owner's decision on
//!   AttemptLive. The statement holds its cell at zero; its fact enters there.
use crate::program::{cells, gp};
use crate::reference::{D32, h};
use crate::sofi_claim_program as cp;
use crate::sofi_setups_program as sp;
use crate::sofi_val_program::{self as vp, fingerprint, horner};
use primitives::field::F128;
use std::collections::BTreeMap;

pub type Refused = &'static str;

/// What the setups' fact (mark 21) states that route validation reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setups {
    pub legs: u64,
    pub conformance_invalid: bool,
    pub validation_invalid: bool,
}

/// The facts route validation is folded from, each present when the prover takes it: F_val's (valid, reason), the
/// setups' bits, and whether the closure carries P's parent reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RvIn {
    pub val: Option<(bool, u8)>,
    pub setups: Option<Setups>,
    pub member: Option<bool>,
}

impl RvIn {
    /// Whether a fact taken says Invalid.
    fn invalid(&self) -> bool {
        self.val.is_some_and(|(v, _)| !v) || self.setups.is_some_and(|s| s.validation_invalid) || self.member == Some(false)
    }

    /// Whether every fact is taken and says Valid.
    fn valid(&self) -> bool {
        self.val.is_some_and(|(v, _)| v)
            && self.setups.is_some_and(|s| !s.conformance_invalid && !s.validation_invalid)
            && self.member == Some(true)
    }
}

/// Core's route validation over the facts: `Some(true)` Valid, `Some(false)` Invalid, `None` no verdict.
pub fn rule(x: &RvIn) -> Option<bool> {
    if x.invalid() {
        Some(false)
    } else if x.valid() {
        Some(true)
    } else {
        None
    }
}

/// Whether the statement carries conformance item 6: the setups' fact is taken.
pub fn item6(x: &RvIn) -> bool {
    x.setups.is_some()
}

fn int(v: u64) -> F128 {
    F128::new(v, 0)
}

impl RvIn {
    /// The elements taken, each `horner(al, [tag, ..cells])`: (1, valid, reason), (2, g^legs, conformance bit,
    /// validation bit), (3, member).
    pub fn elements(&self, al: F128) -> Vec<F128> {
        let mut out = vec![];
        if let Some((v, r)) = self.val {
            out.push(horner(al, &[int(1), int(u64::from(v)), int(u64::from(r))]));
        }
        if let Some(s) = self.setups {
            out.push(horner(al, &[int(2), gp(s.legs), int(u64::from(s.conformance_invalid)), int(u64::from(s.validation_invalid))]));
        }
        if let Some(m) = self.member {
            out.push(horner(al, &[int(3), int(u64::from(m))]));
        }
        out
    }
}

// ── a row of the vector ─────────────────────────────────────────────────────────────────────────────────────────

/// The network the rows' histories are of.
pub const NETWORK: D32 = [0x4E; 32];
/// The rows' histories hold positions 1 .. LAST.
const LAST: u64 = 5;

/// One row of `sofi_rv.bin`, its facts as the other pieces' references state them.
#[derive(Clone, Debug)]
pub struct Row {
    /// F's identity (z, al its cells).
    pub fid: D32,
    pub input: RvIn,
    /// Piece 4's outcome, mark 21's read, as their references give them.
    pub val: vp::Outcome,
    pub setups: Result<sp::Resolved, Refused>,
    /// Core's: `route_validation` (`valid`, `invalid`, `incomplete: ..`), `validate`'s first reason, conformance item
    /// 6 (`valid` or `missing`), `fulfillment_conformance`.
    pub verdict: String,
    pub reason: String,
    pub item6: String,
    pub conformance: String,
}

fn leaf_root(c: &[u8]) -> Result<D32, Refused> {
    if sp::is_sofi_claim(c) {
        Ok(cp::resolve(c)?.realize_root)
    } else {
        Ok(crate::econ::claim(c).map_err(|_| "a claim that does not decode")?.0.root)
    }
}

/// The setups fetch of a row: P's fields from its claim, each leg's fetched setup, the claim the lineage accepted at
/// each setup's position under a history of positions 1 .. LAST holding it. `None` when a leg's setup was not fetched.
pub fn fetch(f: &BTreeMap<&str, &[u8]>, name: &str) -> Result<Option<(sp::Trader, Vec<sp::LegFetch>)>, Refused> {
    let g = |k: String| f.get(format!("{name}_{k}").as_str()).copied().ok_or("a field the row does not have");
    let c = cp::resolve(g("claim".into())?)?;
    let n = u32::from_be_bytes(g("legs".into())?.try_into().map_err(|_| "a u32")?) as usize;
    if c.legs.len() != n {
        return Err("the claim's legs are not the row's");
    }
    let mut held: Vec<(u64, Vec<u8>)> = vec![];
    for i in 0..n {
        held.push((u64::from_be_bytes(g(format!("setup_pos{i}"))?.try_into().map_err(|_| "a u64")?), g(format!("setup_claim{i}"))?.to_vec()));
    }
    let mut t = crate::history::Fixed::default();
    for q in 1..=LAST {
        let (claim, root) = match held.iter().find(|(p, b)| *p == q && !b.is_empty()) {
            Some((_, b)) => (h(crate::econ::TAG_CELL_ENTRY, &[b]), leaf_root(b)?),
            None => (h(b"another claim", &[&q.to_be_bytes()]), [q as u8; 32]),
        };
        t.append(&crate::history::Entry { network: NETWORK, genesis: c.genesis, device: c.device, position: q, claim, root });
    }
    let [z, al] = cells(&c.fulfillment_id);
    let p = sp::Trader { network: NETWORK, genesis: c.genesis, device: c.device, position: c.precommit_position, key: c.key, history: t.root(), z, al };
    let mut legs = vec![];
    for (i, l) in c.legs.iter().enumerate() {
        let setup = g(format!("setup{i}"))?;
        if setup.is_empty() {
            return Ok(None);
        }
        let (pos, claim) = &held[i];
        legs.push(sp::LegFetch {
            vault_id: l.vault_id,
            parent_root: l.parent_root,
            setup: setup.to_vec(),
            claim: Some(claim.clone()).filter(|c| !c.is_empty()),
            siblings: if *pos <= LAST { t.siblings(*pos) } else { vec![] },
            closure: g(format!("closure{i}"))? == [1],
        });
    }
    Ok(Some((p, legs)))
}

/// A row: F_val's outcome by piece 4's reference over `{row}_in` and `{row}_ev`, the setups' fact by mark 21's over the
/// fetch, the membership the parent bit piece 4 takes (`Op::member`, the row's `member`).
pub fn row(f: &BTreeMap<&str, &[u8]>, name: &str) -> Result<Row, Refused> {
    let g = |k: &str| f.get(format!("{name}_{k}").as_str()).copied().ok_or("a field the row does not have");
    let s = |k: &str| -> Result<String, Refused> { String::from_utf8(g(k)?.to_vec()).map_err(|_| "not UTF-8") };
    let fid = cp::resolve(g("claim")?)?.fulfillment_id;
    let op = vp::op_of(g("in")?, g("member")? == [1])?;
    let val = vp::rule(&op, &vp::ev_of(g("ev")?)?);
    let setups = match fetch(f, name)? {
        Some((p, legs)) => sp::resolve(&p, &legs),
        None => Err("a leg's setup was not fetched"),
    };
    let input = RvIn {
        val: match val {
            vp::Outcome::Valid => Some((true, 0)),
            vp::Outcome::Invalid(c) => Some((false, c)),
            vp::Outcome::Missing => None,
        },
        setups: setups.as_ref().ok().map(|r| Setups { legs: r.legs, conformance_invalid: r.conformance_invalid, validation_invalid: r.validation_invalid }),
        member: Some(op.member),
    };
    Ok(Row { fid, input, val, setups, verdict: s("verdict")?, reason: s("reason")?, item6: s("item6")?, conformance: s("conformance")? })
}

// ── the program (`guests/sofi_rv.py`, mark 40) ──────────────────────────────────────────────────────────────────

pub use crate::successor_seg_program::Streams;

pub const SOURCE: &str = include_str!("../../../guests/sofi_rv.py");

const CONSTANTS: &str = "# ======================================================================== sofi rv: constants";
const FUNCTIONS: &str = "# ======================================================================== sofi rv: functions";

/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-rv/v1";
/// The digest the one segment states it starts from.
pub const TAG_START: &[u8] = b"DSM/economic-proof/sofi-rv/start/v1";
/// The economic kind's mark.
pub const MARK: u64 = 40;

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
        [(format!("{name}0_PLACEHOLDER"), crate::program::literal(a)), (format!("{name}1_PLACEHOLDER"), crate::program::literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("RV_START", &h(TAG_START, &[])));
    out.extend(pair("RV_KFACT", &h(TAG_FACT, &[])));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the validation program's
/// source with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = vp::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> isa::Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the route validation program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// What the program states: F's identity's cells (z, al), the verdict (Valid true), item 6, FP_in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub z: F128,
    pub al: F128,
    pub valid: bool,
    pub item6: bool,
    pub fp_in: F128,
}

impl Resolved {
    /// F_rv's 8 cells: the key, z, al, the verdict (1 Valid, 0 Invalid), item 6 (1 held for every leg, 0 not stated),
    /// item 5 (0: AttemptLive pending), FP_in.
    pub fn fact_cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        c.extend([self.z, self.al, int(u64::from(self.valid)), int(u64::from(self.item6)), int(0), self.fp_in]);
        c
    }

    /// F_rv: the plain BLAKE3 of its cells' bytes.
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

/// The segment's statement cells: 40, 0, the start digest, the fact, first, last.
pub fn statement(fact: &D32) -> [F128; 8] {
    let ([i0, i1], [o0, o1]) = (cells(&h(TAG_START, &[])), cells(fact));
    [int(MARK), int(0), i0, i1, o0, o1, int(1), int(1)]
}

/// A forged hint, for the refusal tests. Each is a hint the program must refuse by a constraint:
/// - `Drop(k)`: fact k (1 F_val, 2 the setups, 3 the membership) not taken, its cells zeroed, where the rest gives no
///   verdict (a Valid without every fact, or an Invalid's only source hidden);
/// - `Ghost(k)`: fact k not taken but its cells left as the fact's;
/// - `NotABit(k)`: the k-th bit hint (p1, p2, p3, valid, conformance, validation, member) given as 2;
/// - `Reason`: a valid F_val stated with a nonzero reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forge {
    Drop(u8),
    Ghost(u8),
    NotABit(usize),
    Reason,
}

/// The hints `x` gives with F's identity `fid` (z, al its cells), and what the program states over them. With a forge
/// (refusal tests only) the hints are forged and the statement is what the program would state over them were they
/// accepted (the verdict Valid when nothing taken says Invalid), so the refusal is a constraint's.
pub fn walk(x: &RvIn, fid: &D32, forge: Option<Forge>) -> (Streams, Resolved) {
    let [z, al] = cells(fid);
    let mut taken = *x;
    match forge {
        Some(Forge::Drop(1)) => taken.val = None,
        Some(Forge::Drop(2)) => taken.setups = None,
        Some(Forge::Drop(_)) => taken.member = None,
        _ => {}
    }
    let (val, setups, member) = (taken.val, taken.setups, taken.member);
    let mut v = [int(0), int(0)];
    let mut s = [int(0); 3];
    let mut m = int(0);
    if let Some((ok, r)) = val {
        v = [int(u64::from(ok)), int(u64::from(r))];
    }
    if let Some(st) = setups {
        s = [gp(st.legs), int(u64::from(st.conformance_invalid)), int(u64::from(st.validation_invalid))];
    }
    if let Some(mb) = member {
        m = int(u64::from(mb));
    }
    let mut p = [int(u64::from(val.is_some())), int(u64::from(setups.is_some())), int(u64::from(member.is_some()))];
    match forge {
        Some(Forge::Ghost(k)) => {
            p[usize::from(k) - 1] = int(0);
            taken = RvIn { val: if k == 1 { None } else { taken.val }, setups: if k == 2 { None } else { taken.setups }, member: if k == 3 { None } else { taken.member } };
        }
        Some(Forge::NotABit(k)) => {
            let two = int(2);
            match k {
                0..=2 => p[k] = two,
                3 => v[0] = two,
                4 => s[1] = two,
                5 => s[2] = two,
                _ => m = two,
            }
        }
        Some(Forge::Reason) => v[1] = int(7),
        _ => {}
    }
    let mut w = Streams::default();
    w.push("rv_n", vec![z, al, p[0], p[1], p[2]]);
    w.push("rv_v", v.to_vec());
    w.push("rv_s", s.to_vec());
    w.push("rv_m", vec![m]);
    let valid = match forge {
        None => rule(&taken) == Some(true),
        Some(_) => !taken.invalid(),
    };
    let resolved = Resolved { z, al, valid, item6: item6(&taken), fp_in: fingerprint(z, &taken.elements(al)) };
    (w, resolved)
}

/// The forged hints the refusal test gives `x` (one with a verdict): every fact dropped where the rest has no verdict,
/// every fact taken left as a ghost, every bit hint as 2, and a valid F_val with a reason.
pub fn forges(x: &RvIn) -> Vec<Forge> {
    let mut out = vec![];
    for k in 1..=3u8 {
        let mut d = *x;
        let taken = match k {
            1 => d.val.take().is_some(),
            2 => d.setups.take().is_some(),
            _ => d.member.take().is_some(),
        };
        if taken && rule(&d).is_none() {
            out.push(Forge::Drop(k));
        }
        let ghost = match k {
            1 => x.val.is_some_and(|(v, r)| v || r != 0),
            2 => x.setups.is_some(),
            _ => x.member == Some(true),
        };
        if ghost {
            out.push(Forge::Ghost(k));
        }
    }
    out.extend((0..7).map(Forge::NotABit));
    if x.val.is_some_and(|(v, _)| v) {
        out.push(Forge::Reason);
    }
    out
}
