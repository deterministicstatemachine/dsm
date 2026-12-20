//! The SoFi escrow-terms segment program (`guests/sofi_terms.py`, research build): F_terms, an escrow vault's terms by
//! their content address as SoFi validation reads them (`sofi::validation::VaultTerms::resolve`,
//! `Evidence::terms_bytes`, `EscrowKind::decode`).
//!
//! Core takes the bytes its evidence holds under the one address all three of a vault state's slots name, re-derives
//! the address under the terms' namespace (`escrow::terms_address_of`), and only then decodes them strictly. Bytes not
//! held are `Missing::Policy`, bytes that do not re-derive the address `Missing::NonVerifyingObject` (both Incomplete),
//! authenticated bytes that do not decode `Invalid::EscrowTermsDoNotDecode`. A release reads `K_verdict`
//! (`escrow::verdict_cell_of`), the branch its outcome names (`EscrowKind::recipient`: none is `OutcomeHasNoBranch`,
//! another identity `NotTheBranchRecipient`) and the token.
//!
//! The reference here, [`resolve`], is what the program states of one object and one queried outcome: the address
//! its bytes take, whether they decode, the token, `K_verdict`, whether a branch has the outcome and its recipient.
//! It is checked against Core on every row of `research/reserve_vectors/vectors/sofi_terms.bin` (signed terms) and
//! `sofi_computed_terms.bin` (computed terms, 0x0067: `K_match` in `K_verdict`'s place, `computed::match_cell_of`);
//! [`terms_rule`] is the fact's reader's rule. Objects longer than 1 MiB need no proof: Core never holds one
//! (`sofi_object_program`'s module comment).

use crate::program::{cells, gp, literal};
use crate::reference::{
    COMPUTED_LABELS, D32, TAG_ESCROW_COMPUTED_MATCH, TAG_ESCROW_COMPUTED_TABLE, TAG_ESCROW_OUTCOME_TABLE, TAG_ESCROW_TERMS_OBJECT,
    TAG_ESCROW_VERDICT_CELL, h,
};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_terms.py");

const CONSTANTS: &str = "# ======================================================================== sofi terms: constants";
const FUNCTIONS: &str = "# ======================================================================== sofi terms: functions";

/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-terms-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-terms/v1";
/// The read's first byte in M (cell 0 zero).
pub const M_OFF: u64 = 16;
/// The longest object the program reads (1 MiB, the store's cap).
pub const MAX_OBJECT: usize = 1 << 20;
/// The state's cells (`TE_STW`).
pub const STATE_CELLS: usize = 30;
/// M's namespace selector: the terms' (either kind).
pub const NAMESPACE_CLASS: u16 = 0x0063;
pub const SIGNED: u16 = 0x0063;
pub const COMPUTED: u16 = 0x0067;
const MAX_BRANCHES: u32 = 16;
const MAX_LABEL: u32 = 64;
const MAX_SIGNERS: u32 = 4;
const SIGNER_HEAD: [u8; 6] = [0x00, 0x02, 0x00, 0x00, 0x00, 0x40];
/// Computed terms' one length: the head 68, the table 268, the count, `a-wins`, `b-wins` and `void` with recipients.
pub const COMPUTED_LEN: usize = 560;
/// Where computed terms' recipients start, by branch.
const COMPUTED_RECIPIENT: [usize; 3] = [350, 424, 496];

/// Computed terms' 48 fixed-place bytes, in the program's order (`TE_CFB`): (offset, byte).
fn computed_fixed() -> Vec<(usize, u8)> {
    let mut f = vec![];
    let mut at = |o: usize, b: &[u8]| f.extend(b.iter().enumerate().map(|(j, x)| (o + j, *x)));
    at(0, &[0x00, 0x67, 0x00, 0x02]);
    at(132, &SIGNER_HEAD);
    at(202, &SIGNER_HEAD);
    at(336, &[0, 0, 0, 3, 0, 0, 0, 6]);
    at(344, b"a-wins");
    at(414, &[0, 0, 0, 6]);
    at(418, b"b-wins");
    at(488, &[0, 0, 0, 4]);
    at(492, b"void");
    f
}

/// The rule of computed terms (the class 00 67) that does not hold, if one does not: the length (0), the first fixed
/// byte after the class that is not its own (1, its index in [`computed_fixed`]), the session keys equal (2).
fn computed_fail(o: &[u8]) -> Option<(u64, usize)> {
    if o.len() != COMPUTED_LEN {
        return Some((0, 0));
    }
    if let Some(k) = computed_fixed().iter().enumerate().skip(2).find(|(_, (at, b))| o[*at] != *b).map(|(k, _)| k) {
        return Some((1, k));
    }
    if o[138..202] == o[208..272] {
        return Some((2, 0));
    }
    None
}

/// Whether `o` has computed terms' class (its first two bytes 00 67).
fn is_computed(o: &[u8]) -> bool {
    o.len() >= 2 && o[0] == 0 && o[1] == 0x67
}

/// Decoding computed terms' token, `K_match` and the branch `query` names.
fn computed_values(o: &[u8], query: &[u8]) -> (D32, D32, Option<(D32, D32)>) {
    let y: D32 = o[36..68].try_into().expect("32");
    let tau_c = h(TAG_ESCROW_COMPUTED_TABLE, &[&o[68..336]]);
    let found = COMPUTED_LABELS.iter().position(|l| *l == query).map(|i| {
        let r = COMPUTED_RECIPIENT[i];
        (o[r..r + 32].try_into().expect("32"), o[r + 32..r + 64].try_into().expect("32"))
    });
    (o[4..36].try_into().expect("32"), h(TAG_ESCROW_COMPUTED_MATCH, &[&y, &tau_c]), found)
}

/// What the read states of one object and one queried outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// `terms_address_of(bytes)`.
    pub address: D32,
    pub decodes: bool,
    /// Computed terms (0x0067) that decode: `k_verdict` holds `K_match`.
    pub computed: bool,
    pub token: D32,
    /// `K_verdict`, or for computed terms `K_match` (`computed::match_cell_of`).
    pub k_verdict: D32,
    /// The queried outcome (at most 64 bytes).
    pub query: Vec<u8>,
    /// The recipient (genesis, device) of the branch the query names, when one does.
    pub recipient: Option<(D32, D32)>,
}

/// Why the program has no proof of these bytes.
pub type Refused = &'static str;

/// M's bytes after its zero cell: the namespace selector, the object's length, the object.
pub fn read_bytes(object: &[u8]) -> Vec<u8> {
    let mut m = NAMESPACE_CLASS.to_be_bytes().to_vec();
    m.extend_from_slice(&(object.len() as u32).to_be_bytes());
    m.extend_from_slice(object);
    m
}

fn u32_at(o: &[u8], i: usize) -> Option<u32> {
    o.get(i..i + 4).map(|b| u32::from_be_bytes(b.try_into().expect("4")))
}

/// One branch as decoded: where it starts, its label's bounds, its signers' start and count, its recipient's start,
/// where it ends.
#[derive(Clone, Debug)]
struct Branch {
    at: usize,
    label: std::ops::Range<usize>,
    signers: usize,
    count: usize,
    recipient: usize,
    end: usize,
}

/// A stage of a branch that does not hold (`te_branch`'s fs), with what the program needs of it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Fail {
    /// The head's reason (`te_head`'s r).
    Head(u64),
    /// Branch `i`'s first failing stage (0 ..= 8), with, for stage 6, the valid signer count and the kind.
    Branch { i: usize, stage: u64, nv: usize, kind: u64 },
}

/// The structure of signed terms as the program walks them: the head, then the branches while each holds; the first
/// thing that does not hold, if any.
fn walk(o: &[u8]) -> (Option<usize>, Vec<Branch>, Option<Fail>) {
    let l = o.len();
    if l < 2 {
        return (None, vec![], Some(Fail::Head(0)));
    }
    if !(o[0] == 0 && (o[1] == 0x63 || o[1] == 0x67)) {
        return (None, vec![], Some(Fail::Head(1)));
    }
    if l < 4 {
        return (None, vec![], Some(Fail::Head(2)));
    }
    if o[2..4] != [0, 1] {
        return (None, vec![], Some(Fail::Head(3)));
    }
    if l < 72 {
        return (None, vec![], Some(Fail::Head(4)));
    }
    let n = u32_at(o, 68).expect("72");
    if n == 0 || n > MAX_BRANCHES {
        return (None, vec![], Some(Fail::Head(5)));
    }
    let mut branches: Vec<Branch> = vec![];
    let mut p = 72;
    for i in 0..n as usize {
        let fail = |stage: u64| Some(Fail::Branch { i, stage, nv: 0, kind: 0 });
        if p + 4 > l {
            return (Some(n as usize), branches, fail(0));
        }
        let ll = u32_at(o, p).expect("4");
        if ll == 0 || ll > MAX_LABEL {
            return (Some(n as usize), branches, fail(1));
        }
        let xl = p + 4;
        let xs = xl + ll as usize;
        if xs > l {
            return (Some(n as usize), branches, fail(2));
        }
        let prev: &[u8] = branches.last().map_or(&[], |b| &o[b.label.clone()]);
        if o[xl..xs] <= *prev {
            return (Some(n as usize), branches, fail(3));
        }
        if xs + 4 > l {
            return (Some(n as usize), branches, fail(4));
        }
        let ns = u32_at(o, xs).expect("4");
        if ns == 0 || ns > MAX_SIGNERS {
            return (Some(n as usize), branches, fail(5));
        }
        let x1 = xs + 4;
        for j in 0..ns as usize {
            let xj = x1 + 70 * j;
            let kind = if xj + 70 > l {
                Some(0)
            } else if o[xj..xj + 6] != SIGNER_HEAD {
                Some(1)
            } else if j > 0 && o[xj + 6..xj + 70] <= o[xj - 64..xj] {
                Some(2)
            } else {
                None
            };
            if let Some(kind) = kind {
                return (Some(n as usize), branches, Some(Fail::Branch { i, stage: 6, nv: j, kind }));
            }
        }
        let xe = x1 + 70 * ns as usize;
        if xe + 64 > l {
            return (Some(n as usize), branches, fail(7));
        }
        let p2 = xe + 64;
        let b = Branch { at: p, label: xl..xs, signers: x1, count: ns as usize, recipient: xe, end: p2 };
        if i + 1 == n as usize && p2 != l {
            return (Some(n as usize), branches, fail(8));
        }
        branches.push(b);
        p = p2;
    }
    (Some(n as usize), branches, None)
}

/// `u8(|O|) ‖ ⨁ (u32be(|o|) ‖ o ‖ u8(|signers|) ‖ ⨁ signer)`, from the decoded branches.
fn table_preimage(o: &[u8], branches: &[Branch]) -> Vec<u8> {
    let mut t = vec![branches.len() as u8];
    for b in branches {
        t.extend_from_slice(&o[b.at..b.label.end]);
        t.push(b.count as u8);
        t.extend_from_slice(&o[b.signers..b.recipient]);
    }
    t
}

/// What the program states of `m` ([`read_bytes`]) and `query`, or why it has no proof of them.
pub fn resolve(m: &[u8], query: &[u8]) -> Result<Resolved, Refused> {
    if m.len() < 6 {
        return Err("M has no class and length");
    }
    if u16::from_be_bytes([m[0], m[1]]) != NAMESPACE_CLASS {
        return Err("a namespace the program does not read");
    }
    let len = u32::from_be_bytes(m[2..6].try_into().expect("4")) as usize;
    if len > MAX_OBJECT {
        return Err("an object past 1 MiB");
    }
    if m.len() != 6 + len {
        return Err("M is not its object's length");
    }
    if query.len() > MAX_LABEL as usize {
        return Err("a query longer than any label");
    }
    let o = &m[6..];
    let address = h(crate::sofi_exercise_program::TAG_STORAGE_OBJECT, &[TAG_ESCROW_TERMS_OBJECT, &h(TAG_ESCROW_TERMS_OBJECT, &[o])]);
    let mut r =
        Resolved { address, decodes: false, computed: false, token: [0; 32], k_verdict: [0; 32], query: query.to_vec(), recipient: None };
    if is_computed(o) {
        if computed_fail(o).is_none() {
            (r.token, r.k_verdict, r.recipient) = computed_values(o, query);
            r.decodes = true;
            r.computed = true;
        }
        return Ok(r);
    }
    let (_, branches, fail) = walk(o);
    if fail.is_none() {
        r.decodes = true;
        r.token = o[4..36].try_into().expect("32");
        let y: D32 = o[36..68].try_into().expect("32");
        let tau = h(TAG_ESCROW_OUTCOME_TABLE, &[&table_preimage(o, &branches)]);
        r.k_verdict = h(TAG_ESCROW_VERDICT_CELL, &[&y, &tau]);
        r.recipient = branches.iter().find(|b| o[b.label.clone()] == *query).map(|b| {
            (o[b.recipient..b.recipient + 32].try_into().expect("32"), o[b.recipient + 32..b.end].try_into().expect("32"))
        });
    }
    Ok(r)
}

fn padded(b: &[u8]) -> [u8; 64] {
    let mut p = [0u8; 64];
    p[..b.len()].copy_from_slice(b);
    p
}

fn label_cells(b: &[u8]) -> Vec<F128> {
    byte_cells(&padded(b))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

impl Resolved {
    /// F_terms's 20 cells, as `te_segment` writes them after its zero cell.
    pub fn fact_cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        c.extend(cells(&self.address));
        c.push(F128::new(u64::from(self.decodes), 0));
        c.push(gp(u64::from(self.decodes) + u64::from(self.computed)));
        c.extend(cells(&self.token));
        c.extend(cells(&self.k_verdict));
        c.extend(label_cells(&self.query));
        c.push(gp(self.query.len() as u64));
        c.push(F128::new(u64::from(self.recipient.is_some()), 0));
        match &self.recipient {
            Some((g, d)) => {
                c.extend(cells(g));
                c.extend(cells(d));
            }
            None => c.extend([z; 4]),
        }
        c
    }

    /// F_terms: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }
}

/// What a vault's operation reads of its terms, as the fact's reader decides it from one F_terms: the fact must name
/// the address all three slots name (else no verdict: Core's `NonVerifyingObject`); bytes that do not decode are
/// `EscrowTermsDoNotDecode`; a market operation (`release` false) against terms is `TermsAreNotAMarket`; a release
/// reads the token, `K_verdict` and the branch its outcome names (`OutcomeHasNoBranch` when none). Slots not all equal
/// name a market (`sofi_object_program::vault_terms`), and a release against one is `TermsAreNotEscrow`.
pub fn terms_rule(slots: [D32; 3], fact: Option<&Resolved>, release: bool) -> Result<Result<(D32, D32, (D32, D32)), &'static str>, Refused> {
    if !(slots[0] == slots[1] && slots[1] == slots[2]) {
        return if release { Ok(Err("TermsAreNotEscrow")) } else { Err("the slots name a market (sofi_object_program::vault_terms)") };
    }
    let f = fact.ok_or("terms the reader has no fact of (Core: Missing::Policy)")?;
    if f.address != slots[0] {
        return Err("a fact naming another address than the slots' (Core: NonVerifyingObject)");
    }
    if !f.decodes {
        return Ok(Err("EscrowTermsDoNotDecode"));
    }
    if !release {
        return Ok(Err("TermsAreNotAMarket"));
    }
    match f.recipient {
        None => Ok(Err("OutcomeHasNoBranch")),
        Some(r) => Ok(Ok((f.token, f.k_verdict, r))),
    }
}

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

fn tagged_with(tag: &[u8], more: &[u8]) -> Hash {
    let mut s = Hash::tagged(tag);
    s.absorb(more);
    s
}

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
    out.extend(pair("TE_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("TE_START", &Image::start().digest()));
    out.extend(pair("TE_KFACT", &h(TAG_FACT, &[])));
    out.insert("TE_I0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_ESCROW_TERMS_OBJECT))));
    out.insert(
        "TE_AD0_PLACEHOLDER".into(),
        cell_list(&stream_cells(&tagged_with(crate::sofi_exercise_program::TAG_STORAGE_OBJECT, TAG_ESCROW_TERMS_OBJECT))),
    );
    out.insert("TE_T0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_ESCROW_OUTCOME_TABLE))));
    out.insert("TE_K0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_ESCROW_VERDICT_CELL))));
    out.insert("TE_C0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_ESCROW_COMPUTED_TABLE))));
    out.insert("TE_M0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_ESCROW_COMPUTED_MATCH))));
    out.insert("TE_LW_PLACEHOLDER".into(), cell_list(&COMPUTED_LABELS.iter().map(|l| label_cells(l)[0]).collect::<Vec<_>>()));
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
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi terms program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

// ── the read ────────────────────────────────────────────────────────────────────────────────────────────────────

/// The arms of a step (`te_steps`).
pub mod arm {
    pub const HEAD: u64 = 0;
    pub const BRANCH: u64 = 1;
    pub const BODY: u64 = 2;
}

/// What the next step reads (`TT_*`).
pub mod at {
    pub const HEAD: u8 = 0;
    pub const BRANCH: u8 = 1;
    pub const BODY: u8 = 2;
    pub const DONE: u8 = 3;
}

/// The state between two steps; the address stream has taken every object byte before the position.
#[derive(Clone, Debug)]
pub struct Image {
    pub p: u64,
    pub at: u8,
    end: u64,
    ok: bool,
    address: Option<D32>,
    /// Branches left (the head's n, less those read).
    left: u64,
    tau: Option<Hash>,
    yk: D32,
    token: D32,
    prev: Vec<u8>,
    query: Vec<u8>,
    found: Option<(D32, D32)>,
    kind: u64,
    stream: Hash,
    /// The branch the next branch step reads (its index in the walk).
    next: usize,
}

/// One step: its arm, and the position it ends at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u64,
    pub to: u64,
}

fn state_digest(c: &[F128], streams: [&Hash; 2]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_STATE, &[]));
    for x in c {
        hasher.update(&cell_bytes(x));
    }
    for s in streams {
        for x in stream_cells(s) {
            hasher.update(&cell_bytes(&x));
        }
    }
    *hasher.finalize().as_bytes()
}

/// The inverse hint of `a != b`.
fn inv(a: F128, b: F128) -> F128 {
    (a + b).inv()
}

/// `te_cnt`'s hints for the big-endian u32 at `w` (four bytes) not in `1 ..= hi`.
fn cnt_hints(w: &[u8], out: &mut Vec<(String, Vec<F128>)>) {
    let z = F128::new(0, 0);
    let one = F128::new(1, 0);
    let mut sel = vec![z; 3];
    if let Some(i) = (0..3).find(|&i| w[i] != 0) {
        sel[i] = one;
        out.push(("te_cs".into(), sel));
        out.push(("te_inv".into(), vec![inv(gp(u64::from(w[i])), gp(0))]));
    } else {
        out.push(("te_cs".into(), sel));
        out.push(("te_cz".into(), vec![F128::new(u64::from(w[3] == 0), 0)]));
    }
}

/// `te_lt`'s hint for A < B (or any pair): 1 before the first place the 64 padded bytes differ.
fn lt_hint(a: &[u8], b: &[u8]) -> Vec<F128> {
    let (pa, pb) = (padded(a), padded(b));
    let d = (0..64).find(|&k| pa[k] != pb[k]).unwrap_or(64);
    (0..64).map(|k| F128::new(u64::from(k < d), 0)).collect()
}

/// `te_chead`'s hints for computed terms' bytes `o` (zero past their end) and `query`: the session keys' first cell
/// that differs (cell 0 and no inverse there is when they agree: a claimed read of such bytes is refused there); the
/// query's label, or none of the three with each one's difference.
fn computed_hints(o: &[u8], query: &[u8], out: &mut Vec<(String, Vec<F128>)>) {
    let (z, one) = (F128::new(0, 0), F128::new(1, 0));
    let at = |a: usize| -> Vec<u8> { (a..a + 64).map(|i| o.get(i).copied().unwrap_or(0)).collect() };
    let (ka, kb) = (byte_cells(&at(138)), byte_cells(&at(208)));
    let c = (0..4).find(|&c| ka[c] != kb[c]);
    let mut sel = vec![z; 4];
    sel[c.unwrap_or(0)] = one;
    out.push(("te_ks".into(), sel));
    out.push(("te_inv".into(), vec![c.map_or(one, |c| inv(ka[c], kb[c]))]));
    match COMPUTED_LABELS.iter().position(|l| *l == query) {
        Some(i) => out.push(("te_cq".into(), vec![gp(i as u64)])),
        None => {
            out.push(("te_cq".into(), vec![gp(3)]));
            for l in COMPUTED_LABELS {
                qne_hints(l, query, out);
            }
        }
    }
}

/// `te_good`'s hints for the query against a branch's label: `te_eq`, and when they differ the first cell (or the
/// length) that does, with its inverse.
fn query_hints(label: &[u8], query: &[u8], out: &mut Vec<(String, Vec<F128>)>) {
    let eq = label == query;
    out.push(("te_eq".into(), vec![F128::new(u64::from(eq), 0)]));
    if !eq {
        qne_hints(label, query, out);
    }
}

/// `te_qs` and `te_inv` for a query that is not `label`: the length, else the first cell, that differs.
fn qne_hints(label: &[u8], query: &[u8], out: &mut Vec<(String, Vec<F128>)>) {
    let (z, one) = (F128::new(0, 0), F128::new(1, 0));
    let lc = label_cells(label);
    let qc = label_cells(query);
    let mut sel = vec![z; 5];
    let d = if label.len() != query.len() {
        sel[0] = one;
        inv(gp(label.len() as u64), gp(query.len() as u64))
    } else {
        let c = (0..4).find(|&c| lc[c] != qc[c]).expect("a cell differs");
        sel[c + 1] = one;
        inv(lc[c], qc[c])
    };
    out.push(("te_qs".into(), sel));
    out.push(("te_inv".into(), vec![d]));
}

impl Image {
    pub fn start() -> Self {
        Image {
            p: M_OFF,
            at: at::HEAD,
            end: 0,
            ok: false,
            address: None,
            left: 0,
            tau: None,
            yk: [0; 32],
            token: [0; 32],
            prev: vec![],
            query: vec![],
            found: None,
            kind: 0,
            stream: Hash::tagged(TAG_ESCROW_TERMS_OBJECT),
            next: 0,
        }
    }

    fn tau_stream(&self) -> Hash {
        self.tau.clone().unwrap_or_else(|| Hash::tagged(TAG_ESCROW_OUTCOME_TABLE))
    }

    fn address_stream(&self) -> Hash {
        if self.at == at::DONE { Hash::default() } else { self.stream.clone() }
    }

    /// The state's cells (`TE_*`), the two stream pointers as zero.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let mut c = vec![z; STATE_CELLS];
        let streaming = self.at == at::BRANCH || self.at == at::BODY;
        c[0] = gp(self.p);
        c[1] = gp(u64::from(self.at));
        c[2] = gp(self.end);
        c[3] = if streaming { gp(self.p) } else { gp(0) };
        c[5] = F128::new(u64::from(self.ok), 0);
        if let Some(a) = self.address {
            c[6..8].copy_from_slice(&cells(&a));
        }
        c[8] = gp(self.left);
        c[10..12].copy_from_slice(&cells(&self.yk));
        c[12..14].copy_from_slice(&cells(&self.token));
        c[14..18].copy_from_slice(&label_cells(&self.prev));
        c[18] = gp(self.prev.len() as u64);
        c[19..23].copy_from_slice(&label_cells(&self.query));
        c[23] = gp(self.query.len() as u64);
        c[24] = F128::new(u64::from(self.found.is_some()), 0);
        if let Some((g, d)) = &self.found {
            c[25..27].copy_from_slice(&cells(g));
            c[27..29].copy_from_slice(&cells(d));
        }
        c[29] = gp(self.kind);
        c
    }

    pub fn digest(&self) -> D32 {
        state_digest(&self.cells(), [&self.address_stream(), &self.tau_stream()])
    }

    /// For the refusal tests only: the hints a branch step pops when the prover claims every rule of the branch holds
    /// (stage 9), each taken from M's bytes as they stand (zero past M), the counts clamped to the ranges the claimed
    /// path checks first. A branch that does not hold is then refused by a constraint of the claimed path, never by a
    /// hint it lacks.
    pub fn claimed_branch_hints(&self, mm: &[u8], query: &[u8]) -> Vec<(String, Vec<F128>)> {
        let byte = |i: u64| mm.get(i as usize).copied().unwrap_or(0);
        let bytes = |a: u64, n: u64| (a..a + n).map(byte).collect::<Vec<u8>>();
        let u32_be = |a: u64| u32::from_be_bytes(bytes(a, 4).try_into().expect("4"));
        let mut out: Vec<(String, Vec<F128>)> = vec![("te_fs".into(), vec![gp(9)])];
        let ll = u64::from(u32_be(self.p).clamp(1, MAX_LABEL));
        out.push(("te_mask".into(), (0..64).map(|k| F128::new(u64::from(k < ll), 0)).collect()));
        let label = bytes(self.p + 4, ll);
        out.push(("te_lt".into(), lt_hint(&self.prev, &label)));
        let xs = self.p + 4 + ll;
        let ns = u64::from(u32_be(xs).clamp(1, MAX_SIGNERS));
        let key = |j: u64| bytes(xs + 4 + 70 * j + 6, 64);
        for j in 1..ns {
            out.push(("te_lt".into(), lt_hint(&key(j - 1), &key(j))));
        }
        query_hints(&label, query, &mut out);
        out
    }

    /// The head step over computed terms `o` (the class 00 67): when they decode the whole object is read here
    /// (`te_chead`), else the prover names a rule that fails (`te_cfail`, reason 6).
    fn computed_head(&mut self, o: &[u8], query: &[u8], out: &mut Vec<(String, Vec<F128>)>) {
        let (z, one) = (F128::new(0, 0), F128::new(1, 0));
        let obj = M_OFF + 6;
        match computed_fail(o) {
            None => {
                out.push(("te_ok".into(), vec![one]));
                out.push(("te_ck".into(), vec![one]));
                computed_hints(o, query, out);
                let (token, k, found) = computed_values(o, query);
                self.p = self.end;
                self.at = at::BODY;
                self.ok = true;
                self.left = 0;
                self.tau = None;
                self.yk = k;
                self.token = token;
                self.found = found;
                self.kind = 2;
                self.stream.absorb(o);
            }
            Some((cw, k)) => {
                out.push(("te_ok".into(), vec![z]));
                out.push(("te_why".into(), vec![gp(6)]));
                out.push(("te_cw".into(), vec![gp(cw)]));
                match cw {
                    0 => out.push(("te_inv".into(), vec![inv(gp(o.len() as u64), gp(COMPUTED_LEN as u64))])),
                    1 => {
                        let (at, b) = computed_fixed()[k];
                        let mut sel = vec![z; 48];
                        sel[k] = one;
                        out.push(("te_cb".into(), sel));
                        out.push(("te_inv".into(), vec![inv(gp(u64::from(o[at])), gp(u64::from(b)))]));
                    }
                    _ => {}
                }
                self.p = obj;
                self.fail_to_body();
            }
        }
    }

    /// For the refusal tests only: the head's hints claiming the bytes decode, each of the claimed path's taken from
    /// M's bytes as they stand (the kind by the class bytes).
    pub fn claimed_head_hints(&self, mm: &[u8], query: &[u8]) -> Vec<(String, Vec<F128>)> {
        let byte = |i: u64| mm.get(i as usize).copied().unwrap_or(0);
        let obj = M_OFF + 6;
        let len = u64::from(u32::from_be_bytes([byte(18), byte(19), byte(20), byte(21)]));
        let o: Vec<u8> = (obj..obj + len).map(byte).collect();
        let one = F128::new(1, 0);
        let mut out: Vec<(String, Vec<F128>)> =
            vec![("te_q".into(), label_cells(query)), ("te_ql".into(), vec![gp(query.len() as u64)]), ("te_ok".into(), vec![one])];
        let computed = is_computed(&o);
        out.push(("te_ck".into(), vec![F128::new(u64::from(computed), 0)]));
        if computed {
            computed_hints(&o, query, &mut out);
        }
        out
    }

    fn fail_to_body(&mut self) {
        self.at = at::BODY;
        self.ok = false;
        self.left = 0;
        self.tau = None;
        self.yk = [0; 32];
        self.token = [0; 32];
        self.prev = vec![];
        self.found = None;
        self.kind = 0;
    }

    /// The program's next step over M (`mm`, its zero cell first) with `query`, a body step taking the object's bytes
    /// up to `limit` at most; `None` at its end. Hints go to `hints`.
    pub fn step(&mut self, mm: &[u8], query: &[u8], limit: u64, hints: Option<&mut Streams>) -> Option<Step> {
        let mut out: Vec<(String, Vec<F128>)> = Vec::new();
        let z = F128::new(0, 0);
        let one = F128::new(1, 0);
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let byte = |i: u64| mm.get(i as usize).copied().unwrap_or(0);
        let obj = M_OFF + 6;
        let o: Vec<u8> = if self.end > obj || self.at != at::HEAD { (obj..self.end).map(byte).collect() } else { vec![] };
        let arm = match self.at {
            at::DONE => return None,
            at::HEAD => {
                let len = u64::from(u32::from_be_bytes([byte(18), byte(19), byte(20), byte(21)]));
                let o: Vec<u8> = (obj..obj + len).map(byte).collect();
                self.end = obj + len;
                self.query = query.to_vec();
                out.push(("te_q".into(), label_cells(query)));
                out.push(("te_ql".into(), vec![gp(query.len() as u64)]));
                if is_computed(&o) {
                    self.computed_head(&o, query, &mut out);
                    if let Some(w) = hints {
                        for (name, entry) in out {
                            w.push(&name, entry);
                        }
                    }
                    return Some(Step { arm: arm::HEAD, to: self.p });
                }
                let (n, _, fail) = walk(&o);
                let head_fail = match &fail {
                    Some(Fail::Head(r)) => Some(*r),
                    _ => None,
                };
                out.push(("te_ok".into(), vec![bit(head_fail.is_none())]));
                match head_fail {
                    None => {
                        out.push(("te_ck".into(), vec![z]));
                        self.p = obj + 72;
                        self.at = at::BRANCH;
                        self.ok = true;
                        self.left = n.expect("a count") as u64;
                        let mut tau = Hash::tagged(TAG_ESCROW_OUTCOME_TABLE);
                        tau.absorb(&[self.left as u8]);
                        self.tau = Some(tau);
                        self.yk = o[36..68].try_into().expect("32");
                        self.token = o[4..36].try_into().expect("32");
                        self.kind = 1;
                        self.stream.absorb(&o[..72]);
                    }
                    Some(r) => {
                        out.push(("te_why".into(), vec![gp(r)]));
                        match r {
                            1 => {
                                let mut hh = vec![z; 4];
                                let (b0, b1) = (u64::from(o[0]), u64::from(o[1]));
                                if b0 != 0 {
                                    hh[0] = inv(gp(b0), gp(0));
                                    hh[2] = hh[0];
                                } else {
                                    hh[1] = inv(gp(b1), gp(0x63));
                                    hh[3] = inv(gp(b1), gp(0x67));
                                }
                                out.push(("te_cls".into(), hh));
                            }
                            3 => {
                                let mut hh = vec![z; 2];
                                if o[2] != 0 {
                                    hh[0] = inv(gp(u64::from(o[2])), gp(0));
                                } else {
                                    hh[1] = inv(gp(u64::from(o[3])), gp(1));
                                }
                                out.push(("te_sch".into(), hh));
                            }
                            5 => cnt_hints(&o[68..72], &mut out),
                            _ => {}
                        }
                        self.p = obj;
                        self.fail_to_body();
                    }
                }
                arm::HEAD
            }
            at::BRANCH => {
                let (_, branches, fail) = walk(&o);
                let i = self.next;
                let p = self.p as usize - obj as usize;
                let stage = match &fail {
                    Some(Fail::Branch { i: fi, stage, .. }) if *fi == i => *stage,
                    _ => 9,
                };
                out.push(("te_fs".into(), vec![gp(stage)]));
                let ll = u32_at(&o, p).unwrap_or(0) as usize;
                let (xl, xs) = (p + 4, p + 4 + ll);
                if stage == 1 {
                    cnt_hints(&o[p..p + 4], &mut out);
                }
                if stage >= 3 {
                    let label = &o[xl..xs];
                    out.push(("te_mask".into(), (0..64).map(|k| bit(k < ll)).collect()));
                    if stage == 3 {
                        let eq = label == self.prev.as_slice();
                        out.push(("te_le".into(), vec![bit(eq)]));
                        if !eq {
                            out.push(("te_lt".into(), lt_hint(label, &self.prev)));
                        }
                    } else {
                        out.push(("te_lt".into(), lt_hint(&self.prev, label)));
                    }
                }
                if stage == 5 {
                    cnt_hints(&o[xs..xs + 4], &mut out);
                }
                let x1 = xs + 4;
                let key = |j: usize| &o[x1 + 70 * j + 6..x1 + 70 * j + 70];
                let signer_lts = |nv: usize, out: &mut Vec<(String, Vec<F128>)>| {
                    for j in 1..nv {
                        out.push(("te_lt".into(), lt_hint(key(j - 1), key(j))));
                    }
                };
                if stage == 6 {
                    let Some(Fail::Branch { nv, kind, .. }) = fail.clone() else { unreachable!() };
                    out.push(("te_nv".into(), vec![gp(nv as u64)]));
                    signer_lts(nv, &mut out);
                    out.push(("te_sk".into(), vec![gp(kind)]));
                    let xj = x1 + 70 * nv;
                    if kind == 1 {
                        let k = (0..6).find(|&k| o[xj + k] != SIGNER_HEAD[k]).expect("a head byte differs");
                        let mut sel = vec![z; 6];
                        sel[k] = one;
                        out.push(("te_hs".into(), sel));
                        out.push(("te_inv".into(), vec![inv(gp(u64::from(o[xj + k])), gp(u64::from(SIGNER_HEAD[k])))]));
                    } else if kind == 2 {
                        let eq = key(nv) == key(nv - 1);
                        out.push(("te_le".into(), vec![bit(eq)]));
                        if !eq {
                            out.push(("te_lt".into(), lt_hint(key(nv), key(nv - 1))));
                        }
                    }
                }
                if stage >= 7 {
                    let ns = u32_at(&o, xs).expect("4") as usize;
                    signer_lts(ns, &mut out);
                }
                if stage == 9 {
                    let b = &branches[i];
                    let label = &o[b.label.clone()];
                    let eq = label == query;
                    query_hints(label, query, &mut out);
                    if eq {
                        self.found =
                            Some((o[b.recipient..b.recipient + 32].try_into().expect("32"), o[b.recipient + 32..b.end].try_into().expect("32")));
                    }
                    let mut tau = self.tau.take().expect("tau runs");
                    tau.absorb(&o[b.at..b.label.end]);
                    tau.absorb(&[b.count as u8]);
                    tau.absorb(&o[b.signers..b.recipient]);
                    self.stream.absorb(&o[b.at..b.end]);
                    self.prev = label.to_vec();
                    self.p = obj + b.end as u64;
                    self.next += 1;
                    self.left -= 1;
                    if self.left == 0 {
                        let td = tau.finalize();
                        self.yk = h(TAG_ESCROW_VERDICT_CELL, &[&self.yk, &td]);
                        self.at = at::BODY;
                    } else {
                        self.tau = Some(tau);
                    }
                } else {
                    self.fail_to_body();
                }
                arm::BRANCH
            }
            _ => {
                let q = self.end.min(limit.max(self.p + 1));
                out.push(("te_q2".into(), vec![gp(q)]));
                let bytes: Vec<u8> = (self.p..q).map(byte).collect();
                self.stream.absorb(&bytes);
                self.p = q;
                if q == self.end {
                    let inner = self.stream.finalize();
                    self.address = Some(h(crate::sofi_exercise_program::TAG_STORAGE_OBJECT, &[TAG_ESCROW_TERMS_OBJECT, &inner]));
                    self.stream = Hash::default();
                    self.at = at::DONE;
                }
                arm::BODY
            }
        };
        if let Some(w) = hints {
            for (name, entry) in out {
                w.push(&name, entry);
            }
        }
        Some(Step { arm, to: self.p })
    }
}

/// One segment of a plan: the state it starts from, its steps, the state after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The object's read in segments.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
    pub query: Vec<u8>,
    /// For the refusal tests only: the head's hint claiming the bytes decode (`Some(true)`) or do not (`Some(false)`)
    /// whatever they say. `None` for every honest plan.
    pub forged: Option<bool>,
}

fn with_zero_cell(m: &[u8]) -> Vec<u8> {
    let mut mm = vec![0u8; M_OFF as usize];
    mm.extend_from_slice(m);
    mm
}

/// The most object bytes one segment's body steps read.
pub const SEGMENT_BYTES: u64 = 32_768;
/// The most branch steps one segment takes.
pub const SEGMENT_BRANCHES: usize = 4;

impl Plan {
    /// The read of `m` with `query`, at most `budget` body bytes and `branches` branch steps in a segment.
    pub fn new(m: &[u8], query: &[u8], budget: u64, branches: usize) -> Plan {
        let mm = with_zero_cell(m);
        let mut s = Image::start();
        let mut segments = Vec::new();
        loop {
            let from = s.clone();
            let mut steps: Vec<Step> = Vec::new();
            let (mut load, mut nb) = (0u64, 0usize);
            while s.at != at::DONE {
                if s.at == at::BRANCH && nb == branches && s.p != from.p {
                    // A branch that does not hold at the object's very end moves nothing: it stays with the segment
                    // before it, which has moved.
                    let mut probe = s.clone();
                    probe.step(&mm, query, s.p + 1, None).expect("a step");
                    if !(probe.p == s.p && s.p == s.end) {
                        break;
                    }
                }
                let room = budget.saturating_sub(load);
                if s.at == at::BODY && room == 0 && s.p != from.p {
                    break;
                }
                let p = s.p;
                let st = s.step(&mm, query, p + room.max(1), None).expect("a step");
                if st.arm == arm::BRANCH {
                    nb += 1;
                }
                if st.arm == arm::BODY {
                    load += s.p - p;
                }
                steps.push(st);
            }
            segments.push(Segment { from, steps, to: s.clone() });
            if s.at == at::DONE {
                break;
            }
        }
        Plan { segments, query: query.to_vec(), forged: None }
    }

    pub fn planned(m: &[u8], query: &[u8]) -> Plan {
        Plan::new(m, query, SEGMENT_BYTES, SEGMENT_BRANCHES)
    }

    /// The digests segment `k` starts from and ends at.
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { Image::start().digest() } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() { *fact } else { seg.to.digest() };
        (from, to)
    }

    /// The hints of segment `k`, as `te_segment` pops them.
    pub fn hints(&self, m: &[u8], k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mm = with_zero_cell(m);
        let c0 = seg.from.p / 16 - 1;
        let c1 = (seg.to.p + 512) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < mm.len() {
            let hi = mm.len().min(lo + 16 * src.len());
            for (c, v) in byte_cells(&mm[lo..hi]).into_iter().enumerate() {
                src[c] = v;
            }
        }
        w.push("te_first", one(bit(first)));
        w.push("te_last", one(bit(last)));
        w.push("te_c0", one(gp(c0)));
        w.push("te_nch", one(gp(nch)));
        w.push("te_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("te_src", sixteen.to_vec());
        }
        if !first {
            w.push("te_s0", seg.from.cells());
            w.push("te_sw", stream_cells(&seg.from.address_stream()));
            w.push("te_tw", stream_cells(&seg.from.tau_stream()));
        }
        let mut s = seg.from.clone();
        for step in &seg.steps {
            w.push("te_op", one(gp(step.arm)));
            if let (Some(true), arm::BRANCH) = (self.forged, step.arm) {
                // Every branch claimed to hold: stage 9's hints from the bytes as they stand.
                for (name, e) in s.claimed_branch_hints(&mm, &self.query) {
                    w.push(&name, e);
                }
                s.step(&mm, &self.query, step.to, None).expect("the plan's step");
                continue;
            }
            if let (Some(claim), arm::HEAD) = (self.forged, step.arm) {
                // The claim: decodes (the claimed path's hints from the bytes as they stand) or does not (reason 0,
                // the length below 2).
                let claimed = if claim {
                    s.claimed_head_hints(&mm, &self.query)
                } else {
                    vec![
                        ("te_q".to_string(), label_cells(&self.query)),
                        ("te_ql".to_string(), vec![gp(self.query.len() as u64)]),
                        ("te_ok".to_string(), vec![bit(false)]),
                        ("te_why".to_string(), vec![gp(0)]),
                    ]
                };
                for (name, e) in claimed {
                    w.push(&name, e);
                }
                s.step(&mm, &self.query, step.to, None).expect("the plan's step");
                continue;
            }
            let taken = s.step(&mm, &self.query, step.to, Some(w)).expect("the plan's step");
            assert_eq!(taken, *step);
        }
    }
}

/// A segment's statement cells: 26, 0, the digest it starts from, the digest it ends at or, the last, the fact,
/// first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(26, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}
