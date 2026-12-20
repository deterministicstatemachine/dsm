//! The SoFi verdict segment program (`guests/sofi_verdict.py`, research build): F_verdict, an escrow verdict at its
//! verdict cell as Core recognizes it (`sofi::escrow::verdict_occupying`: `EscrowVerdict::decode`, then
//! `verdict_authority`, escrow.rs 180-215), read in segments, each SPX256f signature verified in the proof that holds
//! its bytes (owner ruling 2026-12-12).
//!
//! Three parts, as the claim segment program's:
//! - the reference: [`resolve`], what Core's `verdict_occupying` accepts of a verdict's bytes at a cell key, giving
//!   F_verdict ([`Resolved::fact`]), or Core's refusal by name;
//! - the program's side: the state between two steps ([`Image`]) and its digest, the steps ([`Image::step`]);
//! - a plan of segments ([`Plan`], [`planned_cuts`]: each signature alone in its segment), a segment's hints
//!   ([`Plan::hints`]) and its statement.
//!
//! Only a verdict that proves its authority has a run; every refusal Core names has none (the program's constraints
//! refuse it: Y and the table deriving another cell, an outcome no label of the table, a signer not the outcome's, a
//! signature over other bytes).

use crate::econ::TAG_CELL_ENTRY;
use crate::program::{cells, gp, literal};
use crate::reference::{D32, TAG_ESCROW_OUTCOME_TABLE, TAG_ESCROW_VERDICT_CELL, h};
use crate::spx::{PK_BYTES, SIG_BYTES};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_verdict.py");

/// `DSM/escrow/statement/v1`: `m(o) = H(tag || 0 || K_verdict || u32be(|o|) || o)`.
pub const TAG_ESCROW_STATEMENT: &[u8] = b"DSM/escrow/statement/v1";
/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-verdict-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-verdict/v1";
/// The statement's mark: a range of a verdict's read.
pub const MARK: u64 = 43;
/// The verdict's first byte in M (the cell-entry tag and its zero byte first).
pub const M_OFF: u64 = TAG_CELL_ENTRY.len() as u64 + 1;
/// The state's cells (`guests/sofi_verdict.py`, VD_STW).
pub const STATE_CELLS: usize = 39;
/// Core's bounds (wire/objects.rs 2554-2558): ESCROW_MAX_OUTCOME_BYTES, ESCROW_MAX_BRANCHES, ESCROW_MAX_SIGNERS.
pub const MAX_LABEL: usize = 64;
pub const MAX_BRANCHES: usize = 16;
pub const MAX_SIGNERS: usize = 4;

const CONSTANTS: &str =
    "# ======================================================================== sofi verdict: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi verdict: functions";

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

fn padded(b: &[u8]) -> [u8; 64] {
    let mut p = [0u8; 64];
    p[..b.len().min(64)].copy_from_slice(&b[..b.len().min(64)]);
    p
}

/// A label's four cells, zero-padded to 64 bytes (F_terms' query form).
pub fn label_cells(b: &[u8]) -> Vec<F128> {
    byte_cells(&padded(b))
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
    out.insert("VD_I0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_CELL_ENTRY))));
    out.insert("VD_S0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_ESCROW_STATEMENT))));
    out.extend(pair("VD_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("VD_START", &Image::start().digest()));
    out.extend(pair("VD_KFACT", &h(TAG_FACT, &[])));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the escrow-terms program's
/// source with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::sofi_terms_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi verdict program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

// ── the reference ───────────────────────────────────────────────────────────────────────────────────────────────

/// Why a verdict does not occupy the cell: Core's `VerdictRefusal` variant's name.
pub type Refused = &'static str;

/// A table entry: its label and its signers' keys (SPX256f, 64 bytes each, ascending).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub label: Vec<u8>,
    pub keys: Vec<[u8; PK_BYTES]>,
}

/// A verdict as decoded (`EscrowVerdict::decode`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub y: D32,
    pub table: Vec<Entry>,
    pub outcome: Vec<u8>,
    /// Each signature's signer: algorithm, key, and the signature's bytes.
    pub signatures: Vec<(u16, Vec<u8>, Vec<u8>)>,
}

/// What the program states of a verdict that occupies its cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The verdict's cell-entry id, `H(DSM/storage/cell-entry/v1 || 0 || verdict)`.
    pub entry_id: D32,
    pub k_verdict: D32,
    pub outcome: Vec<u8>,
    /// The index of the outcome's table entry.
    pub entry: usize,
    pub decoded: Decoded,
}

impl Resolved {
    /// F_verdict's 11 cells: its key, the entry id, K_verdict, the outcome (four cells and g^length).
    pub fn fact_cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        c.extend(cells(&self.entry_id));
        c.extend(cells(&self.k_verdict));
        c.extend(label_cells(&self.outcome));
        c.push(gp(self.outcome.len() as u64));
        c
    }

    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }
}

struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refused> {
        let end = self.i.checked_add(n).filter(|&e| e <= self.b.len()).ok_or("DoesNotDecode")?;
        let out = &self.b[self.i..end];
        self.i = end;
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, Refused> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }

    fn u32(&mut self) -> Result<usize, Refused> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")) as usize)
    }

    fn count(&mut self, max: usize) -> Result<usize, Refused> {
        let n = self.u32()?;
        if n == 0 || n > max { Err("DoesNotDecode") } else { Ok(n) }
    }

    fn var(&mut self, max: usize) -> Result<Vec<u8>, Refused> {
        let n = self.count(max)?;
        Ok(self.take(n)?.to_vec())
    }

    /// `read_key`: SPX256f (0x0002), the only algorithm Core's `sigalg::public_key_len` knows, and its 64-byte key.
    fn key(&mut self) -> Result<(u16, Vec<u8>), Refused> {
        let alg = self.u16()?;
        let len = self.u32()?;
        if alg != 0x0002 || len != PK_BYTES {
            return Err("DoesNotDecode");
        }
        Ok((alg, self.take(len)?.to_vec()))
    }
}

/// `u16be(alg) || u32be(|key|) || key`: what signers are ordered by.
fn canonical(alg: u16, key: &[u8]) -> Vec<u8> {
    let mut out = alg.to_be_bytes().to_vec();
    out.extend_from_slice(&(key.len() as u32).to_be_bytes());
    out.extend_from_slice(key);
    out
}

/// Core's `EscrowVerdict::decode`: the envelope 00 64 00 01, Y, the table (counts in range, labels strictly
/// ascending, each entry's signers strictly ascending), the outcome, the signatures (1 to 4, their signers strictly
/// ascending), nothing after.
pub fn decode(b: &[u8]) -> Result<Decoded, Refused> {
    let mut c = Cursor { b, i: 0 };
    if c.take(4)? != [0x00, 0x64, 0x00, 0x01] {
        return Err("DoesNotDecode");
    }
    let y: D32 = c.take(32)?.try_into().expect("32");
    let n = c.count(MAX_BRANCHES)?;
    let mut table: Vec<Entry> = Vec::with_capacity(n);
    for _ in 0..n {
        let label = c.var(MAX_LABEL)?;
        let ns = c.count(MAX_SIGNERS)?;
        let mut keys = Vec::with_capacity(ns);
        for _ in 0..ns {
            let (_, k) = c.key()?;
            keys.push(<[u8; PK_BYTES]>::try_from(k.as_slice()).expect("64"));
        }
        if keys.windows(2).any(|w| w[0] >= w[1]) {
            return Err("DoesNotDecode");
        }
        if table.last().is_some_and(|l| l.label >= label) {
            return Err("DoesNotDecode");
        }
        table.push(Entry { label, keys });
    }
    let outcome = c.var(MAX_LABEL)?;
    let m = c.count(MAX_SIGNERS)?;
    let mut signatures = Vec::with_capacity(m);
    for _ in 0..m {
        let (alg, key) = c.key()?;
        let sig = c.var(usize::MAX >> 1)?;
        signatures.push((alg, key, sig));
    }
    let signers: Vec<Vec<u8>> = signatures.iter().map(|(a, k, _)| canonical(*a, k)).collect();
    if signers.windows(2).any(|w| w[0] >= w[1]) {
        return Err("DoesNotDecode");
    }
    if c.i != b.len() {
        return Err("DoesNotDecode");
    }
    Ok(Decoded { y, table, outcome, signatures })
}

/// tau's preimage: `u8(n) || per entry u32be(|o|) || o || u8(|signers|) || signers`.
pub fn table_preimage(t: &[Entry]) -> Vec<u8> {
    let mut out = vec![t.len() as u8];
    for e in t {
        out.extend_from_slice(&(e.label.len() as u32).to_be_bytes());
        out.extend_from_slice(&e.label);
        out.push(e.keys.len() as u8);
        for k in &e.keys {
            out.extend_from_slice(&canonical(0x0002, k));
        }
    }
    out
}

/// `K_verdict = H(verdict-cell || Y || tau)`.
pub fn cell_of(d: &Decoded) -> D32 {
    let tau = h(TAG_ESCROW_OUTCOME_TABLE, &[&table_preimage(&d.table)]);
    h(TAG_ESCROW_VERDICT_CELL, &[&d.y, &tau])
}

/// `m(o) = H(statement || K_verdict || u32be(|o|) || o)`.
pub fn statement(k: &D32, outcome: &[u8]) -> D32 {
    h(TAG_ESCROW_STATEMENT, &[k, &(outcome.len() as u32).to_be_bytes(), outcome])
}

/// What Core's `verdict_occupying(bytes, cell)` decides, in its order: decode, the cell, the outcome in the table,
/// the signers exactly the outcome's, each signature over m(outcome).
pub fn resolve(bytes: &[u8], cell: &D32) -> Result<Resolved, Refused> {
    let d = decode(bytes)?;
    if cell_of(&d) != *cell {
        return Err("NotThisCell");
    }
    let entry = d.table.iter().position(|e| e.label == d.outcome).ok_or("OutcomeNotInTable")?;
    let want = &d.table[entry].keys;
    if d.signatures.len() != want.len() || d.signatures.iter().zip(want).any(|((_, k, _), w)| k.as_slice() != w.as_slice()) {
        return Err("NotTheOutcomesSigners");
    }
    let m = statement(cell, &d.outcome);
    for (_, k, sig) in &d.signatures {
        let pk: [u8; PK_BYTES] = k.as_slice().try_into().expect("64");
        if sig.len() != SIG_BYTES || !crate::spx::verifies(&pk, &m, sig) {
            return Err("Signature");
        }
    }
    Ok(Resolved {
        entry_id: crate::fact::entry_digest(bytes),
        k_verdict: *cell,
        outcome: d.outcome.clone(),
        entry,
        decoded: d,
    })
}

// ── the program's side ──────────────────────────────────────────────────────────────────────────────────────────

/// The arms, in the program's order (`vd_op`).
pub mod arm {
    pub const HEAD: u64 = 0;
    pub const ENTRY: u64 = 1;
    pub const OUTCOME: u64 = 2;
    pub const SIGNATURE: u64 = 3;
}

/// What the next step reads.
pub const AT_DONE: u8 = 4;

/// The state between two steps (`guests/sofi_verdict.py`, VD_*), as the program holds it at a segment's end: the id
/// stream has taken the verdict's bytes to the position. Offsets are the verdict's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub p: u64,
    pub at: u8,
    pub run: u64,
    pub id: Hash,
    pub tau: Option<Hash>,
    /// Y, then K_verdict after the last entry.
    pub yk: D32,
    pub query: Option<Vec<u8>>,
    pub prev: Vec<u8>,
    pub found: bool,
    pub keys: Vec<[u8; PK_BYTES]>,
    pub m: D32,
    pub j: u64,
}

/// One step of a plan: its arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u64,
}

fn byte(e: &[u8], i: u64) -> u8 {
    e.get(i as usize).copied().unwrap_or(0)
}

fn span(e: &[u8], from: u64, n: u64) -> Vec<u8> {
    (from..from + n).map(|i| byte(e, i)).collect()
}

fn u32_at(e: &[u8], at: u64) -> u64 {
    u64::from(u32::from_be_bytes(span(e, at, 4).try_into().expect("4")))
}

/// `te_lt`'s hint for A < B: 1 before the first place the 64 padded bytes differ.
fn lt_hint(a: &[u8], b: &[u8]) -> Vec<F128> {
    let (pa, pb) = (padded(a), padded(b));
    let d = (0..64).find(|&k| pa[k] != pb[k]).unwrap_or(64);
    (0..64).map(|k| F128::new(u64::from(k < d), 0)).collect()
}

impl Image {
    /// The state before the verdict's first byte: the id stream taking from it, tau after its tag.
    pub fn start() -> Self {
        Image {
            p: 0,
            at: 0,
            run: 0,
            id: Hash::tagged(TAG_CELL_ENTRY),
            tau: None,
            yk: [0; 32],
            query: None,
            prev: Vec::new(),
            found: false,
            keys: Vec::new(),
            m: [0; 32],
            j: 0,
        }
    }

    fn tau_stream(&self) -> Hash {
        self.tau.clone().unwrap_or_else(|| Hash::tagged(TAG_ESCROW_OUTCOME_TABLE))
    }

    /// The state's cells (VD_*), its stream pointers as zero.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let m = |x: u64| gp(M_OFF + x);
        let mut out = vec![m(self.p), gp(u64::from(self.at)), gp(self.run), m(self.p), z, z];
        out.extend(cells(&self.yk));
        match &self.query {
            Some(q) => {
                out.extend(label_cells(q));
                out.push(gp(q.len() as u64));
            }
            None => {
                out.extend([z; 4]);
                out.push(gp(0));
            }
        }
        out.extend(label_cells(&self.prev));
        out.push(gp(self.prev.len() as u64));
        out.push(F128::new(u64::from(self.found), 0));
        out.push(gp(self.keys.len() as u64));
        for j in 0..MAX_SIGNERS {
            match self.keys.get(j) {
                Some(k) => out.extend(byte_cells(k)),
                None => out.extend([z; 4]),
            }
        }
        out.extend(cells(&self.m));
        out.push(gp(self.j));
        debug_assert_eq!(out.len(), STATE_CELLS);
        out
    }

    /// The state's digest, as `vd_digest` hashes it.
    pub fn digest(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_STATE, &[]));
        for c in self.cells() {
            hasher.update(&cell_bytes(&c));
        }
        for s in [&self.id, &self.tau_stream()] {
            for c in stream_cells(s) {
                hasher.update(&cell_bytes(&c));
            }
        }
        *hasher.finalize().as_bytes()
    }

    /// The id stream takes the bytes [from, to).
    fn take(&mut self, e: &[u8], from: u64, to: u64) {
        if to > from {
            self.id.absorb(&span(e, from, to - from));
        }
    }

    /// The program's next step over the verdict `e` whose outcome is `outcome`: the state after it, and with `hints`
    /// the step's hints as the program pops them. `None` at the verdict's end. It checks nothing.
    pub fn step(&mut self, e: &[u8], outcome: &[u8], hints: Option<&mut Streams>) -> Option<Step> {
        let from = self.p;
        let want = hints.is_some();
        let mut out: Vec<(String, Vec<F128>)> = Vec::new();
        let mut push = |name: &str, v: Vec<F128>| out.push((name.to_string(), v));
        let arm = match self.at {
            AT_DONE => return None,
            0 => {
                self.yk = span(e, from + 4, 32).try_into().expect("32");
                let n = u32_at(e, from + 36);
                push("vd_q", label_cells(outcome));
                push("vd_ql", vec![gp(outcome.len() as u64)]);
                let mut tau = Hash::tagged(TAG_ESCROW_OUTCOME_TABLE);
                tau.absorb(&[n as u8]);
                self.tau = Some(tau);
                self.query = Some(outcome.to_vec());
                self.take(e, from, from + 40);
                self.p = from + 40;
                self.run = n;
                self.at = 1;
                self.j = 0;
                arm::HEAD
            }
            1 => {
                let ll = u32_at(e, from);
                let label = span(e, from + 4, ll);
                let xs = from + 4 + ll;
                let ns = u32_at(e, xs);
                let x1 = xs + 4;
                let key = |j: u64| -> [u8; PK_BYTES] { span(e, x1 + 70 * j + 6, 64).try_into().expect("64") };
                push("te_mask", (0..64).map(|k| F128::new(u64::from(k < ll), 0)).collect());
                push("te_lt", lt_hint(&self.prev, &label));
                for j in 1..ns {
                    push("te_lt", lt_hint(&key(j - 1), &key(j)));
                }
                let eq = !self.found && label == outcome;
                push("vd_eq", vec![F128::new(u64::from(eq), 0)]);
                if eq {
                    self.found = true;
                    self.keys = (0..ns).map(key).collect();
                }
                let xe = x1 + 70 * ns;
                let mut tau = self.tau_stream();
                tau.absorb(&span(e, from, 4 + ll));
                tau.absorb(&[ns as u8]);
                tau.absorb(&span(e, x1, xe - x1));
                self.take(e, from, xe);
                self.prev = label;
                self.p = xe;
                self.run = self.run.saturating_sub(1);
                if self.run == 0 {
                    let td = tau.finalize();
                    let mut kv = Hash::tagged(TAG_ESCROW_VERDICT_CELL);
                    kv.absorb(&self.yk);
                    kv.absorb(&td);
                    self.yk = kv.finalize();
                    self.tau = None;
                    self.at = 2;
                } else {
                    self.tau = Some(tau);
                }
                arm::ENTRY
            }
            2 => {
                let ll = u32_at(e, from);
                push("te_mask", (0..64).map(|k| F128::new(u64::from(k < ll), 0)).collect());
                self.m = statement(&self.yk, &span(e, from + 4, ll));
                let xc = from + 4 + ll;
                self.take(e, from, xc + 4);
                self.p = xc + 4;
                self.run = self.keys.len() as u64;
                self.at = 3;
                self.j = 0;
                arm::OUTCOME
            }
            _ => {
                let x = from + 74;
                if want {
                    let key = self.keys.get(self.j as usize).copied().unwrap_or([0; PK_BYTES]);
                    let sig = span(e, x, SIG_BYTES as u64);
                    for (name, entries) in crate::spx::hints(&key, &self.m, &sig).0 {
                        if matches!(name.as_str(), "sx_r" | "sx_fors_sk" | "sx_kids" | "sx_wots") {
                            for entry in entries {
                                push(&name, entry);
                            }
                        }
                    }
                }
                self.take(e, from, x + SIG_BYTES as u64);
                self.p = x + SIG_BYTES as u64;
                self.run = self.run.saturating_sub(1);
                self.j += 1;
                if self.run == 0 {
                    self.at = AT_DONE;
                }
                arm::SIGNATURE
            }
        };
        drop(push);
        if let Some(h) = hints {
            for (name, v) in out {
                h.push(&name, v);
            }
        }
        Some(Step { arm })
    }
}

// ── plans ───────────────────────────────────────────────────────────────────────────────────────────────────────

/// One segment of a plan: the state it starts from, its steps, the state after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The verdict's read in segments, with the outcome the prover names.
#[derive(Clone, Debug)]
pub struct Plan {
    pub outcome: Vec<u8>,
    pub segments: Vec<Segment>,
}

/// A step's units: the table entries' and the outcome's fixed work (two label and order checks, the streams over
/// the bytes), a signature's 1 (it is alone in its segment).
fn units(e: &[u8], s: &Image) -> u64 {
    match s.at {
        0 => 6_000,
        1 => {
            let ns = u32_at(e, s.p + 4 + u32_at(e, s.p));
            12_000 + 9_000 * ns
        }
        2 => 10_000,
        _ => 1,
    }
}

/// The planner's budget of units for a segment of the table: measured (`aggregation` test `sofi_verdict`).
pub const BUDGET: u64 = 200_000;

/// THE PLANNER'S RULE: each signature alone in its segment; the steps before the first signature (the head, the
/// table's entries, the outcome) filled from the first in segments of at most [`BUDGET`] units, a step never split.
pub fn planned_cuts(e: &[u8], outcome: &[u8]) -> Vec<u64> {
    let mut s = Image::start();
    let mut cuts = Vec::new();
    let mut used = 0u64;
    loop {
        let before = s.clone();
        if before.at == AT_DONE {
            break;
        }
        let u = units(e, &before);
        if before.at == 3 {
            if before.p != 0 {
                cuts.push(before.p);
            }
            used = 0;
        } else if used + u > BUDGET && used != 0 {
            cuts.push(before.p);
            used = 0;
        }
        used += u;
        if s.step(e, outcome, None).is_none() {
            break;
        }
    }
    cuts.dedup();
    cuts
}

impl Plan {
    /// The read of `e` cut at the verdict offsets `cuts` (ascending), each at a step's start.
    pub fn new(e: &[u8], outcome: &[u8], cuts: &[u64]) -> Plan {
        let mut s = Image::start();
        let mut segments = Vec::new();
        for &cut in cuts {
            if s.at == AT_DONE || cut <= s.p {
                continue;
            }
            let from = s.clone();
            let mut steps = Vec::new();
            while s.p < cut {
                match s.step(e, outcome, None) {
                    Some(step) => steps.push(step),
                    None => break,
                }
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        if s.at != AT_DONE {
            let from = s.clone();
            let mut steps = Vec::new();
            while let Some(step) = s.step(e, outcome, None) {
                steps.push(step);
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { outcome: outcome.to_vec(), segments }
    }

    /// The planner's plan of `e` with `outcome`.
    pub fn planned(e: &[u8], outcome: &[u8]) -> Plan {
        Plan::new(e, outcome, &planned_cuts(e, outcome))
    }

    /// The digests segment `k` starts from and ends at: the start constant for the first, a state's digest between
    /// two segments, and the fact for the last.
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { Image::start().digest() } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() { *fact } else { seg.to.digest() };
        (from, to)
    }

    /// Whether segment `k` verifies a signature.
    pub fn signs(&self, k: usize) -> bool {
        self.segments[k].steps.iter().any(|t| t.arm == arm::SIGNATURE)
    }

    /// The hints of segment `k`, as `vd_segment` pops them.
    pub fn hints(&self, e: &[u8], k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mut m = TAG_CELL_ENTRY.to_vec();
        m.push(0);
        m.extend_from_slice(e);
        let c0 = (M_OFF + seg.from.p) / 16 - 1;
        let c1 = (M_OFF + seg.to.p + 128) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < m.len() {
            let hi = m.len().min(lo + 16 * src.len());
            for (c, v) in byte_cells(&m[lo..hi]).into_iter().enumerate() {
                src[c] = v;
            }
        }
        w.push("vd_first", one(bit(first)));
        w.push("vd_last", one(bit(last)));
        w.push("vd_c0", one(gp(c0)));
        w.push("vd_nch", one(gp(nch)));
        w.push("vd_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("vd_src", sixteen.to_vec());
        }
        if !first {
            w.push("vd_s0", seg.from.cells());
            w.push("vd_sw", stream_cells(&seg.from.id));
            w.push("vd_tw", stream_cells(&seg.from.tau_stream()));
        }
        let mut s = seg.from.clone();
        for step in &seg.steps {
            w.push("vd_op", one(gp(step.arm)));
            s.step(e, &self.outcome, Some(w));
        }
        debug_assert_eq!(s, seg.to);
    }
}

/// A segment's statement cells (`vd_statement`): 43, 0, the digest it starts from, the digest it ends at or, the
/// last, the fact, first, last.
pub fn statement_cells(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(MARK, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}
