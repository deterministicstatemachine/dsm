//! The release segment program (`guests/rel_seg.py`, research build): a faucet claimant's reserve release of any
//! layout Core accepts, read in segments, each signature verified in the proof that holds its bytes.
//!
//! Core reads a release with `decode_and_verify_release` (prost, re-encode equality, the release's signature) and,
//! in `release_constructible`, decodes the claimant's directory entry (`DirectoryEntry::decode`, the same strictness)
//! and verifies it (`DirectoryEntry::verify`). So the entry's counter is any `u64`, the release's generation and
//! position too (the position may be left out at 0), the entry's authority evidence any evidence (its own proof, the
//! authority leaf, decides it), and the entry at most `MAX_DIRECTORY_ENTRY_BYTES`. Three parts:
//! - the reference: [`resolve`], what Core checks of a release that is not about its parent and not the entry's
//!   evidence, giving the fact (`facts::release`);
//! - the program's side: the state between two steps ([`Image`]) and its digest, the steps ([`Image::step`]);
//! - a plan of segments ([`Plan`], [`planned_cuts`]), a segment's hints ([`Plan::hints`]) and its statement.
//!
//! [`Image::step`] is the program's step, not the reference's: it moves as the program's arms move and checks
//! nothing, so it also lays out releases the program refuses (the refusal is the program's own).

use crate::econ::{
    TAG_AUTHORITY_EVIDENCE, TAG_DEVID, TAG_DIRECTORY_ENTRY, TAG_RELEASE, TAG_RELEASE_SIGN, TAG_STORAGE_OBJECT,
};
use crate::program::{cell, cells, gp, literal};
use crate::reference::{D32, h};
use crate::spx::{PK_BYTES, SIG_BYTES};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/rel_seg.py");

/// Envelope byte j is byte 30 + j of M (the address's tag and its zero byte first).
pub const M_OFF: u64 = TAG_RELEASE.len() as u64 + 1;
/// `native_reserve::MAX_DIRECTORY_ENTRY_BYTES`: the longest claimant directory entry Core takes.
pub const MAX_ENTRY_BYTES: u64 = 262_144;
/// The state's cells (`guests/rel_seg.py`, RS_STW).
pub const STATE_CELLS: usize = 39;
/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/release-stream/state/v1";

const CONSTANTS: &str =
    "# ======================================================================== release segments: constants";
const FUNCTIONS: &str =
    "# ======================================================================== release segments: functions";

// ── the reference ───────────────────────────────────────────────────────────────────────────────────────────────

/// Why a release is refused.
pub type Refused = &'static str;

/// A release Core accepts but for its parent and its entry's authority evidence: its fact's values.
pub struct Resolved {
    pub release: crate::facts::Release,
}

impl Resolved {
    /// The fact the program states of the whole read.
    pub fn fact(&self) -> D32 {
        crate::facts::release(&self.release)
    }
}

/// What Core checks of `envelope` that is not about the parent it succeeds and not the entry's authority evidence:
/// `decode_and_verify_release` (the strict decode, the release's signature by the claimant's key over the body's
/// digest), the claimant's directory entry decoded strictly (`DirectoryEntry::decode`), and of
/// `release_constructible` the reserve (the network's: the only reserve whose lineage a carry extends), the payout,
/// and `claimant_entitled` but the evidence: the claimant's device id the recipient's, the entry naming the recipient,
/// the key and the AttA, the entry's keys' lengths and distinctness, the entry's signature by its AK. The entry's
/// evidence is the authority leaf's, owed by the reserve step; Core's `verify_authority_evidence` refuses empty
/// evidence, so it is refused here too (proto3 leaves an empty field out, and the program reads it written).
pub fn resolve(envelope: &[u8]) -> Result<Resolved, Refused> {
    use crate::econ::{era_reserve_id, release, release_entitled};
    let (r, parts) = release(envelope).map_err(|e| e.0)?;
    if r.reserve_id != era_reserve_id(crate::facts::NETWORK) {
        return Err("release names another reserve");
    }
    release_entitled(&r).map_err(|e| e.0)?;
    if parts.entry_evidence.is_empty() {
        return Err("the claimant's entry carries no authority evidence");
    }
    if !crate::spx::verifies(&r.claimant_key, &r.sign_digest, parts.signature) {
        return Err("the release's signature does not verify");
    }
    if !crate::spx::verifies(&r.entry.key, &r.entry.sign_digest, parts.entry_signature) {
        return Err("the claimant's entry is not signed by its AK");
    }
    Ok(Resolved {
        release: crate::facts::Release {
            addr: r.addr,
            parent_root: r.parent_root,
            generation: r.generation,
            position: r.recipient_position,
            genesis: r.recipient_genesis,
            device: r.recipient_device,
            operation_digest: r.recipient_operation_digest,
            storage_set_id: r.storage_set_id,
            key: r.claimant_key,
            entry_evidence_addr: h(TAG_AUTHORITY_EVIDENCE, &[parts.entry_evidence]),
            entry_authority_position: r.entry.authority_position,
            sign_digest: r.sign_digest,
            entry_sign_digest: r.entry.sign_digest,
        },
    })
}

// ── the program's side ─────────────────────────────────────────────────────────────────────────────────────────

/// The arms of a step, as the program numbers them; each reads the state its code names (`RT_*`).
pub mod arm {
    pub const HEAD: u64 = 0;
    pub const CLAIM: u64 = 1;
    pub const RUN: u64 = 2;
    pub const TAIL: u64 = 3;
    pub const ENTRY_SIGNATURE: u64 = 4;
    pub const RELEASE_SIGNATURE: u64 = 5;
}

pub const AT_HEAD: u8 = 0;
pub const AT_CLAIM: u8 = 1;
pub const AT_RUN: u8 = 2;
pub const AT_TAIL: u8 = 3;
pub const AT_ESIG: u8 = 4;
pub const AT_RSIG: u8 = 5;
pub const AT_DONE: u8 = 6;

/// The four streams, in the state's order: the address, the body's digest, the entry's digest, the evidence's
/// address.
const A: usize = 0;
const B: usize = 1;
const C: usize = 2;
const D: usize = 3;

/// The state between two steps (`guests/rel_seg.py`, RQ_*), as the program holds it at a segment's end: every stream
/// taking bytes has taken them to the position. Offsets are the envelope's; 0 for an end not yet read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub p: u64,
    pub at: u8,
    pub run: u64,
    pub streams: [Hash; 4],
    pub taking: [bool; 4],
    pub parent_root: D32,
    pub generation: u64,
    pub position: u64,
    pub genesis: D32,
    pub device: D32,
    pub body_end: u64,
    pub operation_digest: D32,
    pub set: D32,
    pub key: [u8; PK_BYTES],
    pub authority_position: D32,
    pub claimant_end: u64,
    pub entry_end: u64,
    pub entry_body_end: u64,
    pub evidence_addr: D32,
    pub entry_sign_digest: D32,
    pub sign_digest: D32,
}

/// One step of a plan: its arm, and of a run its count (0 otherwise).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u64,
    pub take: u64,
}

fn byte(e: &[u8], i: u64) -> u8 {
    e.get(i as usize).copied().unwrap_or(0)
}

fn span(e: &[u8], from: u64, n: u64) -> Vec<u8> {
    (from..from + n).map(|i| byte(e, i)).collect()
}

fn d32(e: &[u8], at: u64) -> D32 {
    span(e, at, 32).try_into().expect("32 bytes")
}

/// A length's varint at `at` without checks, as `ss_head` reads one (one to three bytes): its value and width.
fn head(e: &[u8], at: u64) -> (u64, u64) {
    let mut v = 0u64;
    for i in 0..3 {
        let b = byte(e, at + i);
        v |= u64::from(b & 0x7f) << (7 * i);
        if b < 0x80 {
            return (v, i + 1);
        }
    }
    (v, 3)
}

/// A value's varint at `at` without checks, as `rr_vint` reads one (one to ten bytes): its value and width.
fn varint(e: &[u8], at: u64) -> (u64, u64) {
    let mut v = 0u64;
    for i in 0..10 {
        let b = byte(e, at + i);
        v |= u64::from(b & 0x7f).wrapping_shl(7 * i as u32);
        if b < 0x80 {
            return (v, i + 1);
        }
    }
    (v, 10)
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

impl Image {
    /// The state before the envelope's first byte: the address's stream after its tag, the other three before their
    /// bytes begin, after their tags.
    pub fn start() -> Self {
        Image {
            p: 0,
            at: AT_HEAD,
            run: 0,
            streams: [
                Hash::tagged(TAG_RELEASE),
                Hash::tagged(TAG_RELEASE_SIGN),
                Hash::tagged(TAG_DIRECTORY_ENTRY),
                Hash::tagged(TAG_AUTHORITY_EVIDENCE),
            ],
            taking: [true, false, false, false],
            parent_root: [0; 32],
            generation: 0,
            position: 0,
            genesis: [0; 32],
            device: [0; 32],
            body_end: 0,
            operation_digest: [0; 32],
            set: [0; 32],
            key: [0; PK_BYTES],
            authority_position: [0; 32],
            claimant_end: 0,
            entry_end: 0,
            entry_body_end: 0,
            evidence_addr: [0; 32],
            entry_sign_digest: [0; 32],
            sign_digest: [0; 32],
        }
    }

    /// The state's cells (`guests/rel_seg.py`, RQ_*), its stream pointers as zero.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let m = |x: u64| gp(M_OFF + x);
        let end = |x: u64| if x == 0 { z } else { m(x) };
        let from = |k: usize| if self.taking[k] { m(self.p) } else { F128::new(1, 0) };
        let value = |v: u64| F128::new(v, 0);
        let mut out = vec![m(self.p), gp(u64::from(self.at)), gp(self.run)];
        for k in 0..4 {
            out.push(from(k));
            out.push(z);
        }
        out.extend(cells(&self.parent_root));
        out.push(value(self.generation));
        out.push(value(self.position));
        out.extend(cells(&self.genesis));
        out.extend(cells(&self.device));
        out.push(end(self.body_end));
        out.extend(cells(&self.operation_digest));
        out.extend(cells(&self.set));
        out.extend(byte_cells(&self.key));
        out.extend(cells(&self.authority_position));
        out.push(end(self.claimant_end));
        out.push(end(self.entry_end));
        out.push(end(self.entry_body_end));
        out.extend(cells(&self.evidence_addr));
        out.extend(cells(&self.entry_sign_digest));
        out.extend(cells(&self.sign_digest));
        debug_assert_eq!(out.len(), STATE_CELLS);
        out
    }

    /// The four streams' cells, in the state's order.
    pub fn stream_cells(&self) -> [Vec<F128>; 4] {
        [
            stream_cells(&self.streams[A]),
            stream_cells(&self.streams[B]),
            stream_cells(&self.streams[C]),
            stream_cells(&self.streams[D]),
        ]
    }

    /// The state's digest, as `rr_digest` hashes it.
    pub fn digest(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_STATE, &[]));
        for c in self.cells().iter().chain(self.stream_cells().iter().flatten()) {
            hasher.update(&cell_bytes(c));
        }
        *hasher.finalize().as_bytes()
    }

    /// The bytes [from, to) taken by every stream taking bytes.
    fn take(&mut self, e: &[u8], from: u64, to: u64) {
        if to > from {
            let bytes = span(e, from, to - from);
            for k in 0..4 {
                if self.taking[k] {
                    self.streams[k].absorb(&bytes);
                }
            }
        }
    }

    /// The program's next step of the envelope `e`: the arm the bytes name, and the state after it; a run stops at
    /// `until` (a cut). With `hints`, the step's hints as the program pops them. `None` at the release's end. It
    /// checks nothing.
    pub fn step(&mut self, e: &[u8], until: Option<u64>, hints: Option<&mut Streams>) -> Option<Step> {
        let from = self.p;
        let want = hints.is_some();
        let mut out: Vec<(String, Vec<F128>)> = Vec::new();
        let mut push = |name: &str, v: Vec<F128>| out.push((name.to_string(), v));
        let one = |x: F128| vec![x];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mut take = 0;
        let arm = match self.at {
            AT_DONE => return None,
            AT_HEAD => {
                let (len, vl) = head(e, from + 1);
                let q = from + 1 + vl;
                self.body_end = q + len;
                self.parent_root = d32(e, q + 36);
                let (g, gw) = varint(e, q + 69);
                push("rr_vw", one(gp(gw)));
                self.generation = g;
                let x = q + 69 + gw;
                self.genesis = d32(e, x + 5);
                self.device = d32(e, x + 39);
                let y = x + 71;
                let written = byte(e, y) == 0x38;
                push("rr_hp", one(bit(written)));
                let z = if written {
                    let (v, w) = varint(e, y + 1);
                    push("rr_vw", one(gp(w)));
                    self.position = v;
                    y + 1 + w
                } else {
                    self.position = 0;
                    y
                };
                self.take(e, from, q);
                self.taking[B] = true;
                self.take(e, q, z);
                self.p = z;
                self.at = AT_CLAIM;
                arm::HEAD
            }
            AT_CLAIM => {
                self.operation_digest = d32(e, from + 2);
                self.set = d32(e, from + 36);
                let (cl, cw) = head(e, from + 69);
                let c = from + 69 + cw;
                self.claimant_end = c + cl;
                self.key = span(e, c + 2, PK_BYTES as u64).try_into().expect("64 bytes");
                let (el, ew) = head(e, c + 101);
                let en = c + 101 + ew;
                self.entry_end = en + el;
                let (bl, bw) = head(e, en + 1);
                let eb = en + 1 + bw;
                self.entry_body_end = eb + bl;
                let y = eb + 1355;
                let written = byte(e, y) == 0x30;
                push("rr_hc", one(bit(written)));
                let u = if written {
                    let (_, w) = varint(e, y + 1);
                    push("rr_vw", one(gp(w)));
                    y + 1 + w
                } else {
                    y
                };
                self.authority_position = d32(e, u + 2);
                let (vl, vw) = head(e, u + 35);
                let ev = u + 35 + vw;
                self.take(e, from, eb);
                self.taking[C] = true;
                self.take(e, eb, ev);
                self.taking[D] = true;
                self.p = ev;
                self.run = vl;
                self.at = AT_RUN;
                arm::CLAIM
            }
            AT_RUN => {
                take = self.run;
                if let Some(u) = until {
                    take = take.min(u.saturating_sub(from).max(1));
                }
                push("rr_take", one(gp(take)));
                self.take(e, from, from + take);
                self.p = from + take;
                self.run -= take;
                if self.run == 0 {
                    self.at = AT_TAIL;
                }
                arm::RUN
            }
            AT_TAIL => {
                self.evidence_addr = self.streams[D].finalize();
                self.taking[D] = false;
                let x = from + 132;
                self.take(e, from, x);
                self.entry_sign_digest = self.streams[C].finalize();
                self.taking[C] = false;
                let l1 = span(e, from + 2, 64);
                let l2 = span(e, from + 68, 64);
                let key = self.key.to_vec();
                for (a, b) in [(&l1, &key), (&l2, &key), (&l2, &l1)] {
                    let (s, inv) = differ(a, b);
                    push("rr_sel", s);
                    push("rr_inv", one(inv));
                }
                self.take(e, x, x + 4);
                self.p = x + 4;
                self.at = AT_ESIG;
                arm::TAIL
            }
            AT_ESIG => {
                let sig = span(e, from, SIG_BYTES as u64);
                if want {
                    signature_hints(&self.key, &self.entry_sign_digest, &sig, &mut push);
                }
                let p2 = from + SIG_BYTES as u64;
                self.take(e, from, p2);
                self.sign_digest = self.streams[B].finalize();
                self.taking[B] = false;
                self.take(e, p2, p2 + 4);
                self.p = p2 + 4;
                self.at = AT_RSIG;
                arm::ENTRY_SIGNATURE
            }
            _ => {
                let sig = span(e, from, SIG_BYTES as u64);
                if want {
                    signature_hints(&self.key, &self.sign_digest, &sig, &mut push);
                }
                let p2 = from + SIG_BYTES as u64;
                self.take(e, from, p2);
                self.p = p2;
                self.at = AT_DONE;
                arm::RELEASE_SIGNATURE
            }
        };
        drop(push);
        if let Some(h) = hints {
            for (name, v) in out {
                h.push(&name, v);
            }
        }
        Some(Step { arm, take })
    }
}

/// The first of the four 16-byte cells in which two 64-byte values differ (one-hot), and the inverse of the
/// difference there; zero when they are the same (the program then refuses).
fn differ(a: &[u8], b: &[u8]) -> (Vec<F128>, F128) {
    let z = F128::new(0, 0);
    let mut sel = vec![z; 4];
    for k in 0..4 {
        let (x, y) = (cell(&a[16 * k..16 * k + 16]), cell(&b[16 * k..16 * k + 16]));
        if x != y {
            sel[k] = F128::new(1, 0);
            return (sel, (x + y).inv());
        }
    }
    (sel, z)
}

/// The SPX256f check's hints for the signature `sig` by `key` over `digest`, as `sx_verify` pops them.
fn signature_hints(key: &[u8; PK_BYTES], digest: &D32, sig: &[u8], push: &mut dyn FnMut(&str, Vec<F128>)) {
    for (name, entries) in crate::spx::hints(key, digest, sig).0 {
        if matches!(name.as_str(), "sx_r" | "sx_fors_sk" | "sx_kids" | "sx_wots") {
            for entry in entries {
                push(&name, entry);
            }
        }
    }
}

// ── the program's source ────────────────────────────────────────────────────────────────────────────────────────

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

/// The program's constants and functions for another program to take in (the aggregation guest): that program has
/// the bundle segment program's, the SPX256f program's, the successor segment program's and the authority segment
/// program's already.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The digest the first segment states it starts from: the start state's.
pub fn start_digest() -> D32 {
    Image::start().digest()
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (name, tag) in [
        ("RS_ADDR0", TAG_RELEASE),
        ("RS_BODY0", TAG_RELEASE_SIGN),
        ("RS_ENT0", TAG_DIRECTORY_ENTRY),
        ("RS_EVD0", TAG_AUTHORITY_EVIDENCE),
        ("RS_DEV0", TAG_DEVID),
    ] {
        out.insert(format!("{name}_PLACEHOLDER"), cell_list(&stream_cells(&Hash::tagged(tag))));
    }
    out.extend(pair("RS_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("RS_START", &start_digest()));
    out.extend(pair("RS_RES", &crate::econ::era_reserve_id(crate::facts::NETWORK)));
    out.extend(pair("RS_KREL", &h(crate::facts::TAG_RELEASE_FACT, &[])));
    let outer = [TAG_STORAGE_OBJECT, &[0], TAG_RELEASE].concat();
    assert_eq!(outer.len(), 48, "the address's outer message before the payload's digest: three cells");
    out.insert("RS_OUT_PLACEHOLDER".to_string(), cell_list(&byte_cells(&outer)));
    out
}

/// The source of a program of this file's functions with `main`, and the placeholders it is parsed with: the
/// authority segment program's source (the successor program's streams, the SPX256f check, `as_take` and `as_at`)
/// with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::authority_seg_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the release segment program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

// ── plans ───────────────────────────────────────────────────────────────────────────────────────────────────────

/// One segment of a plan: the state it starts from, its steps, the state after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The release's read in segments.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
}

impl Plan {
    /// The read of `e` cut at the envelope offsets `cuts` (ascending): a cut inside the evidence's run falls there,
    /// any other at the end of the step it falls in.
    pub fn new(e: &[u8], cuts: &[u64]) -> Plan {
        let mut s = Image::start();
        let mut segments = Vec::new();
        for &cut in cuts {
            if s.at == AT_DONE || cut <= s.p {
                continue;
            }
            let from = s.clone();
            let mut steps = Vec::new();
            while s.p < cut {
                match s.step(e, Some(cut), None) {
                    Some(step) => steps.push(step),
                    None => break,
                }
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        if s.at != AT_DONE {
            let from = s.clone();
            let mut steps = Vec::new();
            while let Some(step) = s.step(e, None, None) {
                steps.push(step);
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { segments }
    }

    /// The digests segment `k` starts from and ends at: the start constant for the first, a state's digest between
    /// two segments, and the fact for the last (`fact`, what the program states of a whole read).
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { start_digest() } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() { *fact } else { seg.to.digest() };
        (from, to)
    }

    /// Whether segment `k` verifies a signature.
    pub fn signs(&self, k: usize) -> bool {
        self.segments[k].steps.iter().any(|t| matches!(t.arm, arm::ENTRY_SIGNATURE | arm::RELEASE_SIGNATURE))
    }

    /// The hints of segment `k`, as `rr_segment` pops them.
    pub fn hints(&self, e: &[u8], k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mut m = TAG_RELEASE.to_vec();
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
        w.push("rr_first", one(bit(first)));
        w.push("rr_last", one(bit(last)));
        w.push("rr_c0", one(gp(c0)));
        w.push("rr_nch", one(gp(nch)));
        w.push("rr_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("rr_src", sixteen.to_vec());
        }
        if !first {
            w.push("rr_s0", seg.from.cells());
            let [sa, sb, sc, sd] = seg.from.stream_cells();
            w.push("rr_sa", sa);
            w.push("rr_sb", sb);
            w.push("rr_sc", sc);
            w.push("rr_sd", sd);
        }
        let mut s = seg.from.clone();
        for step in &seg.steps {
            w.push("rr_op", one(gp(step.arm)));
            let until = (step.arm == arm::RUN).then_some(s.p + step.take);
            s.step(e, until, Some(w));
        }
        debug_assert_eq!(s, seg.to);
    }
}

/// A segment's statement cells (`rr_statement`): 11, 0, the digest it starts from, the digest it ends at or, the
/// last, the fact, first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(11, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}

// ── the planner ─────────────────────────────────────────────────────────────────────────────────────────────────

/// What a proof may hold, in the planner's units (bytes hashed by each stream taking them, a step's fixed work
/// counted as the bytes it is worth): a segment that verifies a signature holds that and `sig` units; any other
/// `plain` units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub sig: u64,
    pub plain: u64,
}

/// The planner's budgets, the authority segments' (`authority_seg_program::BUDGET`): a segment verifying a signature
/// holds `sig` more and its node verifies no child; any other's node also verifies the run before it.
pub const BUDGET: Budget = Budget { sig: 120_000, plain: 400_000 };

/// Units of a stream's bytes: about the interpreter's cycles.
const PER_BYTE_NUM: u64 = 31;
const PER_BYTE_DEN: u64 = 100;

fn byte_units(bytes: u64) -> u64 {
    (bytes * PER_BYTE_NUM).div_ceil(PER_BYTE_DEN)
}

fn streams_taking(s: &Image) -> u64 {
    s.taking.iter().filter(|&&t| t).count() as u64
}

/// A step's units: its bytes, once for each stream taking them, and its fixed work. The entry's signature's second
/// stream (the body's digest takes it as the address does) is counted against the signature segment's room.
pub fn units(before: &Image, after: &Image, step: &Step) -> u64 {
    let n = after.p - before.p;
    match step.arm {
        arm::HEAD => byte_units(2 * n) + 6_000,
        arm::CLAIM => byte_units(3 * n) + 10_000,
        arm::RUN => byte_units(streams_taking(before) * n) + 300,
        arm::TAIL => byte_units(4 * n) + 6_000,
        arm::ENTRY_SIGNATURE => byte_units(SIG_BYTES as u64),
        _ => 0,
    }
}

/// THE PLANNER'S RULE: segments are filled from the envelope's first byte, a step never split but the evidence's run
/// (cut at the byte where the budget is reached); a segment holds at most one signature, and the segment that holds
/// one holds no more than `budget.sig` other units.
pub fn planned_cuts(e: &[u8], budget: &Budget) -> Vec<u64> {
    let mut s = Image::start();
    let mut cuts = Vec::new();
    let (mut used, mut has_sig) = (0u64, false);
    loop {
        let before = s.clone();
        let room = if has_sig { budget.sig } else { budget.plain };
        let until = match before.at {
            AT_RUN => {
                let per = streams_taking(&before).max(1);
                Some(before.p + (room.saturating_sub(used).saturating_sub(300) * PER_BYTE_DEN / PER_BYTE_NUM / per).max(1))
            }
            _ => None,
        };
        let Some(step) = s.step(e, until, None) else { break };
        let u = units(&before, &s, &step);
        let sig = matches!(step.arm, arm::ENTRY_SIGNATURE | arm::RELEASE_SIGNATURE);
        let fits = if sig { !has_sig && used + u <= budget.sig } else { used + u <= room };
        if !fits && used != 0 {
            cuts.push(before.p);
            s = before;
            used = 0;
            has_sig = false;
            continue;
        }
        used += u;
        has_sig |= sig;
    }
    cuts
}

impl Plan {
    /// The planner's plan of `e`.
    pub fn planned(e: &[u8]) -> Plan {
        Plan::new(e, &planned_cuts(e, &BUDGET))
    }
}
