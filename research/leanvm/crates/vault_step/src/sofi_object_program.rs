//! The SoFi policy-object segment program (`guests/sofi_object.py`, research build): F_obj, a policy object by its
//! content address as SoFi validation reads it (`sofi::validation::Evidence::policy_bytes`, `Policies::resolve`).
//!
//! Core takes the bytes its evidence holds under the address a vault state's slot names, re-derives the address
//! under the class's own namespace (`ccb::decode::policy_object_address`: `immutable_addr(namespace, bytes)`), and only
//! then decodes them strictly under the beta profile (`decode_market_policy`, `decode_fee_policy`,
//! `decode_release_policy`). Bytes not held are `Missing::Policy`, bytes that do not re-derive the address
//! `Missing::NonVerifyingObject` (both Incomplete: no verdict), authenticated bytes that do not decode
//! `Invalid::PolicyDoesNotDecode { class }`.
//!
//! The reference here, [`resolve`], is what the program states of one object: its class, the address its bytes take,
//! whether they decode and what they decode to. It is checked against Core's decoders and, over a vault's three
//! objects, against Core's `VaultTerms::resolve` on every row of `research/reserve_vectors/vectors/sofi_object.bin`
//! ([`vault_terms`] is the reader's rule the carry applies to the three facts). Objects longer than [`MAX_OBJECT`]
//! bytes have no proof, and need none: Core never holds one. Its evidence takes policy and terms bytes only through
//! `stored_bytes` (`sofi::resolve` `gather`; the SDK's `read_stored_bytes_kept`), whose every member answer is read
//! under `Bound::Limit(MAX_IMMUTABLE_PAYLOAD_BYTES)` (`storage_node_sdk.rs` `immutable_at`: an answer past 1 MiB is
//! `Unavailable`), and a member refuses a longer put. Such an object is never `Stored`, so Core's verdict is
//! `Missing::Policy` (Incomplete), never Invalid; the vector row `r_market_past_bound` reaches Invalid only by
//! building the evidence directly.

use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_object.py");

const CONSTANTS: &str =
    "# ======================================================================== sofi object: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi object: functions";

/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-object-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-object/v1";
/// The read's first byte in M (cell 0 zero).
pub const M_OFF: u64 = 16;
/// The longest object the program reads (1 MiB).
pub const MAX_OBJECT: usize = 1 << 20;
/// The state's cells (`SO_STW`).
pub const STATE_CELLS: usize = 17;
/// `ccb::FEE_DENOMINATOR`.
pub const FEE_DENOMINATOR: u32 = 10_000;

/// The classes the program reads, in the program's order (`SO_CL` = g^index), with their namespaces: the exercise's
/// four content classes (the three policy objects, and a trader pre-balance, `Evidence::pre_balance`).
pub const CLASSES: [(u16, &[u8]); 4] = [
    (0x0007, b"DSM/market-policy-object/v1"),
    (0x0009, b"DSM/release-policy-object/v1"),
    (0x000A, b"DSM/fee-policy-object/v1"),
    (0x0061, b"DSM/sofi/trader-pre-balance-object/v1"),
];

/// The head a class's object begins with when it decodes, and its exact length.
fn head_of(k: usize) -> (&'static [u8], usize) {
    match k {
        0 => (&[0x00, 0x07, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01], 72),
        1 => (&[0x00, 0x09, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01], 8),
        2 => (&[0x00, 0x0A, 0x00, 0x01], 8),
        _ => (&[0x00, 0x61, 0x00, 0x01], 108),
    }
}

/// What the read states of one object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The class's index in [`CLASSES`].
    pub class: usize,
    /// `immutable_addr(namespace, bytes)`.
    pub address: D32,
    pub decodes: bool,
    /// A market's token a and token b; a fee's basis points.
    pub token_a: D32,
    pub token_b: D32,
    pub fee_bps: u32,
    /// A trader pre-balance's genesis, device, policy commit and amount (`TraderPreBalance::decode`).
    pub genesis: D32,
    pub device: D32,
    pub commit: D32,
    pub amount: u64,
}

/// Why the program has no proof of these bytes.
pub type Refused = &'static str;

/// M's bytes after its zero cell: the class, the object's length, the object.
pub fn read_bytes(class: u16, object: &[u8]) -> Vec<u8> {
    let mut m = class.to_be_bytes().to_vec();
    m.extend_from_slice(&(object.len() as u32).to_be_bytes());
    m.extend_from_slice(object);
    m
}

/// Why `object` does not decode under class `k` (0 the length, 1 a byte of the head, with its index, 2 the tokens'
/// order or the fee), or `None` when it decodes.
fn reason(k: usize, o: &[u8]) -> Option<(u64, usize)> {
    let (head, len) = head_of(k);
    if o.len() != len {
        // A byte of the head differing inside the object is as true a reason; the length is the program's first.
        return Some((0, 0));
    }
    if let Some(i) = (0..head.len()).find(|&i| o[i] != head[i]) {
        return Some((1, i));
    }
    match k {
        0 if o[8..40] >= o[40..72] => Some((2, 0)),
        2 if u32::from_be_bytes(o[4..8].try_into().expect("4")) >= FEE_DENOMINATOR => Some((2, 0)),
        3 if o[100..108] == [0; 8] => Some((2, 0)),
        _ => None,
    }
}

/// What the program states of `m` ([`read_bytes`]), or why it has no proof of it.
pub fn resolve(m: &[u8]) -> Result<Resolved, Refused> {
    if m.len() < 6 {
        return Err("M has no class and length");
    }
    let class = u16::from_be_bytes([m[0], m[1]]);
    let k = CLASSES.iter().position(|(c, _)| *c == class).ok_or("a class the program does not read")?;
    let len = u32::from_be_bytes(m[2..6].try_into().expect("4")) as usize;
    if len > MAX_OBJECT {
        return Err("an object past 1 MiB");
    }
    if m.len() != 6 + len {
        return Err("M is not its object's length");
    }
    let o = &m[6..];
    let decodes = reason(k, o).is_none();
    let mut r = Resolved::content_of(k, o, decodes);
    r.address = content_address(CLASSES[k].1, o);
    Ok(r)
}

/// `immutable_addr(namespace, payload)`.
pub fn content_address(namespace: &[u8], payload: &[u8]) -> D32 {
    crate::sofi_exercise_program::content_address(namespace, payload)
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

impl Resolved {
    /// What the object `o` of class `k` decodes to (zeros when it does not), the address left zero.
    fn content_of(k: usize, o: &[u8], decodes: bool) -> Resolved {
        let d32 = |a: usize| -> D32 { o[a..a + 32].try_into().expect("32") };
        let mut r = Resolved {
            class: k,
            address: [0; 32],
            decodes,
            token_a: [0; 32],
            token_b: [0; 32],
            fee_bps: 0,
            genesis: [0; 32],
            device: [0; 32],
            commit: [0; 32],
            amount: 0,
        };
        if decodes {
            match k {
                0 => (r.token_a, r.token_b) = (d32(8), d32(40)),
                2 => r.fee_bps = u32::from_be_bytes(o[4..8].try_into().expect("4")),
                3 => {
                    (r.genesis, r.device, r.commit) = (d32(4), d32(36), d32(68));
                    r.amount = u64::from_be_bytes(o[100..108].try_into().expect("8"));
                }
                _ => {}
            }
        }
        r
    }

    fn content(&self) -> [F128; 8] {
        let z = F128::new(0, 0);
        let mut c = [z; 8];
        if self.decodes {
            match self.class {
                0 => {
                    let [a0, a1] = cells(&self.token_a);
                    let [b0, b1] = cells(&self.token_b);
                    c[..4].copy_from_slice(&[a0, a1, b0, b1]);
                }
                2 => c[0] = gp(u64::from(self.fee_bps)),
                3 => {
                    for (i, d) in [self.genesis, self.device, self.commit].iter().enumerate() {
                        let [x0, x1] = cells(d);
                        c[2 * i] = x0;
                        c[2 * i + 1] = x1;
                    }
                    let mut am = [0u8; 16];
                    am[..8].copy_from_slice(&self.amount.to_be_bytes());
                    c[6] = crate::program::cell(&am);
                }
                _ => {}
            }
        }
        c
    }

    /// F_obj's 14 cells, as `so_segment` writes them after its zero cell: the key, g^class, the address, whether the
    /// object decodes, the content (a market's token a and token b, a fee's g^bps, zeros otherwise).
    pub fn fact_cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        c.push(gp(self.class as u64));
        c.extend(cells(&self.address));
        c.push(F128::new(u64::from(self.decodes), 0));
        c.extend(self.content());
        c
    }

    /// F_obj: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }
}

/// What Core's `VaultTerms::resolve` decides of a market vault's three slots from the three objects' facts, as the
/// fact's reader (the carry) decides it: each fact must name its slot's address under its slot's class (market, fee,
/// release, in Core's order), else no verdict (Core's `NonVerifyingObject`); the first object that does not decode is
/// the vault's `PolicyDoesNotDecode` (its class), and the slots after it are not read; otherwise the market's tokens
/// and the fee. Equal slots are escrow terms (not this piece's). `facts` holds what the reader has, by slot.
pub fn vault_terms(slots: [D32; 3], facts: &[Option<&Resolved>]) -> Result<Result<(D32, D32, u32), u16>, Refused> {
    if slots[0] == slots[1] && slots[1] == slots[2] {
        return Err("the slots name escrow terms");
    }
    // Core's order: market (class index 0), fee (2), release (1).
    let mut out = (([0; 32], [0; 32]), 0);
    for (slot, (k, f)) in slots.iter().zip([0usize, 2, 1].into_iter().zip(facts.iter().chain(std::iter::repeat(&None)))) {
        let f = f.ok_or("an object the reader has no fact of (Core: Missing::Policy)")?;
        if f.class != k || f.address != *slot {
            return Err("a fact naming another address or class than the slot's (Core: NonVerifyingObject)");
        }
        if !f.decodes {
            return Ok(Err(CLASSES[k].0));
        }
        match k {
            0 => out.0 = (f.token_a, f.token_b),
            2 => out.1 = f.fee_bps,
            _ => {}
        }
    }
    Ok(Ok((out.0 .0, out.0 .1, out.1)))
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
    out.extend(pair("SO_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("SO_START", &Image::start().digest()));
    out.extend(pair("SO_KFACT", &h(TAG_FACT, &[])));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the exercise reader's source
/// with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::sofi_exercise_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> isa::Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi object program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

// ── the read ────────────────────────────────────────────────────────────────────────────────────────────────────

/// The arms of a step (`so_steps`).
pub mod arm {
    pub const HEAD: u64 = 0;
    pub const BODY: u64 = 1;
}

/// What the next step reads (`OT_*`).
pub mod at {
    pub const HEAD: u8 = 0;
    pub const BODY: u8 = 1;
    pub const DONE: u8 = 2;
}

fn state_digest(c: &[F128], stream: &Hash) -> D32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_STATE, &[]));
    for x in c {
        hasher.update(&cell_bytes(x));
    }
    for x in stream_cells(stream) {
        hasher.update(&cell_bytes(&x));
    }
    *hasher.finalize().as_bytes()
}

/// The state between two steps; at a segment's end the stream has taken every byte to the position.
#[derive(Clone, Debug)]
pub struct Image {
    /// The position in M (its zero cell first).
    pub p: u64,
    pub at: u8,
    end: u64,
    class: usize,
    ok: bool,
    address: Option<D32>,
    content: [F128; 8],
    stream: Hash,
}

/// One step: its arm, and the position it ends at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u64,
    pub to: u64,
}

impl Image {
    pub fn start() -> Self {
        Image {
            p: M_OFF,
            at: at::HEAD,
            end: 0,
            class: 0,
            ok: false,
            address: None,
            content: [F128::new(0, 0); 8],
            stream: Hash::default(),
        }
    }

    /// The state's cells (`SO_*`), the stream pointer as zero.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let mut c = vec![z; STATE_CELLS];
        c[0] = gp(self.p);
        c[1] = gp(u64::from(self.at));
        c[2] = gp(self.end);
        c[3] = if self.at == at::BODY { gp(self.p) } else { gp(0) };
        c[4] = z;
        c[5] = gp(self.class as u64);
        c[6] = F128::new(u64::from(self.ok), 0);
        if let Some(a) = self.address {
            let [a0, a1] = cells(&a);
            c[7] = a0;
            c[8] = a1;
        }
        c[9..17].copy_from_slice(&self.content);
        c
    }

    pub fn stream_cells(&self) -> Vec<F128> {
        stream_cells(&self.stream)
    }

    pub fn digest(&self) -> D32 {
        state_digest(&self.cells(), &self.stream)
    }

    /// The program's next step over M (`mm`, its zero cell first), a body step taking the object's bytes up to
    /// `limit` (a position) at most; `None` at its end. Hints go to `hints`.
    pub fn step(&mut self, mm: &[u8], limit: u64, hints: Option<&mut Streams>) -> Option<Step> {
        let mut out: Vec<(String, Vec<F128>)> = Vec::new();
        let z = F128::new(0, 0);
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let byte = |i: u64| mm.get(i as usize).copied().unwrap_or(0);
        let arm = match self.at {
            at::DONE => return None,
            at::HEAD => {
                let p = self.p;
                let class = u16::from_be_bytes([byte(p), byte(p + 1)]);
                let k = CLASSES.iter().position(|(c, _)| *c == class)?;
                let len = u64::from(u32::from_be_bytes([byte(p + 2), byte(p + 3), byte(p + 4), byte(p + 5)]));
                let obj = p + 6;
                let o: Vec<u8> = (obj..obj + len).map(byte).collect();
                let r = reason(k, &o);
                out.push(("so_cl".into(), vec![gp(k as u64)]));
                out.push(("so_ok".into(), vec![bit(r.is_none())]));
                out.push(("so_why".into(), vec![gp(r.map_or(0, |(w, _)| w))]));
                let (head, exact) = head_of(k);
                let mut sel = vec![z; 8];
                if let Some((1, i)) = r {
                    sel[i] = F128::new(1, 0);
                }
                out.push(("so_sel".into(), sel));
                let lt = |a: &[u8], b: &[u8]| (0..32).find(|&j| a[j] != b[j]).unwrap_or(32);
                match r {
                    None if k == 0 => out.push(("so_j".into(), vec![gp(lt(&o[8..40], &o[40..72]) as u64)])),
                    None => {}
                    Some((0, _)) => out.push(("so_inv".into(), vec![(gp(len) + gp(exact as u64)).inv()])),
                    Some((1, i)) => out.push(("so_inv".into(), vec![(gp(u64::from(o[i])) + gp(u64::from(head[i]))).inv()])),
                    Some(_) if k == 0 => out.push(("so_j".into(), vec![gp(lt(&o[8..40], &o[40..72]) as u64)])),
                    Some(_) => {}
                }
                let probe = Resolved::content_of(k, &o, r.is_none());
                self.content = probe.content();
                self.class = k;
                self.ok = r.is_none();
                self.p = obj;
                self.end = obj + len;
                self.at = at::BODY;
                self.stream = Hash::tagged(CLASSES[k].1);
                arm::HEAD
            }
            _ => {
                let q = self.end.min(limit.max(self.p + 1));
                out.push(("so_q".into(), vec![gp(q)]));
                let bytes: Vec<u8> = (self.p..q).map(byte).collect();
                self.stream.absorb(&bytes);
                self.p = q;
                if q == self.end {
                    let inner = self.stream.finalize();
                    self.address = Some(h(crate::sofi_exercise_program::TAG_STORAGE_OBJECT, &[CLASSES[self.class].1, &inner]));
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
    /// For the refusal tests only: the head's hints claiming the object decodes (`Some(true)`) or does not
    /// (`Some(false)`, the length its reason) whatever its bytes say. `None` for every honest plan.
    pub forged: Option<bool>,
}

/// M with its zero cell: what the program's positions count in.
fn with_zero_cell(m: &[u8]) -> Vec<u8> {
    let mut mm = vec![0u8; M_OFF as usize];
    mm.extend_from_slice(m);
    mm
}

impl Plan {
    /// The read of `m` with at most `budget` object bytes in a segment (the head's step first, with the bytes after it).
    pub fn new(m: &[u8], budget: u64) -> Plan {
        let mm = with_zero_cell(m);
        let mut s = Image::start();
        let mut segments = Vec::new();
        loop {
            let from = s.clone();
            let mut steps = Vec::new();
            let mut load = 0u64;
            while s.at != at::DONE {
                let room = budget - load;
                if room == 0 && !steps.is_empty() {
                    break;
                }
                let p = s.p;
                let st = s.step(&mm, p + room.max(1), None).expect("a step");
                load += s.p - p;
                steps.push(st);
                if st.arm == arm::BODY && load >= budget {
                    break;
                }
            }
            segments.push(Segment { from, steps, to: s.clone() });
            if s.at == at::DONE {
                break;
            }
        }
        Plan { segments, forged: None }
    }

    pub fn planned(m: &[u8]) -> Plan {
        Plan::new(m, SEGMENT_BYTES)
    }

    /// The digests segment `k` starts from and ends at.
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { Image::start().digest() } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() { *fact } else { seg.to.digest() };
        (from, to)
    }

    /// The hints of segment `k`, as `so_segment` pops them.
    pub fn hints(&self, m: &[u8], k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mm = with_zero_cell(m);
        let c0 = seg.from.p / 16 - 1;
        let c1 = (seg.to.p + 128) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < mm.len() {
            let hi = mm.len().min(lo + 16 * src.len());
            for (c, v) in byte_cells(&mm[lo..hi]).into_iter().enumerate() {
                src[c] = v;
            }
        }
        w.push("so_first", one(bit(first)));
        w.push("so_last", one(bit(last)));
        w.push("so_c0", one(gp(c0)));
        w.push("so_nch", one(gp(nch)));
        w.push("so_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("so_src", sixteen.to_vec());
        }
        if !first {
            w.push("so_s0", seg.from.cells());
            w.push("so_sw", seg.from.stream_cells());
        }
        let mut s = seg.from.clone();
        for step in &seg.steps {
            w.push("so_op", one(gp(step.arm)));
            if let (Some(claim), arm::HEAD) = (self.forged, step.arm) {
                // The honest hints but the claim: decodes (no reason, every check of the class's) or does not (the
                // length its reason, with no inverse to give: zero in its place).
                let mut honest = Streams::default();
                s.step(&mm, step.to, Some(&mut honest)).expect("the plan's step");
                let entries = honest.into_entries();
                let z = F128::new(0, 0);
                w.push("so_cl", entries["so_cl"][0].clone());
                w.push("so_ok", vec![F128::new(u64::from(claim), 0)]);
                w.push("so_why", vec![gp(0)]);
                w.push("so_sel", vec![z; 8]);
                if claim {
                    if s.class == 0 {
                        let obj = s.p as usize;
                        let at = |i: usize| mm.get(i).copied().unwrap_or(0);
                        let j = (0..32).find(|&j| at(obj + 8 + j) != at(obj + 40 + j)).unwrap_or(32);
                        w.push("so_j", vec![gp(j as u64)]);
                    }
                } else {
                    w.push("so_inv", vec![z]);
                }
                continue;
            }
            let taken = s.step(&mm, step.to, Some(w)).expect("the plan's step");
            assert_eq!(taken, *step);
        }
    }
}

/// The most object bytes one segment reads.
pub const SEGMENT_BYTES: u64 = 32_768;

/// A segment's statement cells: 25, 0, the digest it starts from, the digest it ends at or, the last, the fact,
/// first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(25, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}

/// What Core's `trader_pre_balances` (validation.rs 1385-1446) decides of the trader pre-balance objects P(E)'s
/// closure names, from their facts, as the fact's reader decides it: `named` the addresses in closure order,
/// `facts[i]` the fact of the bytes held under `named[i]` (none when none are held), `present` the balance keys T°
/// states present, (`genesis`, `device`) P's trader. The named count must be the present count (SetNotExact); then
/// each object in order: a fact naming another address or no fact is Incomplete (Core: NonVerifyingObject,
/// Missing::TraderPreBalance), bytes that do not decode `TraderPreBalanceDoesNotDecode`, another trader's
/// `NotThisTrader`, the first Invalid kept over any Incomplete (`Verdict`); then each present key must have exactly one
/// object keyed to it by `balance_key(G, D, commit)` and none beside them (SetNotExact). `Ok(Ok(held))` gives each
/// key's (commit, amount), for the trader-balance check.
#[allow(clippy::type_complexity)]
pub fn pre_balance_rule(
    genesis: &D32,
    device: &D32,
    present: &[D32],
    named: &[D32],
    facts: &[Option<&Resolved>],
) -> Result<Result<BTreeMap<D32, (D32, u64)>, &'static str>, Refused> {
    if named.len() != present.len() {
        return Ok(Err("TraderPreBalanceSetNotExact"));
    }
    let (mut invalid, mut missing): (Option<&'static str>, Option<Refused>) = (None, None);
    let mut held: BTreeMap<D32, (D32, u64)> = BTreeMap::new();
    let mut keyed = 0;
    for (i, addr) in named.iter().enumerate() {
        let f = match facts.get(i).copied().flatten() {
            Some(f) if f.class == 3 && f.address == *addr => f,
            Some(_) => {
                missing.get_or_insert("a fact naming another address (Core: NonVerifyingObject)");
                continue;
            }
            None => {
                missing.get_or_insert("an object the reader has no fact of (Core: Missing::TraderPreBalance)");
                continue;
            }
        };
        if !f.decodes {
            invalid.get_or_insert("TraderPreBalanceDoesNotDecode");
            continue;
        }
        if f.genesis != *genesis || f.device != *device {
            invalid.get_or_insert("TraderPreBalanceNotThisTrader");
            continue;
        }
        held.insert(crate::econ::balance_key(genesis, device, &f.commit), (f.commit, f.amount));
        keyed += 1;
    }
    if let Some(v) = invalid {
        return Ok(Err(v));
    }
    if let Some(m) = missing {
        return Err(m);
    }
    if held.len() != keyed || present.iter().any(|k| !held.contains_key(k)) || held.len() != present.len() {
        return Ok(Err("TraderPreBalanceSetNotExact"));
    }
    Ok(Ok(held))
}
