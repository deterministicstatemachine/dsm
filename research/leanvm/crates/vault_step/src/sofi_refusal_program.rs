//! The SoFi refusal reader's relation (research build): that a value at a cell the ladder reads is refused by Core's
//! recognizer for that cell kind, stated over the value's entry id, so the ladder can let a cell's leader link pass over
//! an earlier position-0 copy the leader holds (mark 42's refusals owed) and nothing else.
//!
//! What it proves is one refusal class, the one every recognizer meets first: the value's leading bytes. Each of Core's
//! recognizers reads the value's class before anything else, from its first two bytes:
//! - the fulfillment cell (`registration::names_fulfillment_key` -> `publication::recognize_fulfillment` ->
//!   `signed_body` -> `SignedSofiObject::decode` -> `Cursor::envelope`): class 0x005C (`SOFI_SIGNED_OBJECT`);
//! - the root cell (`register::root_claim_naming`: `claim_envelope::registered_claim_coordinates` and
//!   `decode_registered_economic_claim`): class 0x007A (`SOFI_AUTHORIZED_RESOLUTION_CLAIM`), or a single-root claim,
//!   whose envelope must re-encode to exactly its bytes (`decode_and_verify_economic_root_claim`): a canonical
//!   `EconomicRootClaimV1` with its non-empty `body_ccb` (field 1) first, so its first byte is 0x0A;
//! - the attempt cell (`exercise::exercise_names_key` -> `recognize_exercise` -> `SofiExercise::decode`): 0x005E
//!   (`SOFI_EXERCISE`);
//! - the computed start cell (`computed::start_occupant`, `class_of`): 0x006B (`ESCROW_MATCH_START`);
//! - the computed match cell (`computed::match_occupant`, `class_of`): 0x0069 (`ESCROW_TRANSCRIPT_OUTCOME`) or 0x006A
//!   (`ESCROW_EQUIVOCATION_PROOF`);
//! - the verdict cell (`escrow::verdict_occupying` -> `EscrowVerdict::decode`): 0x0064 (`ESCROW_VERDICT`).
//! A value none of its kind's heads begins (empty and one-byte values included, except the root's 0x0A) is refused by
//! Core at its first step, whatever the cell's key: [`refused`] states it. A value one of the heads begins is never
//! stated refused here, whatever Core makes of the rest: that is a liveness limit (such a copy before the link still
//! blocks the cell's discharge), never a refusal taken on less than Core's own reason.
//!
//! F_refusal = BLAKE3(H(DSM/economic-proof/sofi-refusal/v1 || 0), BLAKE3(the kind's namespace), entry_digest(value)):
//! the namespace in F_cell's form, so the ladder compares both with the same constant.
use crate::econ::Refused;
use crate::fact;
use crate::program::{cells, gp};
use primitives::field::F128;
use crate::reference::{D32, h};
use crate::sofi_ladder_program::CELL_NAMESPACES;

pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-refusal/v1";
pub const MARK: u64 = 44;

/// The leading bytes a value Core's recognizer can take begins with, by cell kind (`sofi_ladder_program::CELL_*`).
pub const HEADS: [&[&[u8]]; 6] = [
    &[&[0x00, 0x5C]],
    &[&[0x0A], &[0x00, 0x7A]],
    &[&[0x00, 0x5E]],
    &[&[0x00, 0x6B]],
    &[&[0x00, 0x69], &[0x00, 0x6A]],
    &[&[0x00, 0x64]],
];

/// F_refusal: the value of `value_id` is refused at a cell of `kind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub kind: u8,
    pub value_id: D32,
}

impl Refusal {
    pub fn namespace(&self) -> &'static [u8] {
        CELL_NAMESPACES[usize::from(self.kind)]
    }

    /// F_refusal's 6 cells: its key, the namespace's BLAKE3, the value's entry id.
    pub fn fact_cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        c.extend(cells(blake3::hash(self.namespace()).as_bytes()));
        c.extend(cells(&self.value_id));
        c
    }

    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_FACT, &[]));
        hasher.update(blake3::hash(self.namespace()).as_bytes());
        hasher.update(&self.value_id);
        *hasher.finalize().as_bytes()
    }
}

/// Whether `value` begins with one of `kind`'s heads.
pub fn headed(kind: u8, value: &[u8]) -> bool {
    HEADS[usize::from(kind)].iter().any(|head| value.starts_with(head))
}

/// F_refusal of `value` at a cell of `kind`, when its leading bytes are no head of the kind's (Core refuses it at its
/// first step); refused otherwise: this reader states no other refusal.
pub fn refused(kind: u8, value: &[u8]) -> Result<Refusal, Refused> {
    if usize::from(kind) >= HEADS.len() {
        return Err(Refused("no cell kind the ladder reads"));
    }
    if value.len() > crate::sofi_cell_program::MAX_VALUE_LEN {
        return Err(Refused("the value is past the longest a cell holds"));
    }
    if headed(kind, value) {
        return Err(Refused("the value begins with a head the kind's recognizer reads on"));
    }
    Ok(Refusal { kind, value_id: fact::entry_digest(value) })
}

/// The values of the position-0 copies `r`'s leader holds before its link, in arrival order: the values whose ids
/// F_cell owes refused (`sofi_cell_program::reading`).
pub fn owed_values(r: &crate::sofi_cell_program::Reading) -> Result<Vec<Vec<u8>>, Refused> {
    use crate::sofi_cell_program as sc;
    let seats = sc::route(&r.seed, &r.counters)?;
    let leader = r.members.get(seats[0]).ok_or(Refused("the set is not five members"))?.0.as_slice();
    Ok(r.leader.before.iter().filter_map(|e| sc::leader_copy_value(&r.namespace, &r.key, leader, e).map(<[u8]>::to_vec)).collect())
}

// ── the program (`guests/sofi_refusal.py`) ──────────────────────────────────────────────────────────────────────

pub use crate::successor_seg_program::Streams;
pub const SOURCE: &str = include_str!("../../../guests/sofi_refusal.py");
/// `DSM/economic-proof/sofi-refusal-stream/state/v1`: the key of a state's digest between two segments.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-refusal-stream/state/v1";
/// M's offset of the value: the cell-entry tag and its zero byte.
pub const M_OFF: u64 = crate::econ::TAG_CELL_ENTRY.len() as u64 + 1;
/// The value bytes a segment's stream takes at most (the planner's rule).
pub const SEGMENT_BYTES: u64 = 16_384;

const CONSTANTS: &str = "# ======================================================================== sofi refusal: constants";
const FUNCTIONS: &str = "# ======================================================================== sofi refusal: functions";

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| crate::program::literal(*c)).collect::<Vec<_>>().join(", "))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders.
pub fn placeholders() -> std::collections::BTreeMap<String, String> {
    use crate::successor_seg_program::stream_cells;
    use crate::successor_stream::Hash;
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), crate::program::literal(a)), (format!("{name}1_PLACEHOLDER"), crate::program::literal(b))]
    };
    let mut out = std::collections::BTreeMap::new();
    out.insert("RF_I0_PLACEHOLDER".to_string(), cell_list(&stream_cells(&Hash::tagged(crate::econ::TAG_CELL_ENTRY))));
    out.extend(pair("RF_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("RF_START", &Image::start().digest()));
    out.extend(pair("RF_KFACT", &h(TAG_FACT, &[])));
    out.insert(
        "RF_NS_PLACEHOLDER".to_string(),
        cell_list(&CELL_NAMESPACES.iter().flat_map(|n| cells(blake3::hash(n).as_bytes())).collect::<Vec<_>>()),
    );
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the escrow-terms program's
/// source with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, std::collections::BTreeMap<String, String>) {
    let (base, mut map) = crate::sofi_terms_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> isa::Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi refusal program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

/// The state between two segments (RF_*): the value offset the id stream has taken to, the stream, the value's
/// length, its kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub p: u64,
    pub id: crate::successor_stream::Hash,
    pub len: u64,
    pub kind: u8,
}

impl Image {
    /// The state a run's first segment starts from (its digest is the run's start constant).
    pub fn start() -> Self {
        Image { p: 0, id: crate::successor_stream::Hash::tagged(crate::econ::TAG_CELL_ENTRY), len: 0, kind: 0 }
    }

    /// The state's cells (RF_*), the stream pointer as zero.
    pub fn cells(&self) -> Vec<F128> {
        vec![gp(M_OFF + self.p), F128::new(0, 0), gp(M_OFF + self.len), gp(u64::from(self.kind))]
    }

    /// The state's digest, as `rf_digest` hashes it.
    pub fn digest(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_STATE, &[]));
        for c in self.cells() {
            hasher.update(&cell_bytes(&c));
        }
        for c in crate::successor_seg_program::stream_cells(&self.id) {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }
}

/// A refusal's read in segments: each takes at most [`SEGMENT_BYTES`] of the value; the last ends at its end.
#[derive(Clone, Debug)]
pub struct Plan {
    pub kind: u8,
    /// The value offsets each segment ends at (the last: the value's length).
    pub ends: Vec<u64>,
}

impl Plan {
    /// The planner's plan of `value` at a cell of `kind` (one segment for a value of at most [`SEGMENT_BYTES`]).
    pub fn planned(kind: u8, value: &[u8]) -> Plan {
        let len = value.len() as u64;
        let mut ends: Vec<u64> = (1..).map(|k| k * SEGMENT_BYTES).take_while(|e| *e < len).collect();
        ends.push(len);
        Plan { kind, ends }
    }

    /// The state segment `k` starts from (`value` read to its start).
    pub fn from(&self, value: &[u8], k: usize) -> Image {
        let p = if k == 0 { 0 } else { self.ends[k - 1] };
        let mut s = Image { p, len: value.len() as u64, kind: self.kind, ..Image::start() };
        s.id.absorb(&value[..p as usize]);
        s
    }

    /// The digests segment `k` starts from and ends at: the start constant for the first, a state's digest between
    /// two segments, the fact for the last.
    pub fn digests(&self, value: &[u8], k: usize, fact: &D32) -> (D32, D32) {
        let from = if k == 0 { Image::start().digest() } else { self.from(value, k).digest() };
        let to = if k + 1 == self.ends.len() { *fact } else { self.from(value, k + 1).digest() };
        (from, to)
    }

    /// The hints of segment `k`, as `rf_segment` pops them. `d` is the first value byte not a head's (0 or 1), for
    /// a value of two bytes or more; a forging prover may give any.
    pub fn hints(&self, value: &[u8], k: usize, d: Option<u64>, w: &mut crate::successor_seg_program::Streams) {
        use crate::successor_seg_program::{byte_cells, stream_cells};
        let (first, last) = (k == 0, k + 1 == self.ends.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let from = self.from(value, k);
        let to = self.ends[k];
        let mut m = crate::econ::TAG_CELL_ENTRY.to_vec();
        m.push(0);
        m.extend_from_slice(value);
        let c0 = (M_OFF + from.p) / 16 - 1;
        let c1 = (M_OFF + to + 128) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < m.len() {
            let hi = m.len().min(lo + 16 * src.len());
            for (c, v) in byte_cells(&m[lo..hi]).into_iter().enumerate() {
                src[c] = v;
            }
        }
        w.push("rf_first", one(bit(first)));
        w.push("rf_last", one(bit(last)));
        w.push("rf_c0", one(gp(c0)));
        w.push("rf_nch", one(gp(nch)));
        for sixteen in src.chunks(16) {
            w.push("rf_src", sixteen.to_vec());
        }
        if first {
            w.push("rf_lh", one(gp(value.len() as u64 / 2048)));
            w.push("rf_ll", one(gp(value.len() as u64 % 2048)));
            w.push("rf_gk", one(gp(u64::from(self.kind))));
            if value.len() >= 2 {
                let honest = HEADS[usize::from(self.kind)].iter().all(|h| h.len() == 1 || h[0] != value[0]);
                w.push("rf_d", one(F128::new(d.unwrap_or(u64::from(!honest)), 0)));
            }
        } else {
            w.push("rf_s0", from.cells());
            w.push("rf_sw", stream_cells(&from.id));
        }
        if !last {
            let rest = value.len() as u64 - to;
            w.push("rf_dx", one(gp(to - from.p)));
            w.push("rf_ra", one(gp(rest / 2048)));
            w.push("rf_rb", one(gp(rest % 2048)));
        }
    }
}

/// A segment's statement cells: 44, 0, the digest it starts from, the digest it ends at or, the last, the fact,
/// first, last.
pub fn statement_cells(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(MARK, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}
