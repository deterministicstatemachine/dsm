//! The policy segment program (`guests/policy_seg.py`, research build): programs built from its functions with a
//! main of a test's own, and the read's side here: the text automaton's tables as the program holds them
//! ([`tables`]), the state between two steps as the program holds it ([`Image`]) and its digest, a plan of segments
//! ([`Plan`]) and a segment's hints ([`segment_hints`]).
//!
//! [`Image::step`] is the program's step, not the reference's: it moves as the program's arms move and checks
//! nothing, so it also lays out the steps of a policy the program refuses (the refusal is the program's own). For
//! a policy the reference accepts, a test holds its states equal to the reference's ([`Image::of`]) at every cut.
//!
//! The source is the successor segment program's (`successor_seg_program::source_with`: the bundle segment
//! program's stream functions, the SPX256f program's window tables, `guests/succ_seg.py`'s run feed and helpers)
//! with this program's constants and functions after them. Those files are read here and built without this one.
//!
//! Nothing takes this program in yet: no proof owes or requires the fact it states.

use crate::econ::TAG_POLICY;
use crate::policy_stream::{At, MAX_SIGNERS, Run, State, utf8};
use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
use crate::successor_seg_program::stream_cells;
use crate::successor_stream::{Hash, SLOTS};
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub use crate::bundle_seg_program::{Streams, byte_cells};

pub const SOURCE: &str = include_str!("../../../guests/policy_seg.py");

/// The statement's mark of a run of policy segments (`guests/policy_seg.py`, PS_MARK). Proposed: `crates/claims`
/// holds 1 to 7 and does not hold this one.
pub const MARK: u64 = 8;

/// The program's coordinates: policy byte j is byte 11 + j of M (the commit's tag and its zero byte first).
pub const M_OFF: u64 = TAG_POLICY.len() as u64 + 1;

const CONSTANTS: &str =
    "# ======================================================================== policy segments: constants";
const FUNCTIONS: &str =
    "# ======================================================================== policy segments: functions";

/// The text automaton's tables as the program holds them. The bytes that every state treats alike are one class.
/// A row is a state of `policy_stream::utf8` with one bit more, whether a character that is not white space has
/// been read: row `s` is the state `s` before any has, row `17 + s` the state `s` after one has. The alias's text
/// begins in row 0 and every other text in row 17 (whose rows never leave the second seventeen), so text that ends
/// well ends in row 17: between two characters, and of the alias, not blank.
pub struct Tables {
    /// How many classes of bytes there are.
    pub classes: usize,
    /// A byte's class.
    pub class_of: [u8; 256],
    /// By `classes * row + class`, 34 rows: the next row.
    pub next: Vec<u8>,
    /// By `classes * state + class`, 17 states: whether the byte ends a character.
    pub ends: Vec<bool>,
}

/// The rows of a table of next rows.
pub const ROWS: usize = 2 * utf8::STATES;

/// The row of the automaton's state `state`, a character that is not white space read or not.
pub const fn row(state: u8, not_blank: bool) -> u8 {
    state + if not_blank { utf8::STATES as u8 } else { 0 }
}

/// [`Tables`] of `policy_stream::utf8`.
pub fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let column = |b: u8| -> Vec<utf8::Next> { (0..utf8::STATES as u8).map(|s| utf8::next(s, b)).collect() };
        let mut columns: Vec<Vec<utf8::Next>> = Vec::new();
        let mut class_of = [0u8; 256];
        for b in 0..=255u8 {
            let c = column(b);
            let class = match columns.iter().position(|x| *x == c) {
                Some(k) => k,
                None => {
                    columns.push(c);
                    columns.len() - 1
                }
            };
            class_of[usize::from(b)] = class as u8;
        }
        let classes = columns.len();
        let mut next = Vec::with_capacity(ROWS * classes);
        for not_blank in [false, true] {
            for s in 0..utf8::STATES {
                next.extend(
                    columns
                        .iter()
                        .map(|c| row(c[s].state, not_blank || c[s].not_white_space)),
                );
            }
        }
        let ends = (0..utf8::STATES)
            .flat_map(|s| columns.iter().map(move |c| c[s].ends))
            .collect();
        Tables {
            classes,
            class_of,
            next,
            ends,
        }
    })
}

fn list(c: impl IntoIterator<Item = F128>) -> String {
    format!("[{}]", c.into_iter().map(literal).collect::<Vec<_>>().join(", "))
}

/// The program's own placeholders.
pub fn placeholders() -> Vec<(String, String)> {
    let t = tables();
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [
            (format!("{name}0_PLACEHOLDER"), literal(a)),
            (format!("{name}1_PLACEHOLDER"), literal(b)),
        ]
    };
    let bit = |x: &bool| gp(u64::from(*x));
    let mut out = vec![
        ("PS_NC_PLACEHOLDER".to_string(), t.classes.to_string()),
        (
            "PS_CLS_PLACEHOLDER".to_string(),
            list(t.class_of.iter().map(|&c| gp(u64::from(c)))),
        ),
        (
            "PS_TR_PLACEHOLDER".to_string(),
            list(t.next.iter().map(|&s| gp(t.classes as u64 * u64::from(s)))),
        ),
        ("PS_TE_PLACEHOLDER".to_string(), list(t.ends.iter().map(bit))),
    ];
    out.extend(pair("PS_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("PS_START", &start_digest()));
    out.extend(pair("PS_KPOL", &h(crate::facts::TAG_TOKEN_POLICY, &[])));
    out
}

/// The source of the program with `main`, and the placeholders it is parsed with.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    assert!(!own.contains("def main():"), "this program's functions hold no main");
    let (source, mut map) = crate::successor_seg_program::source_with(&format!("{defs}\n{main}"), SLOTS);
    // Constants stand before every function: this program's go where the successor segment program's end.
    let first_functions =
        "# ======================================================================== spx256f: functions";
    assert_eq!(
        source.matches(first_functions).count(),
        1,
        "where the assembled source's functions begin"
    );
    let source = source.replacen(first_functions, &format!("{consts}\n{first_functions}"), 1);
    map.extend(placeholders());
    (source, map)
}

/// The program of [`source_with`].
pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the policy segment program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

// ── the read ────────────────────────────────────────────────────────────────────────────────────────────────────

/// The tag of a state's digest: the digest's first two cells are `H(tag ‖ 0)`.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/policy-stream/state/v1";

/// The cells of a state between two steps (`guests/policy_seg.py`, PS_STW).
pub const STATE_CELLS: usize = 48;

/// The arms of a step, as `guests/policy_seg.py` numbers them.
pub mod arm {
    pub const WRAPPER: u64 = 0;
    pub const HEADER: u64 = 1;
    pub const CREATOR: u64 = 2;
    pub const SIGNER_LEN: u64 = 3;
    /// A text field's length: the ticker's, then the alias's, the description's, the icon's.
    pub const TEXT_LEN: u64 = 4;
    pub const NUMBERS: u64 = 8;
    pub const ALLOWLIST: u64 = 9;
    pub const SIGNER_PIECE: u64 = 10;
    /// A piece of a text field: the ticker, then the alias, the description, the icon.
    pub const TEXT_PIECE: u64 = 11;
    pub const ALLOWLIST_PIECE: u64 = 15;
    pub const COUNT: u64 = 16;

    /// Whether the arm takes a piece of a run (and so a count of bytes from the prover).
    pub const fn piece(arm: u64) -> bool {
        arm >= SIGNER_PIECE
    }
}

/// What the next step reads, as the program numbers it: [`At`] in its order.
fn at_code(at: At) -> u8 {
    match at {
        At::Wrapper => AT_WRAPPER,
        At::Header => AT_HEADER,
        At::Creator => AT_CREATOR,
        At::SignerLen => AT_SIGNER_LEN,
        At::TickerLen => AT_TEXT_LEN[0],
        At::AliasLen => AT_TEXT_LEN[1],
        At::Numbers => AT_NUMBERS,
        At::DescriptionLen => AT_TEXT_LEN[2],
        At::IconLen => AT_TEXT_LEN[3],
        At::Allowlist => AT_ALLOWLIST,
        At::Run => AT_RUN,
        At::End => AT_END,
    }
}

const AT_WRAPPER: u8 = 0;
const AT_HEADER: u8 = 1;
const AT_CREATOR: u8 = 2;
const AT_SIGNER_LEN: u8 = 3;
/// The state a text field's length is read in, and the state after the field (PT_AT, PT_TO).
const AT_TEXT_LEN: [u8; 4] = [4, 5, 7, 8];
const AT_TEXT_TO: [u8; 4] = [5, 6, 8, 9];
const AT_NUMBERS: u8 = 6;
const AT_ALLOWLIST: u8 = 9;
const AT_RUN: u8 = 10;
pub const AT_END: u8 = 11;

const RUN_NONE: u8 = 0;
const RUN_SIGNER: u8 = 1;
/// A text field `k`'s run is `RUN_TEXT + k`.
const RUN_TEXT: u8 = 2;
const RUN_ALLOWLIST: u8 = 6;

fn run_code(run: Run) -> u8 {
    match run {
        Run::None => RUN_NONE,
        Run::Signer => RUN_SIGNER,
        Run::Ticker => RUN_TEXT,
        Run::Alias => RUN_TEXT + 1,
        Run::Description => RUN_TEXT + 2,
        Run::Icon => RUN_TEXT + 3,
        Run::Allowlist => RUN_ALLOWLIST,
    }
}

/// The state between two steps as the program holds it: the reference's [`State`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// Policy bytes read.
    pub p: u64,
    pub at: u8,
    /// Where the blob ends, in policy bytes (0 before the wrapper is read).
    pub end: u64,
    pub run: u64,
    pub run_kind: u8,
    pub flags: u8,
    pub signers_left: u8,
    pub signers_read: u8,
    pub utf8: u8,
    pub count: u32,
    pub commit: Hash,
    pub signer: Hash,
    pub signers: [D32; MAX_SIGNERS],
}

/// One step of a plan: its arm; of a piece of a run its bytes (0 otherwise); and of a piece that ends a signer's
/// key, for each key before it (bit i for key i), which half of the two digests the prover names as differing: the
/// second when the bit is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u64,
    pub take: u64,
    pub second_half: u16,
    /// How many keys the piece's key is compared with.
    pub compared: u8,
}

/// Byte `i` of the policy, zero past its end (where a program fed these hints reads zero cells).
fn byte(b: &[u8], i: u64) -> u8 {
    match b.get(i as usize) {
        Some(x) => *x,
        None => 0,
    }
}

fn span(b: &[u8], from: u64, n: u64) -> Vec<u8> {
    (from..from + n).map(|i| byte(b, i)).collect()
}

impl Image {
    /// Before the policy's first byte.
    pub fn start() -> Self {
        Self::of(&State::start())
    }

    /// The reference's state, as the program holds it.
    pub fn of(s: &State) -> Self {
        Image {
            p: s.p,
            at: at_code(s.at),
            end: s.end,
            run: s.run,
            run_kind: run_code(s.run_kind),
            flags: s.flags,
            signers_left: s.signers_left,
            signers_read: s.signers_read,
            utf8: s.utf8,
            count: s.count,
            commit: s.commit.clone(),
            signer: s.signer.clone(),
            signers: s.signers,
        }
    }

    pub fn done(&self) -> bool {
        self.at == AT_END
    }

    /// The state's cells (`guests/policy_seg.py`, PQ_*), the signer key's stream's pointer as zero. A signer key's
    /// stream takes the policy's bytes at the position while the position is inside the key.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let m = |x: u64| gp(M_OFF + x);
        let taking = self.at == AT_RUN && self.run_kind == RUN_SIGNER;
        let mut out = vec![
            m(self.p),
            gp(u64::from(self.at)),
            m(self.end),
            gp(self.run),
            gp(u64::from(self.run_kind)),
            gp(u64::from(self.flags)),
            gp(u64::from(self.signers_left)),
            gp(u64::from(self.signers_read)),
            gp(tables().classes as u64 * u64::from(self.row())),
            gp(if self.run_kind == RUN_TEXT {
                u64::from(self.count)
            } else {
                0
            }),
            if taking { m(self.p) } else { gp(0) },
            z,
            z,
            z,
            z,
            z,
        ];
        for d in &self.signers {
            out.extend(cells(d));
        }
        debug_assert_eq!(out.len(), STATE_CELLS);
        out
    }

    /// The automaton's row inside text ([`row`]): the alias's by whether it has had a character that is not white
    /// space, any other text's among the second seventeen. Row 0 outside text.
    fn row(&self) -> u8 {
        match (self.at == AT_RUN, self.run_kind) {
            (true, kind) if kind == RUN_TEXT + 1 => row(self.utf8, self.count != 0),
            (true, RUN_TEXT..RUN_ALLOWLIST) => row(self.utf8, true),
            _ => 0,
        }
    }

    /// The two streams' cells: the commit's, the signer key's.
    pub fn streams(&self) -> [Vec<F128>; 2] {
        [stream_cells(&self.commit), stream_cells(&self.signer)]
    }

    /// The state's digest, as `ps_digest` hashes it.
    pub fn digest(&self) -> D32 {
        digest_of(&self.cells(), &self.streams())
    }

    /// A run of `n` bytes begins.
    fn begin(&mut self, kind: u8, n: u64) {
        self.at = AT_RUN;
        self.run = n;
        self.run_kind = kind;
    }

    /// The program's next step of the policy `b` from this state: the arm the state names, and the state after it
    /// as the arm leaves it. A piece of a run stops at `until` (a cut). `None` when the blob is read to its end.
    ///
    /// It checks nothing: where the program's arm refuses, this goes on as if it had not, and a byte past the
    /// policy's end reads as zero. Where the program's arm has no state to leave (a run of no bytes, which the
    /// program refuses or never begins), this ends the run and goes on; a signer count past 16, which the program
    /// refuses, is laid out as 16.
    pub fn step(&mut self, b: &[u8], until: Option<u64>) -> Option<Step> {
        let from = self.p;
        let at = |k: u64| byte(b, from + k);
        let be16 = |k: u64| u64::from(at(k)) << 8 | u64::from(at(k + 1));
        let (mut take, mut second_half, mut compared) = (0, 0u16, 0u8);
        let arm = match self.at {
            AT_WRAPPER => {
                // The key, then the length's bytes: three at most (`ss_head`).
                let (mut len, mut n) = (0u64, 0u64);
                for i in 0..3 {
                    let x = at(1 + i);
                    len |= u64::from(x & 0x7F) << (7 * i);
                    n = i + 1;
                    if x < 0x80 {
                        break;
                    }
                }
                self.p = from + 1 + n;
                self.end = self.p + len;
                self.at = AT_HEADER;
                arm::WRAPPER
            }
            AT_HEADER => {
                self.flags = at(3);
                self.at = if at(4) == 1 { AT_TEXT_LEN[0] } else { AT_CREATOR };
                self.p = from + 5;
                arm::HEADER
            }
            AT_CREATOR => {
                self.signers_left = at(65).min(MAX_SIGNERS as u8);
                self.at = AT_SIGNER_LEN;
                self.p = from + 66;
                arm::CREATOR
            }
            AT_SIGNER_LEN => {
                self.p = from + 2;
                self.signer = Hash::default();
                self.begin(RUN_SIGNER, be16(0));
                arm::SIGNER_LEN
            }
            AT_NUMBERS => {
                self.p = from + 17;
                self.at = AT_TEXT_LEN[2];
                arm::NUMBERS
            }
            AT_ALLOWLIST => {
                self.p = from + 3;
                match be16(1) {
                    0 => self.at = AT_END,
                    count => self.begin(RUN_ALLOWLIST, 32 * count),
                }
                arm::ALLOWLIST
            }
            AT_RUN => {
                take = match until {
                    Some(u) if u > from && u - from < self.run => u - from,
                    _ => self.run,
                };
                let bytes = span(b, from, take);
                self.p = from + take;
                self.run -= take;
                let ended = self.run == 0;
                match self.run_kind {
                    RUN_SIGNER => {
                        self.signer.absorb(&bytes);
                        if ended {
                            let digest = self.signer.finalize();
                            let read = usize::from(self.signers_read).min(MAX_SIGNERS - 1);
                            for (i, before) in self.signers[..read].iter().enumerate() {
                                second_half |= u16::from(before[..16] == digest[..16]) << i;
                            }
                            compared = read as u8;
                            self.signers[read] = digest;
                            self.signer = Hash::default();
                            self.signers_read = read as u8 + 1;
                            self.signers_left = self.signers_left.saturating_sub(1);
                            self.at = if self.signers_left == 0 {
                                AT_TEXT_LEN[0]
                            } else {
                                AT_SIGNER_LEN
                            };
                        }
                        arm::SIGNER_PIECE
                    }
                    RUN_ALLOWLIST => {
                        if ended {
                            self.at = AT_END;
                        }
                        arm::ALLOWLIST_PIECE
                    }
                    kind => {
                        let k = usize::from(kind - RUN_TEXT);
                        for &x in &bytes {
                            let next = utf8::next(self.utf8, x);
                            self.utf8 = next.state;
                            match k {
                                0 => self.count += u32::from(next.ends),
                                1 if next.not_white_space => self.count = 1,
                                _ => {}
                            }
                        }
                        if ended {
                            self.at = AT_TEXT_TO[k];
                            self.utf8 = utf8::ACCEPT;
                            self.count = 0;
                        }
                        arm::TEXT_PIECE + k as u64
                    }
                }
            }
            AT_END => return None,
            text_len => {
                let k = AT_TEXT_LEN
                    .iter()
                    .position(|&a| a == text_len)
                    .expect("a state the program has");
                let (n, read) = if k == 0 { (u64::from(at(0)), 1) } else { (be16(0), 2) };
                self.p = from + read;
                if n == 0 && k >= 2 {
                    self.at = AT_TEXT_TO[k];
                } else {
                    self.begin(RUN_TEXT + k as u8, n);
                }
                arm::TEXT_LEN + k as u64
            }
        };
        if self.at != AT_RUN {
            (self.run, self.run_kind) = (0, RUN_NONE);
        }
        self.commit.absorb(&span(b, from, self.p - from));
        Some(Step {
            arm,
            take,
            second_half,
            compared,
        })
    }
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// A state's digest: BLAKE3 of the tag's two cells, the state's cells and its two streams' cells.
fn digest_of(state: &[F128], streams: &[Vec<F128>; 2]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_STATE, &[]));
    for c in state.iter().chain(streams.iter().flatten()) {
        hasher.update(&cell_bytes(c));
    }
    *hasher.finalize().as_bytes()
}

/// The digest of the state before the policy's first byte: the program's constant, which a first segment states
/// without hashing.
pub fn start_digest() -> D32 {
    Image::start().digest()
}

/// One segment of a plan: the state it starts from, its steps, and the state after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The policy's read in segments.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
}

impl Plan {
    /// The read of `b` cut at the policy offsets `cuts` (ascending): a cut inside a run falls exactly there, any
    /// other at the end of the step it falls in; a cut at or past where the read ends is dropped. The last segment
    /// is the plan's last, and ends the read.
    pub fn new(b: &[u8], cuts: &[u64]) -> Plan {
        let mut s = Image::start();
        let mut segments = Vec::new();
        for &cut in cuts {
            if s.done() || cut <= s.p {
                continue;
            }
            // A cut the read does not reach is no cut: what is left is the last segment's.
            let mut ahead = s.clone();
            let mut steps = Vec::new();
            while ahead.p < cut {
                match ahead.step(b, Some(cut)) {
                    Some(step) => steps.push(step),
                    None => break,
                }
            }
            if ahead.done() {
                break;
            }
            segments.push(Segment {
                from: s,
                steps,
                to: ahead.clone(),
            });
            s = ahead;
        }
        let from = s.clone();
        let mut steps = Vec::new();
        while let Some(step) = s.step(b, None) {
            steps.push(step);
        }
        segments.push(Segment { from, steps, to: s });
        Plan { segments }
    }

    /// The digests segment `k` starts from and ends at, as its statement holds them: the start state's constant
    /// for the first, a state's digest between two segments, and for the last the fact [`stated_fact`] gives.
    pub fn digests(&self, k: usize) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { start_digest() } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() {
            stated_fact(&seg.to)
        } else {
            seg.to.digest()
        };
        (from, to)
    }

    /// The hints of segment `k` ([`segment_hints`]): the first is the plan's first, the last its last.
    pub fn hints(&self, b: &[u8], k: usize, w: &mut Streams) {
        segment_hints(b, &self.segments[k], k == 0, k + 1 == self.segments.len(), w);
    }
}

/// The fact a last segment states when its run completes, `to` the state its steps end in: `facts::policy` of the
/// commit of the bytes read and the two flags. Nothing is checked here: this is what the program would state, so
/// that a run of a policy the program refuses is still a run stating one definite fact, and the refusal the
/// program's.
pub fn stated_fact(to: &Image) -> D32 {
    crate::facts::policy(&to.commit.finalize(), to.flags & 2 != 0, to.flags & 1 != 0)
}

/// A segment's statement cells (`ps_statement`): the mark, 0, the digest it starts from, the digest it ends at or,
/// the last, the fact, first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [
        F128::new(MARK, 0),
        F128::new(0, 0),
        i0,
        i1,
        o0,
        o1,
        bit(first),
        bit(last),
    ]
}

/// The hints of one segment of the policy `b`, as `ps_segment` pops them. A first segment is given no state.
pub fn segment_hints(b: &[u8], seg: &Segment, first: bool, last: bool, w: &mut Streams) {
    let one = |v: F128| vec![v];
    let bit = |x: bool| F128::new(u64::from(x), 0);
    // M's cells from the cell before the segment's first byte's to past the last byte a step reads, in sixteens.
    // (A stream that takes bytes into a waiting block reads the cells from the block's own sixteen-byte division,
    // which may begin in the cell before the first byte's; never before M's first cell, for a stream has taken no
    // more of M than lies before the position.)
    let mut m = TAG_POLICY.to_vec();
    m.push(0);
    m.extend_from_slice(b);
    let c0 = ((M_OFF + seg.from.p) / 16).max(1) - 1;
    let c1 = (M_OFF + seg.to.p + 96) / 16 + 2;
    let nch = (c1 - c0).div_ceil(16);
    let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
    let lo = (16 * c0) as usize;
    if lo < m.len() {
        let hi = m.len().min(lo + 16 * src.len());
        for (c, v) in byte_cells(&m[lo..hi]).into_iter().enumerate() {
            src[c] = v;
        }
    }
    w.push("ps_first", one(bit(first)));
    w.push("ps_last", one(bit(last)));
    w.push("ps_c0", one(gp(c0)));
    w.push("ps_nch", one(gp(nch)));
    w.push("ps_steps", one(gp(seg.steps.len() as u64)));
    for sixteen in src.chunks(16) {
        w.push("ps_src", sixteen.to_vec());
    }
    if !first {
        let [sa, s1] = seg.from.streams();
        w.push("ps_s0", seg.from.cells());
        w.push("ps_sa", sa);
        w.push("ps_s1", s1);
    }
    for step in &seg.steps {
        w.push("ps_op", one(gp(step.arm)));
        if arm::piece(step.arm) {
            w.push("ps_take", one(gp(step.take)));
        }
        for i in 0..step.compared {
            w.push("ps_ne", one(bit(step.second_half >> i & 1 == 1)));
        }
    }
}
