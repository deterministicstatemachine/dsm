//! The successor read (`guests/succ_seg.py`, research build): the cells of a stream's state as the program holds
//! them, and programs built from its functions with a main of a test's own; then the decode's side here: the state
//! between two steps as the program holds it ([`Image`]), the read of a transition's evidence in its one proof
//! ([`Plan`]) and its hints ([`Plan::hints`]).
//!
//! [`Image::step`] is the program's step, not the reference's: it moves as the program's arms move and checks
//! nothing, so it also lays out the steps of evidence the program refuses (the refusal is the program's own).
//!
//! Until 2026-12-21 this module also cut the read into segments handed on by a state's digest (a planner, its
//! budgets, a segment's statement), parsed the carried token policy and read an anchored policy; no proof takes
//! any of them, and they are gone.
//!
//! The source is put together from files this module only reads: the constants and the stream functions of
//! `guests/bundle_seg.py` (its realignment, merge and selector functions), the SPX256f program's (the window tables
//! every byte range check reads), then this program's own.

use crate::bundle_stream::cv_bytes;
use crate::econ::{
    OP_BURN, OP_CREATE_TOKEN, OP_FAUCET_CLAIM, OP_TRANSFER, TAG_CHAIN_TIP, TAG_OPERATION_DIGEST, TAG_POLICY,
    TAG_SUCCESSOR_EVIDENCE,
};
use crate::program::{cell, cells, gp, literal};
use crate::reference::{D32, h};
use crate::spx::PK_BYTES;
use crate::successor_stream::{Hash, SIG_BYTES, State, Stream};
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub use crate::bundle_seg_program::{Streams, byte_cells};

pub const SOURCE: &str = include_str!("../../../guests/succ_seg.py");

/// A stream state's cells when the stream has `slots` subtree slots.
pub const fn stream_cell_count(slots: usize) -> usize {
    9 + 3 * slots
}

/// The program's coordinates: evidence byte j is byte 39 + j of M (the address's tag and its zero byte first).
pub const M_OFF: u64 = crate::econ::TAG_SUCCESSOR_EVIDENCE.len() as u64 + 1;

const CONSTANTS: &str =
    "# ======================================================================== successor segments: constants";
const FUNCTIONS: &str =
    "# ======================================================================== successor segments: functions";

/// A stream's state as the program holds it: the waiting block, g^r, g^b, the chaining value, g^n, n's bits, the
/// slots.
pub fn stream_cells<const S: usize>(s: &Stream<S>) -> Vec<F128> {
    let mut out = Vec::with_capacity(stream_cell_count(S));
    out.extend(s.buf.chunks(16).map(cell));
    out.push(gp(s.buffered() as u64));
    out.push(gp(u64::from(s.blocks)));
    out.extend(cells(&cv_bytes(&s.cv)));
    out.push(gp(s.chunks));
    out.extend((0..S).map(|l| F128::new(s.chunks >> l & 1, 0)));
    for slot in &s.slots {
        out.extend(cells(&cv_bytes(slot)));
    }
    debug_assert_eq!(out.len(), stream_cell_count(S));
    out
}

/// The source of the program whose streams have `slots` subtree slots, with `main`, and the placeholders it is
/// parsed with.
pub fn source_with(main: &str, slots: usize) -> (String, BTreeMap<String, String>) {
    // A chunk's counter is read from the first window table, 4,096 entries (`guests/succ_seg.py`, SS_NMAX).
    assert!(
        (1..=12).contains(&slots),
        "a slot count whose chunk counters the window table holds"
    );
    let bundle = crate::bundle_seg_program::SOURCE;
    let b_functions =
        "# ======================================================================== bundle segments: functions";
    let b_main = "# ================================================================== main";
    let (b_consts, b_rest) = bundle.split_once(b_functions).expect("the stream functions");
    let (b_defs, _) = b_rest.split_once(b_main).expect("the stream functions' end");
    let sx_functions = "# ======================================================================== spx256f: functions";
    let sx_main = "# ======================================================================== spx256f: main";
    let (sx_consts, sx_rest) = crate::spx::SOURCE
        .split_once(sx_functions)
        .expect("the SPX256f program's functions");
    let (sx_defs, _) = sx_rest.split_once(sx_main).expect("the SPX256f program's main");
    let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 ="];
    let sx_consts: String = sx_consts
        .lines()
        .filter(|l| !shared.iter().any(|x| l.starts_with(x)))
        .map(|l| format!("{l}\n"))
        .collect();
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    // Main's first cells hold the window tables (TAB), filled before anything reads them.
    let main = main.replacen(
        "def main():\n",
        "def main():\n    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB\n    sx_tab_fill0(tabs)\n    sx_tab_fill123(tabs)\n",
        1,
    );
    assert!(main.contains("tabs = StackBuf"), "a main to put the window tables in");
    let source = format!("{b_consts}\n{sx_consts}\n{consts}\n{sx_functions}{sx_defs}\n{b_defs}\n{defs}\n{main}");
    let mut map = crate::bundle_seg_program::placeholders();
    map.extend(crate::spx::placeholders());
    map.insert("SS_SLOTS_PLACEHOLDER".to_string(), slots.to_string());
    map.extend(placeholders(slots));
    (source, map)
}

/// The program's constants and functions for another program to take in (the facts node's, the aggregation
/// guest's): that program has the bundle segment program's and the SPX256f program's already.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders, its streams of the slots successor evidence needs
/// ([`crate::successor_stream::SLOTS`]).
pub fn own_placeholders() -> BTreeMap<String, String> {
    let slots = crate::successor_stream::SLOTS;
    let mut map: BTreeMap<String, String> = placeholders(slots).into_iter().collect();
    map.insert("SS_SLOTS_PLACEHOLDER".to_string(), slots.to_string());
    map
}

/// The program of [`source_with`].
pub fn program_with(main: &str, slots: usize) -> Program {
    let (source, map) = source_with(main, slots);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the successor segment program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

// ── the decode ──────────────────────────────────────────────────────────────────────────────────────────────────

/// The arms of a step, as `guests/succ_seg.py` numbers them.
pub mod arm {
    /// Evidence field 1; field `k + 1` is arm `k`, to field 7.
    pub const FIELD_1: u64 = 0;
    pub const TRANSFER: u64 = 7;
    pub const FAUCET_CLAIM: u64 = 8;
    pub const BURN: u64 = 9;
    pub const TO_DEVICE: u64 = 10;
    pub const TO_GENESIS: u64 = 11;
    pub const POLICY_COMMIT: u64 = 12;
    pub const TERMS: u64 = 13;
    pub const RESERVE: u64 = 14;
    pub const POLICY_LEN: u64 = 15;
    pub const SIG_LEN: u64 = 16;
    pub const TOKEN_ID_LEN: u64 = 17;
    pub const MESSAGE_LEN: u64 = 18;
    pub const NO_TAIL: u64 = 19;
    pub const TAIL: u64 = 20;
    pub const AMOUNT: u64 = 21;
    pub const GENERATION: u64 = 22;
    /// A piece of a run no byte of which the decode reads.
    pub const RUN: u64 = 23;
    /// Research build: a creation's tag, its fee and name's length, its symbol's length, its decimals and metadata
    /// flag.
    pub const CREATE: u64 = 24;
    pub const FEE: u64 = 25;
    pub const SYMBOL_LEN: u64 = 26;
    pub const DEC_META: u64 = 27;
    /// Research build: a SoFi operation's tag (a setup's, a market vault creation's, an escrow vault creation's);
    /// its head, by kind; signed escrow terms' branch count; one branch; computed escrow terms' rest.
    pub const SOFI: u64 = 28;
    pub const SOFI_SETUP: u64 = 29;
    pub const SOFI_VAULT: u64 = 30;
    pub const SOFI_ESCROW: u64 = 31;
    pub const SOFI_BRANCHES: u64 = 32;
    pub const SOFI_BRANCH: u64 = 33;
    pub const SOFI_COMPUTED: u64 = 34;
    pub const COUNT: u64 = 35;
}

const AT_EVIDENCE: u8 = 0;
const AT_OP_TAG: u8 = 1;
const AT_TO_DEVICE: u8 = 2;
const AT_AMOUNT: u8 = 4;
const AT_POLICY_COMMIT: u8 = 5;
const AT_TERMS: u8 = 6;
const AT_POLICY_LEN: u8 = 7;
const AT_SIG_LEN: u8 = 8;
const AT_OP_END: u8 = 9;
const AT_RESERVE: u8 = 10;
const AT_GENERATION: u8 = 11;
const AT_RUN: u8 = 12;
const AT_TOKEN_ID_LEN: u8 = 14;
const AT_MSG_LEN: u8 = 15;
const AT_FEE: u8 = 24;
const AT_SYMBOL_LEN: u8 = 25;
const AT_DEC_META: u8 = 26;
const AT_SOFI_HEAD: u8 = 28;
const AT_SOFI_BRANCHES: u8 = 29;
const AT_SOFI_BRANCH: u8 = 30;
const AT_SOFI_COMPUTED: u8 = 31;

/// Research build: a SoFi operation's head, from its tag: a setup's (the tag, the body's length and its 242 bytes),
/// a market vault creation's (the tag, the preimage, the record, the market policy and the two funded commits, each
/// behind its length, and the funding policies' count), an escrow vault creation's (the tag, the preimage and the
/// record behind their lengths, the terms' length and their first 68 bytes: class, schema, token, external
/// commitment).
pub const SOFI_SETUP_HEAD: u64 = 247;
pub const SOFI_VAULT_HEAD: u64 = 551;
pub const SOFI_ESCROW_HEAD: u64 = 471;
/// Where the genesis state's market slot lies in a creation's head (the escrow's terms' address must be it).
pub const SOFI_SLOT_AT: u64 = 157;
/// Computed escrow terms after their first 68 bytes: the table's rest, the branch count and three fixed branches.
pub const SOFI_COMPUTED_REST: u64 = 492;

const RUN_NONE: u8 = 0;
const RUN_OP_SIG: u8 = 2;
const RUN_ENTROPY: u8 = 3;
const RUN_ENCAPSULATED: u8 = 4;
const RUN_TOKEN_ID: u8 = 5;
const RUN_MESSAGE: u8 = 6;
const RUN_NAME: u8 = 13;
const RUN_SYMBOL: u8 = 14;
const RUN_META: u8 = 15;
/// Research build: a carried policy (`guests/succ_seg.py`, SR_PAID): a run the decode does not read.
const RUN_PAID_POLICY: u8 = 16;

/// A run's bytes are the operation's.
fn run_in_op(k: u8) -> bool {
    matches!(k, RUN_OP_SIG | RUN_TOKEN_ID | RUN_MESSAGE | RUN_NAME | RUN_SYMBOL | RUN_META | RUN_PAID_POLICY)
}

/// The state between two steps as the program holds it: the reference's [`State`] at the start, less what only the
/// reference's caller reads (where the policy and the signature lie).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// Evidence bytes read.
    pub p: u64,
    pub at: u8,
    pub last: u8,
    pub op_end: u64,
    pub run: u64,
    pub run_kind: u8,
    pub kind: u8,
    pub embedded_parent: D32,
    pub c_dsm_plus: D32,
    pub operation_digest: D32,
    pub to_device: D32,
    pub to_genesis: D32,
    pub amount: u64,
    pub policy_commit: D32,
    pub online_checked: bool,
    pub reserve_id: D32,
    pub generation: u64,
    /// Research build: a market vault creation's funding policies (`guests/succ_seg.py`, SQ_ONL): 1 while the first
    /// of two is read, 2 while the second is; 0 otherwise.
    pub phase: u8,
    /// Research build: what a SoFi operation's read keeps in the cells the reference's parse names: escrow terms'
    /// end (`end`), the branches left (`chars`), the last label's cells (`prints`) and length (`key_len`).
    pub parse: crate::successor_stream::Parse,
    pub addr: Hash,
    pub tip: Hash,
    pub od: Hash,
    pub policy: Hash,
}

/// One step of a plan: its arm, and of a piece of a run its bytes (0 otherwise).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u64,
    pub take: u64,
}

/// Byte `i` of the evidence, zero past its end (where a program fed these hints reads zero cells).
fn byte(e: &[u8], i: u64) -> u8 {
    match e.get(i as usize) {
        Some(b) => *b,
        None => 0,
    }
}

fn span(e: &[u8], from: u64, n: u64) -> Vec<u8> {
    (from..from + n).map(|i| byte(e, i)).collect()
}

fn d32(b: &[u8]) -> D32 {
    let mut v = [0u8; 32];
    v.copy_from_slice(b);
    v
}

fn le32(n: u64) -> [u8; 4] {
    (n as u32).to_le_bytes()
}

fn le_u64(b: &[u8]) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(b);
    u64::from_le_bytes(v)
}

impl Image {
    /// Before the evidence's first byte: the reference's start state.
    pub fn start() -> Self {
        let s = State::start();
        Image {
            p: s.p,
            at: AT_EVIDENCE,
            last: s.last,
            op_end: s.op_end,
            run: s.run,
            run_kind: RUN_NONE,
            kind: s.got.kind,
            embedded_parent: s.got.embedded_parent,
            c_dsm_plus: s.got.c_dsm_plus,
            operation_digest: s.got.operation_digest,
            to_device: s.got.to_device,
            to_genesis: s.got.to_genesis,
            amount: s.got.amount,
            policy_commit: s.got.policy_commit,
            online_checked: s.got.online_checked,
            reserve_id: s.got.reserve_id,
            generation: s.got.generation,
            phase: 0,
            parse: s.parse.clone(),
            addr: s.addr.clone(),
            tip: s.tip.clone(),
            od: s.od.clone(),
            policy: s.policy.clone(),
        }
    }

    /// Which of the tip, the operation digest and the policy digest is taking the evidence's bytes at the position:
    /// the tip from the operation to field 7; the operation digest inside the operation; the policy digest inside
    /// escrow terms (tagged as their address's inner digest).
    fn taking(&self) -> [bool; 3] {
        let run = self.at == AT_RUN;
        let in_op = (AT_OP_TAG..=AT_GENERATION).contains(&self.at)
            || (AT_TOKEN_ID_LEN..=AT_MSG_LEN).contains(&self.at)
            || (AT_FEE..=AT_DEC_META).contains(&self.at)
            || (AT_SOFI_HEAD..=AT_SOFI_COMPUTED).contains(&self.at)
            || (run && run_in_op(self.run_kind));
        let in_policy = (AT_SOFI_BRANCHES..=AT_SOFI_COMPUTED).contains(&self.at);
        [(4..=6).contains(&self.last), in_op, in_policy]
    }

    /// Bytes of the operation at the position into the tip and the operation digest, and into the policy digest
    /// inside the carried policy; the position after them.
    fn op_take(&mut self, e: &[u8], n: u64, policy: bool) -> Vec<u8> {
        let b = span(e, self.p, n);
        self.tip.absorb(&b);
        self.od.absorb(&b);
        if policy {
            self.policy.absorb(&b);
        }
        self.p += n;
        b
    }

    /// A run of `n` bytes of kind `k` begins, or, empty, the state after it.
    fn begin(&mut self, k: u8, n: u64) {
        if n == 0 {
            self.run_kind = k;
            self.end_run();
        } else {
            (self.run, self.run_kind, self.at) = (n, k, AT_RUN);
        }
    }

    /// What follows the run just ended: as the program's piece arms move.
    fn end_run(&mut self) {
        self.at = match self.run_kind {
            RUN_OP_SIG => AT_OP_END,
            RUN_TOKEN_ID => {
                if self.kind == OP_CREATE_TOKEN { AT_AMOUNT } else { AT_POLICY_COMMIT }
            }
            RUN_NAME => AT_SYMBOL_LEN,
            RUN_SYMBOL => AT_DEC_META,
            RUN_META => AT_SIG_LEN,
            RUN_PAID_POLICY => {
                if self.kind == OP_BURN {
                    AT_MSG_LEN
                } else if crate::econ::is_sofi(self.kind) && self.phase == 1 {
                    // A market vault creation's second funding policy follows, not parsed either.
                    self.phase = 2;
                    AT_POLICY_LEN
                } else {
                    AT_SIG_LEN
                }
            }
            RUN_MESSAGE => {
                self.operation_digest = self.od.finalize();
                AT_EVIDENCE
            }
            _ => AT_EVIDENCE,
        };
        self.run = 0;
        self.run_kind = RUN_NONE;
    }

    /// Research build: a creation's funding policies' count, the funded commits that carry a policy in order: the
    /// first's policy next (its commit the policy commit, the second's waiting, flagged), or the signature field.
    fn funding(&mut self, funded: &[D32]) {
        let policied = crate::econ::carried_policy_commits(funded);
        match policied.as_slice() {
            [] => self.at = AT_SIG_LEN,
            [first, rest @ ..] => {
                self.policy_commit = *first;
                if let [second] = rest {
                    self.reserve_id = *second;
                    self.phase = 1;
                }
                self.at = AT_POLICY_LEN;
            }
        }
    }

    /// Research build: escrow terms read to their end; the funding policies' count after them (the terms' token's
    /// policy, unless pre-rooted). What the terms' read kept stays (the funding policy's read, if any, clears it).
    fn terms_done(&mut self, e: &[u8]) {
        self.op_take(e, 4, false);
        self.parse.chars = 0;
        let token = self.policy_commit;
        self.funding(&[token]);
    }

    /// The program's next step of the evidence `e` from this state: the arm the bytes name, and the state after it
    /// as the arm leaves it. `None` where the read's steps end: the device's signature field, or the evidence's end.
    ///
    /// It checks nothing: where the program's arm refuses, this goes on as if it had not, and a byte past the
    /// evidence's end reads as zero.
    pub fn step(&mut self, e: &[u8]) -> Option<Step> {
        let end = e.len() as u64;
        let from = self.p;
        if from >= end {
            return None;
        }
        let burn = self.kind == OP_BURN;
        let mut take = 0;
        let arm = match self.at {
            AT_EVIDENCE => {
                let key = byte(e, from);
                if key == 0x42 {
                    return None;
                }
                let number = if key < 0x80 && (1..=7).contains(&(key >> 3)) { key >> 3 } else { 1 };
                let (mut len, mut read) = (0u64, 0u64);
                for i in 0..3 {
                    let b = byte(e, from + 1 + i);
                    len |= u64::from(b & 0x7f) << (7 * i);
                    read = i + 1;
                    if b < 0x80 {
                        break;
                    }
                }
                let body = from + 1 + read;
                self.p = body;
                match number {
                    1..=3 => {
                        let v = d32(&span(e, body, 32));
                        self.tip.absorb(&v);
                        if number == 2 {
                            self.embedded_parent = v;
                        }
                        self.p = body + 32;
                    }
                    4 => {
                        self.tip.absorb(&le32(len));
                        self.od = Hash::tagged(TAG_OPERATION_DIGEST);
                        self.op_end = body + len;
                        self.at = AT_OP_TAG;
                    }
                    5 => {
                        self.tip.absorb(&le32(len));
                        if len != 0 {
                            (self.run, self.run_kind, self.at) = (len, RUN_ENTROPY, AT_RUN);
                        }
                    }
                    6 => {
                        if self.last == 4 {
                            self.tip.absorb(&le32(0));
                        }
                        self.tip.absorb(&[1]);
                        self.tip.absorb(&le32(len));
                        if len != 0 {
                            (self.run, self.run_kind, self.at) = (len, RUN_ENCAPSULATED, AT_RUN);
                        }
                    }
                    _ => {
                        match self.last {
                            6 => {}
                            4 => self.tip.absorb(&[0; 5]),
                            _ => self.tip.absorb(&[0]),
                        }
                        self.c_dsm_plus = d32(&span(e, body, 32));
                        self.p = body + 32;
                    }
                }
                self.last = number;
                u64::from(number) - 1
            }
            AT_OP_TAG => {
                let tag = self.op_take(e, 1, false)[0];
                match tag {
                    OP_FAUCET_CLAIM => {
                        self.kind = OP_FAUCET_CLAIM;
                        self.at = AT_RESERVE;
                        arm::FAUCET_CLAIM
                    }
                    OP_BURN => {
                        self.kind = OP_BURN;
                        self.at = AT_AMOUNT;
                        arm::BURN
                    }
                    OP_CREATE_TOKEN => {
                        self.kind = OP_CREATE_TOKEN;
                        self.at = AT_TOKEN_ID_LEN;
                        arm::CREATE
                    }
                    t if crate::econ::is_sofi(t) => {
                        self.kind = t;
                        self.at = AT_SOFI_HEAD;
                        arm::SOFI
                    }
                    _ => {
                        self.kind = OP_TRANSFER;
                        self.at = AT_TO_DEVICE;
                        arm::TRANSFER
                    }
                }
            }
            AT_TO_DEVICE | 3 | AT_POLICY_COMMIT | AT_TERMS | AT_RESERVE => {
                let b = self.op_take(e, 36, false);
                let v = d32(&b[4..]);
                let (arm, next) = match self.at {
                    AT_TO_DEVICE => {
                        self.to_device = v;
                        (arm::TO_DEVICE, 3)
                    }
                    3 => {
                        self.to_genesis = v;
                        (arm::TO_GENESIS, AT_AMOUNT)
                    }
                    AT_POLICY_COMMIT => {
                        self.policy_commit = v;
                        let next = if burn {
                            AT_POLICY_LEN
                        } else if self.kind == OP_CREATE_TOKEN {
                            AT_FEE
                        } else {
                            AT_TERMS
                        };
                        (arm::POLICY_COMMIT, next)
                    }
                    AT_TERMS => (arm::TERMS, AT_POLICY_LEN),
                    _ => {
                        self.reserve_id = v;
                        (arm::RESERVE, AT_GENERATION)
                    }
                };
                self.at = next;
                arm
            }
            AT_AMOUNT => {
                let b = self.op_take(e, 20, false);
                self.amount = le_u64(&b[4..12]);
                self.at = if burn { AT_TOKEN_ID_LEN } else { AT_POLICY_COMMIT };
                arm::AMOUNT
            }
            AT_POLICY_LEN | AT_SIG_LEN | AT_TOKEN_ID_LEN | AT_MSG_LEN => {
                let b = self.op_take(e, 4, false);
                let n = u64::from(b[0]) | u64::from(b[1]) << 8 | u64::from(b[2]) << 16;
                match self.at {
                    AT_POLICY_LEN => {
                        // A carried policy: hashed with the evidence, not parsed (Core checks it).
                        self.begin(RUN_PAID_POLICY, n);
                        arm::POLICY_LEN
                    }
                    AT_SIG_LEN => {
                        if n == 0 { self.at = AT_OP_END } else { self.begin(RUN_OP_SIG, n) }
                        arm::SIG_LEN
                    }
                    AT_TOKEN_ID_LEN => {
                        self.begin(RUN_TOKEN_ID, n);
                        arm::TOKEN_ID_LEN
                    }
                    _ => {
                        self.begin(RUN_MESSAGE, n);
                        arm::MESSAGE_LEN
                    }
                }
            }
            AT_OP_END => {
                let arm = if from == self.op_end {
                    arm::NO_TAIL
                } else {
                    self.op_take(e, 74, false);
                    self.online_checked = true;
                    arm::TAIL
                };
                self.operation_digest = self.od.finalize();
                self.at = AT_EVIDENCE;
                arm
            }
            AT_GENERATION => {
                let b = self.op_take(e, 8, false);
                self.generation = le_u64(&b);
                self.operation_digest = self.od.finalize();
                self.at = AT_EVIDENCE;
                arm::GENERATION
            }
            AT_FEE => {
                let b = self.op_take(e, 12, false);
                self.begin(RUN_NAME, u64::from(b[8]) | u64::from(b[9]) << 8 | u64::from(b[10]) << 16);
                arm::FEE
            }
            AT_SYMBOL_LEN => {
                let b = self.op_take(e, 4, false);
                self.begin(RUN_SYMBOL, u64::from(b[0]) | u64::from(b[1]) << 8 | u64::from(b[2]) << 16);
                arm::SYMBOL_LEN
            }
            AT_DEC_META => {
                if byte(e, from + 1) == 1 {
                    let b = self.op_take(e, 6, false);
                    self.begin(RUN_META, u64::from(b[2]) | u64::from(b[3]) << 8 | u64::from(b[4]) << 16);
                } else {
                    self.op_take(e, 2, false);
                    self.at = AT_SIG_LEN;
                }
                arm::DEC_META
            }
            AT_SOFI_HEAD => {
                let at = from - 1;
                let arm = match self.kind {
                    crate::econ::OP_SOFI_SETUP => {
                        self.op_take(e, SOFI_SETUP_HEAD - 1, false);
                        self.at = AT_SIG_LEN;
                        arm::SOFI_SETUP
                    }
                    crate::econ::OP_SOFI_VAULT_CREATE => {
                        let b = self.op_take(e, SOFI_VAULT_HEAD - 1, false);
                        let fa = d32(&b[478..510]);
                        let fb = d32(&b[514..546]);
                        self.funding(&[fa, fb]);
                        arm::SOFI_VAULT
                    }
                    _ => {
                        let b = self.op_take(e, 402, false);
                        let n = u64::from(u32::from_le_bytes([b[398], b[399], b[400], b[401]]));
                        self.parse.end = self.p + n;
                        self.to_genesis = d32(&b[(SOFI_SLOT_AT - 1) as usize..(SOFI_SLOT_AT + 31) as usize]);
                        self.policy = Hash::tagged(crate::econ::NS_ESCROW_TERMS);
                        let t = self.op_take(e, 68, true);
                        self.policy_commit = d32(&t[4..36]);
                        self.at = if t[..4] == [0, 0x63, 0, 1] { AT_SOFI_BRANCHES } else { AT_SOFI_COMPUTED };
                        arm::SOFI_ESCROW
                    }
                };
                self.to_device = crate::econ::sofi_values(&span(e, at, self.p - at)).x;
                arm
            }
            AT_SOFI_BRANCHES => {
                let b = self.op_take(e, 4, true);
                self.parse.chars = u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                self.parse.prints = crate::successor_stream::Parse::default().prints;
                self.parse.key_len = 0;
                self.at = AT_SOFI_BRANCH;
                arm::SOFI_BRANCHES
            }
            AT_SOFI_BRANCH => {
                let l = u64::from(u32::from_be_bytes(span(e, from, 4).try_into().expect("four bytes")));
                let label = self.op_take(e, 4 + l, true)[4..].to_vec();
                // The label as the program keeps it: its bytes in four cells, zero past its end, and its length.
                let mut padded = [0u8; 64];
                let n = label.len().min(64);
                padded[..n].copy_from_slice(&label[..n]);
                for c in 0..4 {
                    self.parse.prints[c] = cell(&padded[16 * c..16 * c + 16]);
                }
                self.parse.key_len = n as u64;
                let signers = u64::from(u32::from_be_bytes(span(e, self.p, 4).try_into().expect("four bytes")));
                self.op_take(e, 4 + 70 * signers + 64, true);
                self.parse.chars = self.parse.chars.wrapping_sub(1);
                if self.parse.chars == 0 {
                    self.terms_done(e);
                }
                arm::SOFI_BRANCH
            }
            AT_SOFI_COMPUTED => {
                self.op_take(e, SOFI_COMPUTED_REST, true);
                self.terms_done(e);
                arm::SOFI_COMPUTED
            }
            _ => {
                // A piece of a run no byte of which the decode reads (`ss_piece`): a carried policy, the operation's
                // own signature field, the entropy, the encapsulated part, a text.
                let k = self.run_kind;
                take = self.run.min(end - from);
                let b = span(e, from, take);
                self.tip.absorb(&b);
                if run_in_op(k) {
                    self.od.absorb(&b);
                }
                self.p = from + take;
                self.run -= take;
                if self.run == 0 {
                    self.end_run();
                }
                arm::RUN
            }
        };
        self.addr.absorb(&span(e, from, self.p - from));
        Some(Step { arm, take })
    }
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// A stream that has completed no chunk, at `slots` slots: its bits and its slots are zero.
pub(crate) fn short_stream(s: &Hash, slots: usize) -> Vec<F128> {
    assert_eq!(s.chunks, 0, "a stream of less than a chunk");
    let mut c = stream_cells(s);
    c.truncate(9);
    c.resize(stream_cell_count(slots), F128::new(0, 0));
    c
}

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

/// The decode's placeholders.
fn placeholders(slots: usize) -> Vec<(String, String)> {
    let stream = |tag: Option<&[u8]>| {
        cell_list(&short_stream(
            &match tag {
                Some(t) => Hash::tagged(t),
                None => Hash::default(),
            },
            slots,
        ))
    };
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out = vec![
        ("SS_E0_PLACEHOLDER".to_string(), stream(None)),
        ("SS_ADDR0_PLACEHOLDER".to_string(), stream(Some(TAG_SUCCESSOR_EVIDENCE))),
        ("SS_TIP0_PLACEHOLDER".to_string(), stream(Some(TAG_CHAIN_TIP))),
        ("SS_OPD0_PLACEHOLDER".to_string(), stream(Some(TAG_OPERATION_DIGEST))),
        ("SS_POL0_PLACEHOLDER".to_string(), stream(Some(TAG_POLICY))),
    ];
    out.extend(pair("SS_KSUCC", &h(crate::facts::TAG_SUCCESSOR, &[])));
    out.extend(pair("SS_KCSUCC", &h(crate::facts::TAG_CREDIT_SUCCESSOR, &[])));
    out.extend(pair("SS_KFSUCC", &h(crate::facts::TAG_FAUCET_SUCCESSOR, &[])));
    out.extend(pair("SS_RESERVE", &crate::econ::era_reserve_id(crate::facts::NETWORK)));
    out.extend(pair("SS_KCREATE", &h(crate::facts::TAG_CREATE_SUCCESSOR, &[])));
    // Research build: SoFi (escrow terms' inner digest and address streams, the fact's tag, the pre-rooted commits).
    out.push(("SS_ESC0_PLACEHOLDER".to_string(), stream(Some(crate::econ::NS_ESCROW_TERMS))));
    let mut adt = Hash::tagged(crate::econ::TAG_STORAGE_OBJECT);
    adt.absorb(crate::econ::NS_ESCROW_TERMS);
    out.push(("SS_ADT0_PLACEHOLDER".to_string(), cell_list(&short_stream(&adt, slots))));
    out.extend(pair("SS_KSOFI", &h(crate::facts::TAG_SOFI_SUCCESSOR, &[])));
    // Research build: the streams of the digests a SoFi head's step computes (econ::sofi_values, sofi_head_checks).
    let after = |tag: &[u8], more: &[&[u8]]| {
        let mut x = Hash::tagged(tag);
        for m in more {
            x.absorb(m);
        }
        cell_list(&short_stream(&x, slots))
    };
    use crate::econ as e;
    let rel_env = [crate::econ::CLASS_TRADER_RELATIONSHIP.to_be_bytes(), 1u16.to_be_bytes()].concat();
    for (name, tag, more) in [
        ("SS_VID0", e::TAG_SOFI_VAULT_ID, vec![]),
        ("SS_VLS0", e::TAG_SOFI_VAULT_LEAF_STATE, vec![]),
        ("SS_LST0", e::TAG_LEAF_STATE, vec![]),
        ("SS_MKT0", e::NS_MARKET_POLICY, vec![]),
        ("SS_MADT0", e::TAG_STORAGE_OBJECT, vec![e::NS_MARKET_POLICY]),
        ("SS_SID0", e::TAG_SOFI_SETUP_ID, vec![]),
        ("SS_RG0", e::TAG_SOFI_REL_GENESIS, vec![]),
        ("SS_RLS0", e::TAG_LEAF_STATE, vec![&rel_env[..]]),
        ("SS_XS0", e::TAG_SOFI_VALUES[0], vec![]),
        ("SS_XV0", e::TAG_SOFI_VALUES[1], vec![]),
        ("SS_XE0", e::TAG_SOFI_VALUES[2], vec![]),
    ] {
        out.push((format!("{name}_PLACEHOLDER"), after(tag, &more)));
    }
    out.extend(pair("SS_PRE0", &crate::econ::PRE_ROOTED[0]));
    out.extend(pair("SS_PRE1", &crate::econ::PRE_ROOTED[1]));
    out
}

/// The read of a transition's successor evidence in its one proof (`guests/succ_seg.py`, ss_read, `ec_transition`):
/// the state it starts from (the start), its steps, and the state after them, where the device's signature field
/// begins. Any token policy it carries (a transfer's or a burn's, a SoFi vault creation's funding policies), the
/// operation's own signature field, the entropy, the encapsulated part and every text are runs of bytes the decode
/// does not read.
#[derive(Clone, Debug)]
pub struct Plan {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

impl Plan {
    /// The read of `e`.
    pub fn transition(e: &[u8]) -> Plan {
        let from = Image::start();
        let mut to = from.clone();
        let mut steps = Vec::new();
        while let Some(step) = to.step(e) {
            steps.push(step);
        }
        Plan { from, steps, to }
    }
}

/// The device's signature field as the address takes it: its key, its length, its 49,856 bytes.
const SIGNATURE_FIELD_BYTES: u64 = 4 + SIG_BYTES;

/// The bytes the four digests take between two states of one read, `after` reached from `before` by one step. A
/// digest begun by the step (the operation digest and the policy digest each begin inside the operation) counts from
/// its beginning.
fn hashed_between(before: &Image, after: &Image) -> u64 {
    let pairs = [
        (&before.addr, &after.addr),
        (&before.tip, &after.tip),
        (&before.od, &after.od),
        (&before.policy, &after.policy),
    ];
    pairs
        .iter()
        .map(|(b, a)| if a.n >= b.n { a.n - b.n } else { a.n })
        .sum()
}

/// The bytes of a piece of `take` bytes from the state `s` that the streams taking it skip (`guests/succ_seg.py`,
/// ss_skip): its whole chunks, which enter each stream as chaining values and are compressed by none.
fn skipped_bytes(s: &Image, take: u64) -> u64 {
    let [tip, od, policy] = s.taking();
    [(tip, &s.tip), (od, &s.od), (policy, &s.policy), (true, &s.addr)]
        .into_iter()
        .filter(|(taking, _)| *taking)
        .map(|(_, h)| 1024 * crate::successor_stream::skipped(h.n, take).1)
        .sum()
}

/// The bytes the read of the evidence `e` hashes: each evidence byte counted once for every one of the four digests
/// that takes it, the device's signature field with them (the address takes it).
pub fn hashed(e: &[u8], plan: &Plan) -> u64 {
    measured(e, plan, false)
}

/// The bytes the read of the evidence `e` compresses: [`hashed`]'s, less the whole chunks of each piece of a run
/// that its streams skip and the device's signature's (`guests/succ_seg.py`, ss_skip: they enter as chaining
/// values).
pub fn compressed(e: &[u8], plan: &Plan) -> u64 {
    measured(e, plan, true)
}

fn measured(e: &[u8], plan: &Plan, skip: bool) -> u64 {
    let mut s = plan.from.clone();
    let mut sum = 0;
    for step in &plan.steps {
        let before = s.clone();
        if s.step(e).is_none() {
            break;
        }
        let skipped = if skip && step.arm == arm::RUN { skipped_bytes(&before, step.take) } else { 0 };
        sum += hashed_between(&before, &s) - skipped;
    }
    let skipped = if skip { 1024 * crate::successor_stream::skipped(s.addr.n + 4, SIG_BYTES).1 } else { 0 };
    sum + SIGNATURE_FIELD_BYTES - skipped
}

/// Who signed the evidence, and which fact the read states of a transfer.
#[derive(Clone, Copy)]
pub struct Signer<'a> {
    /// The register's authority key.
    pub key: &'a [u8; PK_BYTES],
    /// The register's substrate signing digest of the evidence's commitment and operation digest.
    pub signed: &'a D32,
    /// A credit's fact (`facts::credit_successor`) rather than a debit's (`facts::successor`).
    pub credit: bool,
}

fn bit(x: bool) -> F128 {
    F128::new(u64::from(x), 0)
}

/// Research build: `ss_lt`'s hint for byte strings `a` < `b` (each zero past its length, 64 bytes): 1 exactly before
/// the first place they differ.
fn lt_hint(a: &[u8; 64], b: &[u8; 64]) -> Vec<F128> {
    let first = (0..64).find(|&k| a[k] != b[k]).unwrap_or(64);
    (0..64).map(|k| bit(k < first)).collect()
}

/// Research build: the hints a SoFi escrow step takes beyond its arm, from the state `s` before it: of a signed
/// branch its label's mask (`ss_mask`), the label's comparison with the last branch's and each signer's with the one
/// before it (`ss_lt`); of computed terms a byte where the two keys differ (`ss_ne`).
/// Research build: whether the commit `c` is pre-rooted (`ss_pre`): the answer, which one, and for each of the two an
/// inverse of a non-zero difference of a cell when `c` is not it.
fn pre_hint(c: &D32) -> Vec<F128> {
    let [c0, c1] = cells(c);
    let zero = F128::new(0, 0);
    let ne = |q: &D32| -> [F128; 2] {
        let [q0, q1] = cells(q);
        if c0 != q0 {
            [(c0 + q0).inv(), zero]
        } else if c1 != q1 {
            [zero, (c1 + q1).inv()]
        } else {
            [zero, zero]
        }
    };
    let which = crate::econ::PRE_ROOTED.iter().position(|x| x == c);
    let [u0, u1] = ne(&crate::econ::PRE_ROOTED[0]);
    let [v0, v1] = ne(&crate::econ::PRE_ROOTED[1]);
    vec![bit(which.is_some()), bit(which == Some(1)), u0, u1, v0, v1]
}

fn sofi_hints(e: &[u8], s: &Image, a: u64, w: &mut Streams) {
    // The pre-rooted checks: a market vault's two funded commits; an escrow's terms' token where its terms end (the
    // last signed branch, or the computed terms).
    if a == arm::SOFI_VAULT {
        let mut funded = [[0u8; 64]; 2];
        for (k, at) in [478, 514].into_iter().enumerate() {
            let c: D32 = span(e, s.p + at, 32).try_into().expect("a commit");
            w.push("ss_pre", pre_hint(&c));
            funded[k][..32].copy_from_slice(&c);
        }
        // The funded pair strictly ordered.
        w.push("ss_lt", lt_hint(&funded[0], &funded[1]));
    }
    if a == arm::SOFI_COMPUTED || (a == arm::SOFI_BRANCH && s.parse.chars == 1) {
        w.push("ss_pre", pre_hint(&s.policy_commit));
    }
    let pad = |b: &[u8]| {
        let mut out = [0u8; 64];
        out[..b.len().min(64)].copy_from_slice(&b[..b.len().min(64)]);
        out
    };
    let be = |at: u64| u64::from(u32::from_be_bytes(span(e, at, 4).try_into().expect("four bytes")));
    if a == arm::SOFI_BRANCH {
        let l = be(s.p).min(64);
        let label = pad(&span(e, s.p + 4, l));
        w.push("ss_mask", (0..64).map(|k| bit(k < l)).collect());
        let mut last = [0u8; 64];
        for c in 0..4 {
            last[16 * c..16 * c + 16].copy_from_slice(&cell_bytes(&s.parse.prints[c]));
        }
        w.push("ss_lt", lt_hint(&last, &label));
        let x = s.p + 4 + l;
        let n = be(x).clamp(1, 4);
        let keys: Vec<[u8; 64]> = (0..n).map(|j| pad(&span(e, x + 4 + 70 * j + 6, 64))).collect();
        for j in 1..keys.len() {
            w.push("ss_lt", lt_hint(&keys[j - 1], &keys[j]));
        }
    } else if a == arm::SOFI_COMPUTED {
        let ka = span(e, s.p + 70, 64);
        let kb = span(e, s.p + 140, 64);
        w.push("ss_ne", (0..64).map(|k| bit(ka[k] != kb[k])).collect());
    }
}

/// The fact the read states of the evidence `e`, `to` the state its steps end in: of a faucet claim
/// `facts::faucet_successor`, of a transfer `facts::successor` or, for a credit, `facts::credit_successor` (and of
/// a creation and a SoFi operation theirs). Nothing is checked here: this is what the program would state, so that a
/// run of evidence the program refuses is still a run stating one definite fact, and the refusal the program's.
/// The address is of the evidence up to the end of its device's signature, 49,856 bytes after the field's key and
/// length where the steps end (zero bytes where the evidence is shorter), as the program reads it.
pub fn stated_fact(e: &[u8], to: &Image, signer: &Signer) -> D32 {
    let read = span(e, 0, to.p + 4 + SIG_BYTES);
    let addr = h(TAG_SUCCESSOR_EVIDENCE, &[&read]);
    if crate::econ::is_sofi(to.kind) {
        // Research build: what the read states of a SoFi operation for the step (`to_device`, `econ::sofi_values`).
        crate::facts::sofi_successor(&addr, &to.c_dsm_plus, &to.operation_digest, signer.key, signer.signed, &to.to_device)
    } else if to.kind == OP_CREATE_TOKEN {
        crate::facts::create_successor(
            &addr,
            &to.c_dsm_plus,
            &to.operation_digest,
            signer.key,
            signer.signed,
            &to.policy_commit,
            to.amount,
        )
    } else if to.kind == OP_FAUCET_CLAIM {
        crate::facts::faucet_successor(
            &addr,
            &to.c_dsm_plus,
            &to.operation_digest,
            to.generation,
            signer.key,
            signer.signed,
        )
    } else if signer.credit {
        crate::facts::credit_successor(
            &addr,
            &to.c_dsm_plus,
            &to.operation_digest,
            &to.embedded_parent,
            signer.key,
            signer.signed,
            &to.to_device,
            &to.policy_commit,
            to.amount,
        )
    } else {
        let burn = to.kind == OP_BURN;
        let d = crate::facts::Debit {
            to_device: if burn { [0; 32] } else { to.to_device },
            to_genesis: if burn { [0; 32] } else { to.to_genesis },
            policy_commit: to.policy_commit,
            amount: to.amount,
            kind: if burn {
                crate::facts::KIND_BURN
            } else if to.online_checked {
                crate::facts::KIND_ONLINE_CHECKED
            } else {
                crate::facts::KIND_TRANSFER
            },
        };
        crate::facts::successor(&addr, &to.c_dsm_plus, &to.operation_digest, signer.key, signer.signed, &d)
    }
}

/// The hints of one stream's skip (`guests/succ_seg.py`, ss_skip) over `run`, bytes no step reads that the stream `s`
/// takes next: how many whole chunks enter as chaining values (g^q, 1 for none) and, when some do, at which of the
/// stream's levels a subtree enters and its value (zero where none).
pub fn skip_hints(s: &Hash, run: &[u8], w: &mut Streams) {
    use crate::successor_stream::{SLOTS, skipped, subtree_cv, subtrees};
    let (d, q) = skipped(s.n, run.len() as u64);
    w.push("ss_skq", vec![gp(q)]);
    if q == 0 {
        return;
    }
    let c0 = (s.n + d) / 1024;
    let zero = F128::new(0, 0);
    let mut flags = vec![zero; 2 * SLOTS];
    let mut values = vec![zero; 4 * SLOTS];
    let mut c = c0;
    for (j, place) in subtrees(c0, q, SLOTS).into_iter().enumerate() {
        if let Some(l) = place {
            let from = (d + 1024 * (c - c0)) as usize;
            let cv = subtree_cv(&run[from..from + (1024usize << l)], c);
            flags[j] = F128::new(1, 0);
            values[2 * j..2 * j + 2].copy_from_slice(&cells(&cv_bytes(&cv)));
            c += 1 << l;
        }
    }
    w.push("ss_skf", flags);
    w.push("ss_skh", values);
}

/// The skips of one piece of a run (`guests/succ_seg.py`, ss_piece) from the state `s` before it, its `take` bytes
/// from the position: each stream taking them, in the program's order (the tip, the operation digest, the policy
/// digest, the address), skips them from its state at the position.
fn piece_hints(e: &[u8], s: &Image, take: u64, w: &mut Streams) {
    let run = span(e, s.p, take);
    let [tip, od, policy] = s.taking();
    for (taking, stream) in [(tip, &s.tip), (od, &s.od), (policy, &s.policy), (true, &s.addr)] {
        if taking {
            skip_hints(stream, &run, w);
        }
    }
}

impl Plan {
    /// The fact the read states of `e` ([`stated_fact`]).
    pub fn fact(&self, e: &[u8], signer: &Signer) -> D32 {
        stated_fact(e, &self.to, signer)
    }

    /// The read's hints, as `ss_read` pops them: the evidence's cells, each step's arm and what it takes, then the
    /// signer and the skip of the device's signature, which nothing reads (its cells are the node's `ss_sig`).
    pub fn hints(&self, e: &[u8], signer: &Signer, w: &mut Streams) {
        let one = |v: F128| vec![v];
        // M's cells from the cell before the evidence's first byte to past the last byte a step or the signature
        // field's head reads, in sixteens.
        let mut m = TAG_SUCCESSOR_EVIDENCE.to_vec();
        m.push(0);
        m.extend_from_slice(e);
        let c0 = (M_OFF + self.from.p) / 16 - 1;
        let c1 = (M_OFF + self.to.p + 64) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < m.len() {
            let hi = m.len().min(lo + 16 * src.len());
            for (c, v) in byte_cells(&m[lo..hi]).into_iter().enumerate() {
                src[c] = v;
            }
        }
        w.push("ss_c0", one(gp(c0)));
        w.push("ss_nch", one(gp(nch)));
        w.push("ss_steps", one(gp(self.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("ss_src", sixteen.to_vec());
        }
        let mut img = self.from.clone();
        for step in &self.steps {
            w.push("ss_op", one(gp(step.arm)));
            if step.arm == arm::RUN {
                w.push("ss_take", one(gp(step.take)));
                piece_hints(e, &img, step.take, w);
            }
            // Research build: a SoFi escrow's comparisons (`ss_lt`, `ss_mask`, `ss_ne`), from the state before the
            // step.
            sofi_hints(e, &img, step.arm, w);
            img.step(e);
        }
        let mut signer_cells = byte_cells(signer.key);
        signer_cells.extend(cells(signer.signed));
        w.push("ss_signer", signer_cells);
        w.push("ss_credit", one(bit(signer.credit)));
        // The address skips the signature's whole chunks, from its state after the bytes before the signature.
        let sig = span(e, self.to.p + 4, SIG_BYTES);
        let mut addr = self.to.addr.clone();
        addr.absorb(&span(e, self.to.p, 4));
        skip_hints(&addr, &sig, w);
    }
}
