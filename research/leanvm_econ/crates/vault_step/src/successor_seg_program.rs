//! The successor segment program (`guests/succ_seg.py`, research build): the cells of a stream's state as the
//! program holds them, and programs built from its functions with a main of a test's own; then the decode's side
//! here: the state between two steps as the program holds it ([`Image`]) and its digest, a plan of segments
//! ([`Plan`]) and a segment's hints ([`segment_hints`]).
//!
//! [`Image::step`] is the program's step, not the reference's: it moves as the program's arms move and checks
//! nothing, so it also lays out the steps of evidence the program refuses (the refusal is the program's own). For
//! evidence the reference accepts, a test holds its states equal to the reference's ([`Image::of`]) at every cut.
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
use crate::successor_stream::{At, Hash, Run, SIG_BYTES, State, Stream};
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

/// The tag of a state's digest: the digest's first two cells are `H(tag ‖ 0)`. v2: the state of the read that
/// parses the carried policy, with no cleared digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/successor-stream/state/v2";

/// The cells of a state between two steps (`guests/succ_seg.py`, SS_STW).
pub const STATE_CELLS: usize = 53;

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
    /// A piece of a text (the UTF-8 automaton reads it), of a signer key (the fingerprint's Horner sum reads it).
    pub const TEXT: u64 = 24;
    pub const KEY: u64 = 25;
    pub const POLICY_HEAD: u64 = 26;
    pub const POLICY_RULE: u64 = 27;
    pub const POLICY_KEY: u64 = 28;
    pub const POLICY_TICKER: u64 = 29;
    pub const POLICY_ALIAS: u64 = 30;
    pub const POLICY_DECIMALS: u64 = 31;
    pub const POLICY_ICON: u64 = 32;
    pub const POLICY_ALLOW: u64 = 33;
    /// Research build: a creation's tag, its fee and name's length, its symbol's length, its decimals and metadata
    /// flag; an anchored policy's allowlist id that is its creator's device.
    pub const CREATE: u64 = 34;
    pub const FEE: u64 = 35;
    pub const SYMBOL_LEN: u64 = 36;
    pub const DEC_META: u64 = 37;
    pub const HIT: u64 = 38;
    /// Research build: a SoFi operation's tag (a setup's, a market vault creation's, an escrow vault creation's);
    /// its head, by kind; signed escrow terms' branch count; one branch; computed escrow terms' rest.
    pub const SOFI: u64 = 39;
    pub const SOFI_SETUP: u64 = 40;
    pub const SOFI_VAULT: u64 = 41;
    pub const SOFI_ESCROW: u64 = 42;
    pub const SOFI_BRANCHES: u64 = 43;
    pub const SOFI_BRANCH: u64 = 44;
    pub const SOFI_COMPUTED: u64 = 45;
    pub const COUNT: u64 = 46;

    /// Whether the arm takes a piece of a run (its hint is the piece's bytes).
    pub fn is_piece(a: u64) -> bool {
        a == RUN || a == TEXT || a == KEY
    }
}

/// The most bytes one piece of a run the parse reads byte by byte may take (`ss_takel`).
pub const MAX_BYTEWISE_PIECE: u64 = 65_536;

/// What the next step reads, as the program numbers it: [`At`] in its order.
fn at_code(at: At) -> u8 {
    match at {
        At::Evidence => 0,
        At::OpTag => 1,
        At::ToDevice => 2,
        At::ToGenesis => 3,
        At::Amount => 4,
        At::PolicyCommit => 5,
        At::Terms => 6,
        At::PolicyLen => 7,
        At::SigLen => 8,
        At::OpEnd => 9,
        At::Reserve => 10,
        At::Generation => 11,
        At::Run => 12,
        At::Done => 13,
        At::TokenIdLen => 14,
        At::MsgLen => 15,
        At::PolHead => 16,
        At::PolRule => 17,
        At::PolKey => 18,
        At::PolTicker => 19,
        At::PolAlias => 20,
        At::PolDec => 21,
        At::PolIcon => 22,
        At::PolAllow => 23,
        At::Fee => 24,
        At::SymbolLen => 25,
        At::DecMeta => 26,
        At::SofiHead => 28,
        At::SofiBranches => 29,
        At::SofiBranch => 30,
        At::SofiComputed => 31,
    }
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
const AT_P_HEAD: u8 = 16;
const AT_P_RULE: u8 = 17;
const AT_P_KEY: u8 = 18;
const AT_P_TICKER: u8 = 19;
const AT_P_ALIAS: u8 = 20;
const AT_P_DEC: u8 = 21;
const AT_P_ICON: u8 = 22;
const AT_P_ALLOW: u8 = 23;
const AT_FEE: u8 = 24;
const AT_SYMBOL_LEN: u8 = 25;
const AT_DEC_META: u8 = 26;
/// Research build: an anchored policy read to its end (`guests/succ_seg.py`, SA_PDONE).
const AT_P_DONE: u8 = 27;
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
/// Research build: the bytes the head's step hashes beyond the address stream (`econ::sofi_values`, and of a
/// creation `econ::sofi_head_checks`): a setup's setup id, h0, leaf value and values digest; a creation's vault id,
/// state leaf value, record leaf value and values digest, and a market vault's policy's two digests.
pub const SOFI_SETUP_DERIVED: u64 = 104 + 32 + 68 + 296;
pub const SOFI_VAULT_DERIVED: u64 = 72 + 230 + 84 + 510 + 72 + 32;
pub const SOFI_ESCROW_DERIVED: u64 = 72 + 230 + 84 + 546;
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
const RUN_KEY: u8 = 7;
const RUN_TICKER: u8 = 8;
const RUN_ALIAS: u8 = 9;
const RUN_DESCRIPTION: u8 = 10;
const RUN_ICON: u8 = 11;
const RUN_IDS: u8 = 12;
const RUN_NAME: u8 = 13;
const RUN_SYMBOL: u8 = 14;
const RUN_META: u8 = 15;
/// Research build: a payment's carried policy (`guests/succ_seg.py`, SR_PAID): a run the decode does not read, in
/// its payment's one proof alone.
const RUN_PAID_POLICY: u8 = 16;

/// Research build: the operation kind an anchored policy's read holds (`guests/succ_seg.py`, SS_KPOLICY): no
/// operation's tag.
pub const KIND_POLICY: u8 = 255;

fn run_code(run: Run) -> u8 {
    match run {
        Run::None => RUN_NONE,
        Run::Policy => 1,
        Run::OpSig => RUN_OP_SIG,
        Run::Entropy => RUN_ENTROPY,
        Run::Encapsulated => RUN_ENCAPSULATED,
        Run::TokenId => RUN_TOKEN_ID,
        Run::Message => RUN_MESSAGE,
        Run::Key => RUN_KEY,
        Run::Ticker => RUN_TICKER,
        Run::Alias => RUN_ALIAS,
        Run::Description => RUN_DESCRIPTION,
        Run::Icon => RUN_ICON,
        Run::Ids => RUN_IDS,
        Run::Name => RUN_NAME,
        Run::Symbol => RUN_SYMBOL,
        Run::Meta => RUN_META,
    }
}

/// A run's bytes are the operation's.
fn run_in_op(k: u8) -> bool {
    k == RUN_OP_SIG || (RUN_TOKEN_ID..=RUN_META).contains(&k) || k == RUN_PAID_POLICY
}

/// A run's bytes are the carried policy's.
fn run_in_policy(k: u8) -> bool {
    (RUN_KEY..=RUN_IDS).contains(&k)
}

/// A run the parse reads byte by byte: a text, or a signer key.
pub fn run_bytewise(k: u8) -> bool {
    k == RUN_MESSAGE || (RUN_KEY..=RUN_ICON).contains(&k) || (RUN_NAME..=RUN_META).contains(&k)
}

/// The state between two steps as the program holds it: the reference's [`State`], less what only the reference's
/// caller reads (where the policy and the signature lie).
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
    pub parse: crate::successor_stream::Parse,
    pub addr: Hash,
    pub tip: Hash,
    pub od: Hash,
    pub policy: Hash,
    /// Research build: the read of a payment's one proof (`ss_segment_of(1)`): its carried policy is a run of bytes
    /// the decode does not read ([`Plan::transition`]). Not a cell of the state: a payment's read is one segment, and
    /// hands no state on.
    pub pay: bool,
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
    /// Before the evidence's first byte.
    pub fn start() -> Self {
        Self::of(&State::start())
    }

    /// The reference's state, as the program holds it. Research build: of a SoFi operation, what the program keeps in
    /// cells the operation's kind leaves free: the head's digest (`to_device`), escrow terms' slot (`to_genesis`),
    /// branch count (`parse.chars`), last label (`parse.prints`, `parse.key_len`) and end (`parse.end`).
    pub fn of(s: &State) -> Self {
        let mut image = Self::of_read(s);
        if crate::econ::is_sofi(s.got.kind) && s.got.sofi.is_some() {
            image.to_device = s.got.sofi_values.x;
            if matches!(s.at, At::SofiBranches | At::SofiBranch | At::SofiComputed) {
                image.to_genesis = s.got.terms_slot;
                image.parse.end = s.got.terms_end;
                image.parse.chars = u64::from(s.got.branches_left);
                let mut padded = [0u8; 64];
                let n = s.got.last_label.len().min(64);
                padded[..n].copy_from_slice(&s.got.last_label[..n]);
                for c in 0..4 {
                    image.parse.prints[c] = cell(&padded[16 * c..16 * c + 16]);
                }
                image.parse.key_len = n as u64;
                if let Some(sofi) = &s.got.sofi {
                    image.policy_commit = sofi.token_a;
                }
            }
        }
        image
    }

    fn of_read(s: &State) -> Self {
        Image {
            p: s.p,
            at: at_code(s.at),
            last: s.last,
            op_end: s.op_end,
            run: s.run,
            run_kind: run_code(s.run_kind),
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
            pay: false,
        }
    }

    /// Which of the tip, the operation digest and the policy digest is taking the evidence's bytes at the position:
    /// the tip from the operation to field 7; the operation digest inside the operation; the policy digest inside the
    /// carried policy.
    fn taking(&self) -> [bool; 3] {
        let run = self.at == AT_RUN;
        let in_op = (AT_OP_TAG..=AT_GENERATION).contains(&self.at)
            || (AT_TOKEN_ID_LEN..=AT_DEC_META).contains(&self.at)
            || (AT_SOFI_HEAD..=AT_SOFI_COMPUTED).contains(&self.at)
            || (run && run_in_op(self.run_kind));
        // Escrow terms are taken by the policy's stream, tagged as their address's inner digest.
        let in_policy = (AT_P_HEAD..=AT_P_ALLOW).contains(&self.at)
            || (AT_SOFI_BRANCHES..=AT_SOFI_COMPUTED).contains(&self.at)
            || (run && run_in_policy(self.run_kind));
        if self.policy_mode() {
            // An anchored policy's bytes are taken by the policy's digest alone.
            return [false, false, in_policy];
        }
        [(4..=6).contains(&self.last), in_op, in_policy]
    }

    /// Research build: the read of an anchored policy (`guests/succ_seg.py`, ss_pstart), not of successor evidence.
    pub fn policy_mode(&self) -> bool {
        self.kind == KIND_POLICY
    }

    /// Research build: before the first byte of an anchored policy of `len` bytes that must re-hash to `commit`
    /// (`guests/succ_seg.py`, ss_pstart): its head next, the policy's digest begun, nothing else taking its bytes.
    pub fn policy_start(commit: &D32, len: u64) -> Self {
        let mut s = Self::start();
        s.at = AT_P_HEAD;
        s.op_end = len;
        s.kind = KIND_POLICY;
        s.policy_commit = *commit;
        s.parse = crate::successor_stream::Parse { end: len, ..Default::default() };
        s.policy = Hash::tagged(TAG_POLICY);
        s
    }

    /// Research build: whether an anchored policy's allowlist has given its creator's device (`ss_hit`), as the
    /// program holds it: the reserve id's first cell 1.
    fn found(&self) -> bool {
        self.reserve_id[0] == 1
    }

    /// The state's cells (`guests/succ_seg.py`, SQ_*), a stream's pointer as zero.
    pub fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let m = |x: u64| gp(M_OFF + x);
        let from = |on: bool| if on { m(self.p) } else { gp(0) };
        let be = |v: u64| {
            let mut c = [0u8; 16];
            c[..8].copy_from_slice(&v.to_be_bytes());
            cell(&c)
        };
        let [tip, od, policy] = self.taking();
        let mut out = vec![
            m(self.p),
            gp(u64::from(self.at)),
            gp(u64::from(self.last)),
            m(self.op_end),
            gp(self.run),
            gp(u64::from(self.run_kind)),
            from(tip),
            from(od),
            from(policy),
            z,
            z,
            z,
            F128::new(u64::from(self.kind), 0),
        ];
        out.extend(cells(&self.embedded_parent));
        out.extend(cells(&self.c_dsm_plus));
        out.extend(cells(&self.operation_digest));
        out.extend(cells(&self.to_device));
        out.extend(cells(&self.to_genesis));
        out.push(be(self.amount));
        out.extend(cells(&self.policy_commit));
        out.push(F128::new(u64::from(self.online_checked) | u64::from(self.phase), 0));
        out.extend(cells(&self.reserve_id));
        out.push(be(self.generation));
        let q = &self.parse;
        out.extend([
            m(q.end),
            gp(u64::from(q.flags)),
            gp(u64::from(q.keys_left)),
            gp(256 * u64::from(q.dfa)),
            gp(q.chars),
            gp(q.key_len),
            q.acc,
        ]);
        out.extend(q.prints);
        debug_assert_eq!(out.len(), STATE_CELLS);
        out
    }

    /// The four streams' cells: the address's, the tip's, the operation digest's, the policy digest's.
    pub fn streams(&self) -> [Vec<F128>; 4] {
        [&self.addr, &self.tip, &self.od, &self.policy].map(stream_cells)
    }

    /// The state's digest, as `ss_digest` hashes it.
    pub fn digest(&self) -> D32 {
        digest_of(&self.cells(), &self.streams())
    }

    /// Bytes of the operation at the position into the tip and the operation digest, and into the policy digest
    /// inside the carried policy; the position after them.
    fn op_take(&mut self, e: &[u8], n: u64, policy: bool) -> Vec<u8> {
        let b = span(e, self.p, n);
        if !self.policy_mode() {
            self.tip.absorb(&b);
            self.od.absorb(&b);
        }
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
        use crate::successor_stream::{challenge, fingerprint};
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
            RUN_KEY => {
                let f = fingerprint(self.parse.acc, self.parse.key_len, challenge(&self.policy_commit));
                self.parse.prints.rotate_right(1);
                self.parse.prints[0] = f;
                self.parse.keys_left = self.parse.keys_left.wrapping_sub(1);
                if self.parse.keys_left == 0 { AT_P_TICKER } else { AT_P_KEY }
            }
            RUN_TICKER => AT_P_ALIAS,
            RUN_ALIAS => AT_P_DEC,
            RUN_DESCRIPTION => AT_P_ICON,
            RUN_ICON => AT_P_ALLOW,
            RUN_IDS => {
                if self.policy_mode() {
                    AT_P_DONE
                } else if crate::econ::is_sofi(self.kind) && self.phase == 1 {
                    // Research build: a market vault creation's second funded token's policy follows.
                    self.phase = 2;
                    AT_POLICY_LEN
                } else {
                    AT_SIG_LEN
                }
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

    /// A text of `n` bytes of kind `k` begins: the automaton from U0, no character counted.
    fn text(&mut self, k: u8, n: u64) {
        self.parse.dfa = crate::successor_stream::utf8::U0;
        self.parse.chars = 0;
        self.begin(k, n);
    }

    /// The program's next step of the evidence `e` from this state: the arm the bytes name, and the state after it
    /// as the arm leaves it. A piece of a run stops at `until` (a cut). `None` where a last segment ends: the
    /// device's signature field, or the evidence's end.
    ///
    /// It checks nothing: where the program's arm refuses, this goes on as if it had not, and a byte past the
    /// evidence's end reads as zero.
    pub fn step(&mut self, e: &[u8], until: Option<u64>) -> Option<Step> {
        let end = e.len() as u64;
        let from = self.p;
        if from >= end || self.at == AT_P_DONE {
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
                    AT_POLICY_LEN if self.pay => {
                        // A payment's carried policy: hashed with the evidence, not parsed (Core checks it).
                        self.begin(RUN_PAID_POLICY, n);
                        arm::POLICY_LEN
                    }
                    AT_POLICY_LEN => {
                        self.policy = Hash::tagged(TAG_POLICY);
                        self.parse = crate::successor_stream::Parse { end: self.p + n, ..Default::default() };
                        self.at = AT_P_HEAD;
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
                        self.text(RUN_MESSAGE, n);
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
            AT_P_HEAD => {
                let mut read = 1;
                for i in 0..3 {
                    read = i + 1;
                    if byte(e, from + 1 + i) < 0x80 {
                        break;
                    }
                }
                let body = from + 1 + read;
                let h = span(e, body, 5);
                self.op_take(e, body + 5 - from, true);
                self.parse.flags = h[3];
                self.at = if h[4] == 0 { AT_P_RULE } else { AT_P_TICKER };
                arm::POLICY_HEAD
            }
            AT_P_RULE => {
                let b = self.op_take(e, 66, true);
                if self.policy_mode() {
                    // The creator, the anchored policy's fact names.
                    self.to_genesis = d32(&b[..32]);
                    self.to_device = d32(&b[32..64]);
                }
                self.parse.keys_left = b[65];
                self.at = AT_P_KEY;
                arm::POLICY_RULE
            }
            AT_P_KEY => {
                let b = self.op_take(e, 2, true);
                let n = u64::from(b[0]) << 8 | u64::from(b[1]);
                self.parse.key_len = n;
                self.parse.acc = F128::new(0, 0);
                self.begin(RUN_KEY, n);
                arm::POLICY_KEY
            }
            AT_P_TICKER => {
                let n = u64::from(self.op_take(e, 1, true)[0]);
                self.text(RUN_TICKER, n);
                arm::POLICY_TICKER
            }
            AT_P_ALIAS => {
                let b = self.op_take(e, 2, true);
                self.text(RUN_ALIAS, u64::from(b[0]) << 8 | u64::from(b[1]));
                arm::POLICY_ALIAS
            }
            AT_P_DEC => {
                let b = self.op_take(e, 19, true);
                if self.policy_mode() {
                    // The genesis supply's low eight bytes (its high eight zero in a policy the program reads).
                    self.amount = u64::from_be_bytes(b[9..17].try_into().expect("eight bytes"));
                }
                self.text(RUN_DESCRIPTION, u64::from(b[17]) << 8 | u64::from(b[18]));
                arm::POLICY_DECIMALS
            }
            AT_P_ICON => {
                let b = self.op_take(e, 2, true);
                self.text(RUN_ICON, u64::from(b[0]) << 8 | u64::from(b[1]));
                arm::POLICY_ICON
            }
            AT_P_ALLOW => {
                let b = self.op_take(e, 3, true);
                let count = u64::from(b[1]) << 8 | u64::from(b[2]);
                self.begin(RUN_IDS, 32 * count);
                arm::POLICY_ALLOW
            }
            AT_FEE => {
                let b = self.op_take(e, 12, false);
                self.text(RUN_NAME, u64::from(b[8]) | u64::from(b[9]) << 8 | u64::from(b[10]) << 16);
                arm::FEE
            }
            AT_SYMBOL_LEN => {
                let b = self.op_take(e, 4, false);
                self.text(RUN_SYMBOL, u64::from(b[0]) | u64::from(b[1]) << 8 | u64::from(b[2]) << 16);
                arm::SYMBOL_LEN
            }
            AT_DEC_META => {
                if byte(e, from + 1) == 1 {
                    let b = self.op_take(e, 6, false);
                    self.text(RUN_META, u64::from(b[2]) | u64::from(b[3]) << 8 | u64::from(b[4]) << 16);
                } else {
                    self.op_take(e, 2, false);
                    self.parse.dfa = crate::successor_stream::utf8::U0;
                    self.parse.chars = 0;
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
            AT_RUN if self.policy_mode() && self.run_kind == RUN_IDS && !self.found() && self.at_creator(e) => {
                // The creator's device in the allowlist (`ss_hit`): one id, the run going on as a piece's.
                self.p = from + 32;
                self.run -= 32;
                self.reserve_id[0] = 1;
                if self.run == 0 {
                    self.end_run();
                }
                arm::HIT
            }
            _ => {
                let k = self.run_kind;
                // Research build: a transition's one proof reads no text (`ss_piece`, ns 1): each is a run of bytes
                // the decode does not read. A signer key never comes up there (no policy is parsed).
                let bytewise = run_bytewise(k) && !self.pay;
                take = self.run.min(end - from);
                if bytewise {
                    take = take.min(MAX_BYTEWISE_PIECE);
                }
                if let Some(u) = until {
                    take = take.min(u - from);
                }
                if self.policy_mode() && k == RUN_IDS && !self.found() {
                    // An anchored policy's ids up to its creator's device, which `ss_hit` reads.
                    if let Some(at) = self.creator_at(e) {
                        take = take.min(at - from);
                    }
                }
                let b = span(e, from, take);
                if !self.policy_mode() {
                    self.tip.absorb(&b);
                    if run_in_op(k) {
                        self.od.absorb(&b);
                    }
                }
                if run_in_policy(k) {
                    self.policy.absorb(&b);
                }
                if k == RUN_KEY {
                    let r = crate::successor_stream::challenge(&self.policy_commit);
                    self.parse.acc = crate::successor_stream::key_sum(self.parse.acc, r, &b);
                } else if bytewise {
                    for &x in &b {
                        self.parse.dfa = crate::successor_stream::utf8::next(self.parse.dfa, x);
                        if k == RUN_TICKER && !(0x80..=0xBF).contains(&x) {
                            self.parse.chars += 1;
                        }
                    }
                }
                self.p = from + take;
                self.run -= take;
                if self.run == 0 {
                    self.end_run();
                }
                if k == RUN_KEY {
                    arm::KEY
                } else if bytewise {
                    arm::TEXT
                } else {
                    arm::RUN
                }
            }
        };
        if !self.policy_mode() {
            self.addr.absorb(&span(e, from, self.p - from));
        }
        Some(Step { arm, take })
    }

    /// Research build: in an anchored policy's allowlist, where the first id equal to its creator's device begins
    /// from the position on (an id begins where the bytes left in the run are a multiple of 32).
    fn creator_at(&self, e: &[u8]) -> Option<u64> {
        let first = self.p + self.run % 32;
        let end = self.p + self.run;
        (first..end).step_by(32).find(|&at| span(e, at, 32) == self.to_device[..])
    }

    /// Research build: the position is where the creator's device begins in an anchored policy's allowlist.
    fn at_creator(&self, e: &[u8]) -> bool {
        self.run % 32 == 0 && self.run >= 32 && span(e, self.p, 32) == self.to_device[..]
    }
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// A state's digest: BLAKE3 of the tag's two cells, the state's cells and its four streams' cells.
fn digest_of(state: &[F128], streams: &[Vec<F128>; 4]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_STATE, &[]));
    for c in state.iter().chain(streams.iter().flatten()) {
        hasher.update(&cell_bytes(c));
    }
    *hasher.finalize().as_bytes()
}

/// A stream that has completed no chunk, at `slots` slots: its bits and its slots are zero.
fn short_stream(s: &Hash, slots: usize) -> Vec<F128> {
    assert_eq!(s.chunks, 0, "a stream of less than a chunk");
    let mut c = stream_cells(s);
    c.truncate(9);
    c.resize(stream_cell_count(slots), F128::new(0, 0));
    c
}

/// The digest of the state before the evidence's first byte, when a stream has `slots` slots: the program's
/// constant, which a first segment states without hashing.
pub fn start_digest(slots: usize) -> D32 {
    let s = Image::start();
    let streams = [&s.addr, &s.tip, &s.od, &s.policy].map(|x| short_stream(x, slots));
    digest_of(&s.cells(), &streams)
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
    out.extend(pair("SS_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("SS_START", &start_digest(slots)));
    out.extend(pair("SS_KSUCC", &h(crate::facts::TAG_SUCCESSOR, &[])));
    out.extend(pair("SS_KCSUCC", &h(crate::facts::TAG_CREDIT_SUCCESSOR, &[])));
    out.extend(pair("SS_KFSUCC", &h(crate::facts::TAG_FAUCET_SUCCESSOR, &[])));
    // The UTF-8 automaton's tables (`successor_stream::utf8`): the state after byte b in state s, g^(256 s'), at
    // 256 s + b; whether byte b begins a character (g, else 1), at b.
    use crate::successor_stream::utf8;
    let mut trans = vec![gp(0); 256 * utf8::STATES];
    for st in 0..utf8::STATES as u8 {
        for b in 0..=255u8 {
            trans[256 * usize::from(st) + usize::from(b)] = gp(256 * u64::from(utf8::next(st, b)));
        }
    }
    let lead: Vec<F128> = (0..=255u8).map(|b| gp(u64::from(!(0x80..=0xBF).contains(&b)))).collect();
    out.push(("SS_TT_PLACEHOLDER".to_string(), cell_list(&trans)));
    out.push(("SS_LEAD_PLACEHOLDER".to_string(), cell_list(&lead)));
    out.extend(pair("SS_RESERVE", &crate::econ::era_reserve_id(crate::facts::NETWORK)));
    out.extend(pair("SS_KCREATE", &h(crate::facts::TAG_CREATE_SUCCESSOR, &[])));
    out.extend(pair("SS_KPOL", &h(crate::facts::TAG_POLICY_FACT, &[])));
    out.extend(pair("SS_PSTART", &policy_start_digest()));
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

/// Research build: the tag of the constant an anchored policy's first segment starts from.
pub const TAG_POLICY_START: &[u8] = b"DSM/economic-proof/successor-stream/policy-start/v1";

/// Research build: the constant an anchored policy's read starts from, as its first segment states it: no state's
/// digest (the commit the policy must re-hash to is the start state's, hinted, and checked where the policy ends),
/// but a mark that the read began at the policy's first byte, which no successor evidence's read states.
pub fn policy_start_digest() -> D32 {
    h(TAG_POLICY_START, &[])
}

/// One segment of a plan: the state it starts from, its steps, and the state after them. A last segment's steps
/// end at the device's signature field, which the program reads after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The evidence's read in segments.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
}

impl Plan {
    /// The read of `e` cut at the evidence offsets `cuts` (ascending): a cut inside a run falls exactly there, any
    /// other at the end of the step it falls in; a cut the read does not reach before the device's signature field
    /// is dropped. The last segment is the plan's last.
    pub fn new(e: &[u8], cuts: &[u64]) -> Plan {
        Self::from_start(Image::start(), e, cuts)
    }

    /// Research build: the read of a transition's successor evidence `e` in its one proof (`ec_transition`, one
    /// segment): any token policy it carries (a transfer's or a burn's, a SoFi vault creation's funding policies) a
    /// run of bytes the decode does not read.
    pub fn transition(e: &[u8]) -> Plan {
        Self::from_start(Image { pay: true, ..Image::start() }, e, &[])
    }

    /// Research build: the read of the anchored policy `e` that must re-hash to `commit`, cut at `cuts` as
    /// [`Plan::new`] cuts.
    pub fn policy(e: &[u8], commit: &D32, cuts: &[u64]) -> Plan {
        Self::from_start(Image::policy_start(commit, e.len() as u64), e, cuts)
    }

    fn from_start(start: Image, e: &[u8], cuts: &[u64]) -> Plan {
        let mut s = start;
        let mut segments = Vec::new();
        let mut ended = false;
        for &cut in cuts {
            if ended || cut <= s.p {
                continue;
            }
            let from = s.clone();
            let mut steps = Vec::new();
            while s.p < cut && !ended {
                match s.step(e, Some(cut)) {
                    Some(step) => steps.push(step),
                    None => ended = true,
                }
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        if !ended {
            let from = s.clone();
            let mut steps = Vec::new();
            while let Some(step) = s.step(e, None) {
                steps.push(step);
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { segments }
    }
}

// ── the planner ─────────────────────────────────────────────────────────────────────────────────────────────────

/// What a proof may hash, in bytes hashed: each evidence byte counted once for every one of the four digests that
/// takes it (the address takes every byte; the chain tip, the operation digest and the policy digest those Core's
/// hashes take: a byte of the carried policy is taken by four, of the operation's own signature field by three, of
/// the entropy or the encapsulated part by two, of the device's signature field by one), and a byte the parse reads
/// one at a time (a text's, a signer key's) [`PARSE_WEIGHT`] more. BLAKE3 compresses a block for every 64 of them
/// and a parent for every 1,024, and those rows are what sizes a segment's proof: its other decode steps are a few
/// dozen.
///
/// The budgets are measured ones (`aggregation/examples/measure_payments.rs`, `succ`, feature `bound-pad`), each
/// with the device's signature, where the proof checks one, padded to the 16,830-chain-step bound, and each under
/// 16,777,216 committed words:
///
/// | proof | bytes hashed | committed words, the most measured |
/// |---|---|---|
/// | the whole evidence, no child | 651,148 (1.6 budgets) | 15,136,768 |
/// | the first segment, no child | 1,440,000 | 13,907,968 |
/// | a middle segment over the run before it | 600,000 | 14,966,784 |
/// | the last segment over the run before it | 50,116 | 14,598,144 |
///
/// The first and the middle were measured with the long run the carried policy, the operation's signature field
/// and the entropy in turn; the middle and the last over a child whose tables were padded to 16 million words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// The whole evidence in one proof, with no child: the first segment and the last, the device's signature in it.
    pub single: u64,
    /// The evidence's first segment, in a node with no child, no signature in it.
    pub first: u64,
    /// A segment between the first and the last, in a node that verifies the run before it.
    pub middle: u64,
    /// The last segment, in a node that verifies the run before it and the device's signature.
    pub last: u64,
}

/// The planner's budgets.
///
/// The last budget was 60,000 until 2026-12-14: at it the facts node of `token_range.bin`'s d4 and g3 (a transfer at
/// the store's cap, the last segment's run before the signature field an allowlist's ids or a signer key) used
/// 525,759 words of memory, just over 2^19, and was 16,171,008 committed words at the signature bound, a margin of
/// 606,208. 50,116 is the signature field and 256 bytes hashed before it (the least [`planned_cuts`] takes), so the
/// up to 9,884 more bytes of keys or ids the last segment hashed at 60,000 go into the segment before it (a
/// middle segment, within its own budget). The cut moves; nothing read or checked changes. At 50,116 d4's and g3's
/// facts nodes are 14,598,144 committed words at the bound (margin 2,179,072), memory 517,392 and 518,039 words,
/// under 2^19 (`aggregation` tests `token_range`, `token_create`).
pub const BUDGET: Budget = Budget { single: 400_000, first: 1_440_000, middle: 600_000, last: 50_116 };

/// The device's signature field as the address takes it: its key, its length, its 49,856 bytes.
const SIGNATURE_FIELD_BYTES: u64 = 4 + SIG_BYTES;

/// What one byte of a text weighs, in bytes hashed: the UTF-8 automaton's step on it (`ss_utf`: the byte's range
/// check and pattern, a product and a table read), measured against BLAKE3's rows.
pub const PARSE_WEIGHT: u64 = 40;

/// What one byte of a signer key weighs, in bytes hashed: its share of a 16-byte chunk's realignment and Horner step
/// (`ss_key`). Measured on the key-heavy policy of `token_range.bin` (g2, 998,369 bytes of signer keys): at weight 1 a
/// policy segment of 300,044 key bytes was 67,954,688 committed words, about 113 words a key byte against about 11 a
/// byte hashed; at 10 a middle segment of 54,552 key bytes over its child was 18,353,152; at 16 the first segment of
/// g3 (the transfer carrying that policy, each key byte also in four more digests, cut to the first budget) was
/// 18,507,776. 24 holds every segment of g2, g3 and g4 under 2^24.
pub const KEY_WEIGHT: u64 = 24;

/// What one step weighs ([`Budget`]'s measure): the bytes the digests take, and of a text's or a key's piece its
/// bytes' parse.
fn weight(before: &Image, after: &Image, step: &Step) -> u64 {
    let parsed = match step.arm {
        arm::TEXT => PARSE_WEIGHT * step.take,
        arm::KEY => KEY_WEIGHT * step.take,
        // Research build: a SoFi head's derived digests; a branch's label and signers compared.
        arm::SOFI_SETUP => SOFI_SETUP_DERIVED,
        arm::SOFI_VAULT => SOFI_VAULT_DERIVED,
        arm::SOFI_ESCROW => SOFI_ESCROW_DERIVED,
        arm::SOFI_BRANCH => PARSE_WEIGHT * 64,
        _ => 0,
    };
    hashed_between(before, after) + parsed
}

/// The bytes of a piece of `take` bytes from the state `s` that the streams taking it skip (`guests/succ_seg.py`,
/// ss_skip): its whole chunks, which enter each stream as chaining values and are compressed by none.
fn skipped_bytes(s: &Image, take: u64) -> u64 {
    let [tip, od, policy] = s.taking();
    [(tip, &s.tip), (od, &s.od), (policy, &s.policy), (!s.policy_mode(), &s.addr)]
        .into_iter()
        .filter(|(taking, _)| *taking)
        .map(|(_, h)| 1024 * crate::successor_stream::skipped(h.n, take).1)
        .sum()
}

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

/// The bytes hashed by each segment of `plan` over the evidence `e` ([`Budget`]'s measure); the last segment's
/// with the device's signature field, which the address takes there.
pub fn hashed(e: &[u8], plan: &Plan) -> Vec<u64> {
    measured(e, plan, false)
}

/// The bytes each segment of `plan` over the evidence `e` compresses: [`hashed`]'s, less the whole chunks of each
/// piece of a run that its streams skip (`guests/succ_seg.py`, ss_skip: they enter as chaining values) and, in a
/// payment's one proof, the device's signature's (`ss_end`, ns 1). [`Budget`] is measured in [`hashed`]'s bytes,
/// which a cut does not change; a cut inside a run adds the chunks at its two new ends to what is compressed.
pub fn compressed(e: &[u8], plan: &Plan) -> Vec<u64> {
    measured(e, plan, true)
}

fn measured(e: &[u8], plan: &Plan, skip: bool) -> Vec<u64> {
    let last = plan.segments.len() - 1;
    plan.segments
        .iter()
        .enumerate()
        .map(|(k, seg)| {
            let mut s = seg.from.clone();
            let mut sum = 0;
            for step in &seg.steps {
                let before = s.clone();
                let until = arm::is_piece(step.arm).then_some(before.p + step.take);
                if s.step(e, until).is_none() {
                    break;
                }
                let skipped = if skip && step.arm == arm::RUN { skipped_bytes(&before, step.take) } else { 0 };
                sum += weight(&before, &s, step) - skipped;
            }
            if k == last && !seg.from.policy_mode() {
                let skipped = if skip && seg.from.pay {
                    1024 * crate::successor_stream::skipped(s.addr.n + 4, SIG_BYTES).1
                } else {
                    0
                };
                sum + SIGNATURE_FIELD_BYTES - skipped
            } else {
                sum
            }
        })
        .collect()
}

/// THE PLANNER'S RULE: where the read of the evidence `e` is cut into segments, from its bytes alone.
///
/// 1. The evidence whose whole read hashes no more than `budget.single` bytes is one segment: no cut.
/// 2. Otherwise segments are filled from the evidence's first byte, the first to `budget.first` bytes hashed and
///    each one after it to `budget.middle`. A step is never split unless it is a run (the carried policy, the
///    operation's own signature field, the entropy, the encapsulated part), which is cut at the exact byte where
///    the segment's budget is reached: every byte of a run is hashed by the same digests, so that byte is a
///    division.
/// 3. Filling stops as soon as what is left, with the device's signature field, hashes no more than `budget.last`
///    bytes: that is the last segment. It always holds the whole signature field: no cut falls at or after the
///    field's key.
///
/// The same bytes give the same cuts. The result is what [`Plan::new`] takes. A budget's `last` is at least the
/// signature field and the commitment's field before it, so the last segment begins before the signature field.
pub fn planned_cuts(e: &[u8], budget: &Budget) -> Vec<u64> {
    assert!(budget.last >= SIGNATURE_FIELD_BYTES + 256, "a last segment holds the signature field");
    assert!(budget.single >= budget.last, "one proof with no child holds what a last segment does");
    assert!(budget.first >= 1024 && budget.middle >= 1024, "a segment holds a step");
    // What each step hashes, one step at a time, with no cut.
    let mut steps: Vec<(u64, Step, u64)> = Vec::new();
    let mut s = Image::start();
    loop {
        let before = s.clone();
        match s.step(e, None) {
            Some(step) => steps.push((before.p, step, weight(&before, &s, &step))),
            None => break,
        }
    }
    let total: u64 = steps.iter().map(|(_, _, w)| w).sum::<u64>() + SIGNATURE_FIELD_BYTES;
    if total <= budget.single {
        return Vec::new();
    }
    let mut cuts = Vec::new();
    // Bytes hashed from here to the evidence's end, the room left in the segment being filled, and what it holds.
    let (mut left, mut room, mut filled) = (total, budget.first, 0u64);
    // Where the last segment begins: at the step before which what is left is within its budget.
    let mut begin = s.p;
    for (from, step, w) in steps {
        if left <= budget.last {
            begin = from;
            break;
        }
        if !arm::is_piece(step.arm) {
            // A step that is not divided: into this segment if it has room for it, else the next.
            if w > room && filled != 0 {
                cuts.push(from);
                (room, filled) = (budget.middle, 0);
            }
            room = room.saturating_sub(w);
            left -= w;
            filled += w;
            continue;
        }
        // A run of `take` bytes, each hashed by `each` digests, filled into as many segments as it takes, and no
        // further than where what is left becomes the last segment's.
        assert!(step.take != 0 && w % step.take == 0, "every byte of a run is hashed by the same digests");
        let each = w / step.take;
        let (mut at, mut bytes) = (from, step.take);
        while bytes != 0 && left > budget.last {
            if room < each && filled != 0 {
                cuts.push(at);
                (room, filled) = (budget.middle, 0);
            }
            let fit = (room / each).max(1).min(bytes);
            let mut take = fit.min((left - budget.last).div_ceil(each));
            // A piece of a signer key that does not end it is whole 16-byte chunks (`ss_key`).
            if step.arm == arm::KEY && take < bytes {
                take = ((take / 16).max(1) * 16).min(bytes);
            }
            at += take;
            bytes -= take;
            room = room.saturating_sub(take * each);
            left -= take * each;
            filled += take * each;
        }
        if bytes != 0 {
            // The rest of the run is the last segment's.
            cuts.push(at);
            return cuts;
        }
    }
    // The segment being filled ends where the last begins.
    if filled != 0 {
        cuts.push(begin);
    }
    cuts
}

/// Research build: THE PLANNER'S RULE for an anchored policy `e` that must re-hash to `commit` (the policy mode,
/// whose bytes only the policy's digest takes and whose last segment checks no signature): segments filled from its
/// first byte, each to `budget.middle` (the first and the last too: every segment is a node of its own, and a facts
/// node takes the whole run), a step never split unless it is a run, cut at the exact byte where the budget is reached
/// (a signer key's piece that does not end it at a 16-byte chunk). A policy within `budget.single` is one segment (no
/// cut).
pub fn planned_policy_cuts(e: &[u8], commit: &D32, budget: &Budget) -> Vec<u64> {
    assert!(budget.first >= 1024 && budget.middle >= 1024, "a segment holds a step");
    let mut steps: Vec<(u64, Step, u64)> = Vec::new();
    let mut s = Image::policy_start(commit, e.len() as u64);
    loop {
        let before = s.clone();
        match s.step(e, None) {
            Some(step) => steps.push((before.p, step, weight(&before, &s, &step))),
            None => break,
        }
    }
    let total: u64 = steps.iter().map(|(_, _, w)| w).sum();
    if total <= budget.single {
        return Vec::new();
    }
    let mut cuts = Vec::new();
    // Every segment, the first too, to the middle budget: a policy's segments are mostly its parse (texts, keys),
    // whose cost per unit of weight is above BLAKE3's, on which the first budget was measured (a 197,923-byte policy
    // of texts cut to the first budget was 20,941,824 words in its first segment).
    let (mut room, mut filled) = (budget.middle, 0u64);
    for (from, step, w) in steps {
        if !arm::is_piece(step.arm) || step.take == 0 {
            if w > room && filled != 0 {
                cuts.push(from);
                (room, filled) = (budget.middle, 0);
            }
            room = room.saturating_sub(w);
            filled += w;
            continue;
        }
        assert!(w % step.take == 0, "every byte of a run is hashed by the same digests");
        let each = (w / step.take).max(1);
        let (mut at, mut bytes) = (from, step.take);
        while bytes != 0 {
            if room < each && filled != 0 {
                cuts.push(at);
                (room, filled) = (budget.middle, 0);
            }
            let mut take = (room / each).max(1).min(bytes);
            if step.arm == arm::KEY && take < bytes {
                take = ((take / 16).max(1) * 16).min(bytes);
            }
            at += take;
            bytes -= take;
            room = room.saturating_sub(take * each);
            filled += take * each;
        }
    }
    cuts
}

impl Plan {
    /// Research build: the planner's plan of the anchored policy `e` ([`planned_policy_cuts`] under [`BUDGET`]).
    pub fn planned_policy(e: &[u8], commit: &D32) -> Plan {
        Plan::policy(e, commit, &planned_policy_cuts(e, commit, &BUDGET))
    }

    /// The planner's plan of `e` ([`planned_cuts`] under [`BUDGET`]).
    pub fn planned(e: &[u8]) -> Plan {
        Plan::new(e, &planned_cuts(e, &BUDGET))
    }
}

/// Who signed the evidence, and which fact a last segment states of a transfer.
#[derive(Clone, Copy)]
pub struct Signer<'a> {
    /// The register's authority key.
    pub key: &'a [u8; PK_BYTES],
    /// The register's substrate signing digest of the evidence's commitment and operation digest.
    pub signed: &'a D32,
    /// A credit's fact (`facts::credit_successor`) rather than a debit's (`facts::successor`), which only a
    /// payment's one proof states (`ss_end`, ns 1).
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

/// The fact a last segment states of the evidence `e` when its run completes, `to` the state its steps end in
/// (the plan's last segment's): of a faucet claim `facts::faucet_successor`, of a transfer `facts::successor` (in a
/// payment's one proof, the only read that states it) or, for a credit, `facts::credit_successor`. Nothing is checked here: this is what the program would state, so that
/// a run of evidence the program refuses is still a run stating one definite fact, and the refusal the program's.
/// The address is of the evidence up to the end of its device's signature, 49,856 bytes after the field's key and
/// length where the steps end (zero bytes where the evidence is shorter), as the program reads it.
pub fn stated_fact(e: &[u8], to: &Image, signer: &Signer) -> D32 {
    if to.policy_mode() {
        // Research build: an anchored policy's fact names no address and no signer.
        return crate::facts::anchored_policy(&to.policy_commit, &to.to_genesis, &to.to_device, to.amount);
    }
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

impl Plan {
    /// The digests segment `k` starts from and ends at, as its statement holds them: the start state's constant
    /// for the first, a state's digest between two segments, and for the last the fact [`stated_fact`] gives.
    pub fn digests(&self, e: &[u8], k: usize, signer: &Signer) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 && seg.from.policy_mode() {
            policy_start_digest()
        } else if k == 0 {
            start_digest(crate::successor_stream::SLOTS)
        } else {
            seg.from.digest()
        };
        let to = if k + 1 == self.segments.len() {
            stated_fact(e, &seg.to, signer)
        } else {
            seg.to.digest()
        };
        (from, to)
    }

    /// The hints of segment `k` ([`segment_hints`]): the first is the plan's first, the last its last.
    pub fn hints(&self, e: &[u8], k: usize, signer: &Signer, w: &mut Streams) {
        segment_hints(e, &self.segments[k], k == 0, k + 1 == self.segments.len(), signer, w);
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
    for (taking, stream) in [(tip, &s.tip), (od, &s.od), (policy, &s.policy), (!s.policy_mode(), &s.addr)] {
        if taking {
            skip_hints(stream, &run, w);
        }
    }
}

/// A segment's statement cells (`ss_statement`): 7, 0, the digest it starts from, the digest it ends at or, the
/// last, the fact, first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(7, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}

/// The hints of one segment of the evidence `e`, as `ss_segment` pops them. A first segment is given no state; a
/// last one is given the signer and the SPX256f check's streams for the 49,856 bytes after the signature field's
/// key and length where the segment's steps end.
pub fn segment_hints(e: &[u8], seg: &Segment, first: bool, last: bool, signer: &Signer, w: &mut Streams) {
    let one = |v: F128| vec![v];
    // M's cells from the cell before the segment's first byte's (a range's first cell may begin before it) to past
    // the last byte a step or the signature field's head reads, in sixteens.
    let mut m = TAG_SUCCESSOR_EVIDENCE.to_vec();
    m.push(0);
    m.extend_from_slice(e);
    let c0 = (M_OFF + seg.from.p) / 16 - 1;
    let c1 = (M_OFF + seg.to.p + 64) / 16 + 2;
    let nch = (c1 - c0).div_ceil(16);
    let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
    let lo = (16 * c0) as usize;
    if lo < m.len() {
        let hi = m.len().min(lo + 16 * src.len());
        for (c, v) in byte_cells(&m[lo..hi]).into_iter().enumerate() {
            src[c] = v;
        }
    }
    w.push("ss_first", one(bit(first)));
    w.push("ss_last", one(bit(last)));
    w.push("ss_c0", one(gp(c0)));
    w.push("ss_nch", one(gp(nch)));
    w.push("ss_steps", one(gp(seg.steps.len() as u64)));
    if first {
        // Research build: which read the first segment begins, and of an anchored policy what it must re-hash to
        // and where it ends.
        w.push("ss_pmode", one(bit(seg.from.policy_mode())));
        if seg.from.policy_mode() {
            w.push("ss_pcommit", cells(&seg.from.policy_commit).to_vec());
            w.push("ss_pend", one(gp(M_OFF + seg.from.parse.end)));
        }
    }
    for sixteen in src.chunks(16) {
        w.push("ss_src", sixteen.to_vec());
    }
    if !first {
        let [sa, s1, s2, s3] = seg.from.streams();
        w.push("ss_s0", seg.from.cells());
        w.push("ss_sa", sa);
        w.push("ss_s1", s1);
        w.push("ss_s2", s2);
        w.push("ss_s3", s3);
    }
    let mut img = seg.from.clone();
    for step in &seg.steps {
        w.push("ss_op", one(gp(step.arm)));
        if arm::is_piece(step.arm) {
            w.push("ss_take", one(gp(step.take)));
        }
        if step.arm == arm::RUN {
            piece_hints(e, &img, step.take, w);
        }
        // Research build: a SoFi escrow's comparisons (`ss_lt`, `ss_mask`, `ss_ne`), from the state before the step.
        sofi_hints(e, &img, step.arm, w);
        let until = if arm::is_piece(step.arm) { Some(img.p + step.take) } else { None };
        img.step(e, until);
    }
    if last && !seg.from.policy_mode() {
        let mut signer_cells = byte_cells(signer.key);
        signer_cells.extend(cells(signer.signed));
        w.push("ss_signer", signer_cells);
        w.push("ss_credit", one(bit(signer.credit)));
        let sig = span(e, seg.to.p + 4, SIG_BYTES);
        if seg.from.pay {
            // A payment's one proof (`ss_end`, ns 1): the signature is hinted and the address skips its whole
            // chunks, from its state after the bytes before the signature.
            let mut addr = seg.to.addr.clone();
            addr.absorb(&span(e, seg.to.p, 4));
            skip_hints(&addr, &sig, w);
        }
        for (name, entries) in crate::spx::hints(signer.key, signer.signed, &sig).0 {
            if matches!(name.as_str(), "sx_r" | "sx_fors_sk" | "sx_kids" | "sx_wots") {
                for entry in entries {
                    w.push(&name, entry);
                }
            }
        }
    }
}
