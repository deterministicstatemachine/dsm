//! The bundle segment program (`guests/bundle_seg.py`, research build): its constants, the cells of a stream state
//! as the program holds them, and programs built from its functions with a main of a test's own.

use crate::bundle_stream::{
    self as bst, CanonicalArm, Frame, Msg, Op, RunKind, Sig, State, Stream, cv_bytes, SLOTS,
};
use crate::program::{cell, cells, gp, literal, Witness};
use crate::reference::D32;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/bundle_seg.py");

/// A stream state's cells.
pub const STREAM_CELLS: usize = 39;

const MAIN: &str = "# ================================================================== main\n";
/// Where the file's functions begin: its constants are what is above.
const FUNCTIONS: &str = "# ======================================================================== bundle segments: functions";

/// The decode's state cells (the control cells, six frames, what has been read).
pub const STATE_CELLS: usize = 86;
/// The end arms' messages, by code: the request, receipt, countersign, step writes, a write, an account witness, a
/// receive witness, a path.
pub const END_MSGS: [u32; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

fn list<T: ToString>(v: impl IntoIterator<Item = T>) -> String {
    let v: Vec<String> = v.into_iter().map(|x| x.to_string()).collect();
    format!("[{}]", v.join(", "))
}

fn cell_list(v: &[F128]) -> String {
    list(v.iter().map(|c| literal(*c)))
}

/// An EK step address's stream after its tag, its zero byte and the key's key and length (0a 40).
fn ek_start() -> Stream {
    let mut s = Stream::tagged(bst::TAG_EK_CERT_STEP);
    s.absorb(&[0x0a, 0x40]);
    s
}

/// The arm numbers: the canonical fields', then the ends', the runs', the request's.
pub struct Arms {
    pub canonical: Vec<CanonicalArm>,
}

impl Arms {
    pub fn new() -> Self {
        Arms { canonical: bst::canonical_arms() }
    }
    pub fn end(&self) -> u32 {
        self.canonical.len() as u32
    }
    pub fn run(&self) -> u32 {
        self.end() + 8
    }
    pub fn req(&self) -> u32 {
        self.end() + 15
    }
    pub fn count(&self) -> u32 {
        self.end() + 33
    }
    pub fn field(&self, msg: Msg, number: u32) -> Option<u32> {
        self.canonical.iter().position(|a| a.msg == msg && a.number == number).map(|i| i as u32)
    }
}

impl Default for Arms {
    fn default() -> Self {
        Self::new()
    }
}

/// A canonical field's key bytes.
fn key_bytes(a: &CanonicalArm) -> (u64, u64, u64) {
    let key = u64::from(a.number) << 3 | u64::from(a.wire);
    if key < 128 { (1, key, 0) } else { (2, key & 127, key >> 7) }
}

pub fn placeholders() -> BTreeMap<String, String> {
    let iv: Vec<u8> = verifier::blake3::IV.iter().flat_map(|w| w.to_le_bytes()).collect();
    let arms = Arms::new();
    let cf = &arms.canonical;
    let col = |f: &dyn Fn(&CanonicalArm) -> u64| list(cf.iter().map(f));
    let defaults = crate::acceptance::device_defaults();
    let def: Vec<F128> = defaults[..256].iter().flat_map(|d| cells(d)).collect();
    let fact = cells(&crate::reference::h(crate::credit_facts::TAG_ACCEPTANCE_FACT, &[]));
    let mut bytes = vec![F128::new(0, 0); 7];
    let pad = |b: &[u8]| {
        let mut c = [0u8; 16];
        c[..b.len()].copy_from_slice(b);
        cell(&c)
    };
    bytes[1] = pad(&[0x1a, 0x20]);
    bytes[3] = pad(&[0x22, 0x20]);
    bytes[5] = pad(&[0x12, 0xc0, 0x85, 0x03]);
    let end_msgs: Vec<Msg> = END_MSGS.iter().map(|&c| bst::MSGS[c as usize]).collect();
    [
        ("B3_IV0_PLACEHOLDER", literal(cell(&iv[..16]))),
        ("B3_IV1_PLACEHOLDER", literal(cell(&iv[16..]))),
        ("BS_NCF_PLACEHOLDER", cf.len().to_string()),
        ("BS_A_END_PLACEHOLDER", arms.end().to_string()),
        ("BS_A_RUN_PLACEHOLDER", arms.run().to_string()),
        ("BS_A_REQ_PLACEHOLDER", arms.req().to_string()),
        ("BS_NARMS_PLACEHOLDER", arms.count().to_string()),
        ("CF_MSG_PLACEHOLDER", col(&|a| u64::from(bst::msg_code(a.msg)))),
        ("CF_LVL_PLACEHOLDER", col(&|a| u64::from(bst::msg_level(a.msg)))),
        ("CF_ORD_PLACEHOLDER", col(&|a| u64::from(a.ordered))),
        ("CF_KIND_PLACEHOLDER", col(&|a| u64::from(a.kind))),
        ("CF_P1_PLACEHOLDER", col(&|a| a.p1)),
        ("CF_P2_PLACEHOLDER", col(&|a| a.p2)),
        ("CF_P3_PLACEHOLDER", col(&|a| a.p3)),
        ("CF_REQ_PLACEHOLDER", col(&|a| u64::from(a.required))),
        ("CF_REP_PLACEHOLDER", col(&|a| u64::from(a.repeated))),
        ("CF_COM_PLACEHOLDER", col(&|a| u64::from(a.commit))),
        ("CF_KN_PLACEHOLDER", col(&|a| key_bytes(a).0)),
        ("CF_K0_PLACEHOLDER", col(&|a| key_bytes(a).1)),
        ("CF_K1_PLACEHOLDER", col(&|a| key_bytes(a).2)),
        ("END_MSG_PLACEHOLDER", list(END_MSGS)),
        ("END_LVL_PLACEHOLDER", list(end_msgs.iter().map(|m| bst::msg_level(*m)))),
        ("END_NREQ_PLACEHOLDER", list(end_msgs.iter().map(|m| bst::required_count(*m)))),
        ("BS_OP0_PLACEHOLDER", cell_list(&stream_cells(&Stream::default()))),
        ("BS_OPT0_PLACEHOLDER", cell_list(&stream_cells(&Stream::tagged(crate::econ::TAG_OPERATION_DIGEST)))),
        ("BS_EK0_PLACEHOLDER", cell_list(&stream_cells(&ek_start()))),
        ("BS_BYTES_PLACEHOLDER", cell_list(&bytes)),
        ("BS_DEF_PLACEHOLDER", cell_list(&def)),
        ("BS_FACT0_PLACEHOLDER", literal(fact[0])),
        ("BS_FACT1_PLACEHOLDER", literal(fact[1])),
        ("BS_ADDR0_PLACEHOLDER", cell_list(&stream_cells(&Stream::tagged(crate::acceptance::TAG_PEER_TRANSFER_ACCEPTANCE)))),
        ("BS_COM0_PLACEHOLDER", cell_list(&stream_cells(&Stream::tagged(crate::acceptance::TAG_RECEIPT_COMMIT)))),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

/// The source of the file's functions, the SPX256f check's (which verifies each signature in place), and `main`,
/// with the placeholders it is parsed with.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let at = SOURCE.find(MAIN).expect("the main marker") + MAIN.len();
    let sx_functions = "# ======================================================================== spx256f: functions";
    let sx_main = "# ======================================================================== spx256f: main";
    let (sx_consts, sx_rest) = crate::spx::SOURCE.split_once(sx_functions).expect("the SPX256f program's functions");
    let (sx_defs, _) = sx_rest.split_once(sx_main).expect("the SPX256f program's main");
    let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 ="];
    let sx_consts: String =
        sx_consts.lines().filter(|l| !shared.iter().any(|x| l.starts_with(x))).map(|l| format!("{l}\n")).collect();
    let (consts, defs) = SOURCE[..at].split_at(SOURCE.find(FUNCTIONS).expect("the functions"));
    // Main's first cells hold the window tables (TAB), filled before anything reads them.
    let main = main.replacen(
        "def main():\n",
        "def main():\n    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB\n    sx_tab_fill0(tabs)\n    sx_tab_fill123(tabs)\n",
        1,
    );
    assert!(main.contains("tabs = StackBuf"), "a main to put the window tables in");
    let source = format!("{consts}\n{sx_consts}\n{sx_functions}{sx_defs}\n{defs}\n{main}");
    let mut map = placeholders();
    map.extend(crate::spx::placeholders());
    (source, map)
}

/// The program of [`source_with`].
pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the bundle segment program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// A stream's state as the program holds it: the waiting block, g^r, g^b, the chaining value, g^n, n's bits, the
/// slots.
pub fn stream_cells(s: &Stream) -> Vec<F128> {
    let mut out = Vec::with_capacity(STREAM_CELLS);
    out.extend(s.buf.chunks(16).map(cell));
    out.push(gp(s.buffered() as u64));
    out.push(gp(u64::from(s.blocks)));
    out.extend(cells(&cv_bytes(&s.cv)));
    out.push(gp(s.chunks));
    out.extend((0..SLOTS).map(|l| F128::new(s.chunks >> l & 1, 0)));
    for slot in &s.slots {
        out.extend(cells(&cv_bytes(slot)));
    }
    debug_assert_eq!(out.len(), STREAM_CELLS);
    out
}

/// Bytes as cells, the last one zero-padded.
pub fn byte_cells(b: &[u8]) -> Vec<F128> {
    b.chunks(16)
        .map(|c| {
            let mut p = [0u8; 16];
            p[..c.len()].copy_from_slice(c);
            cell(&p)
        })
        .collect()
}

/// Hint streams by name, in the order they are popped.
#[derive(Default)]
pub struct Streams(BTreeMap<String, Vec<Vec<F128>>>);

impl Streams {
    pub fn push(&mut self, name: &str, entry: Vec<F128>) {
        self.0.entry(name.to_string()).or_default().push(entry);
    }

    pub fn witness(self) -> Witness {
        self.0.into_iter().collect()
    }

    /// Each stream's entries, by name.
    pub fn into_entries(self) -> BTreeMap<String, Vec<Vec<F128>>> {
        self.0
    }
}

/// The program's coordinates: bundle byte j is byte 32 + j of M (the address's tag and its zero byte first).
pub const M_OFF: u64 = 32;

fn zeros(n: usize) -> Vec<F128> {
    vec![F128::new(0, 0); n]
}

/// The canonical frames, each at its message's level (the request's groups are not frames of their own here).
fn canonical_frames(s: &State) -> Vec<&Frame> {
    s.frames.iter().filter(|f| !(f.msg == Msg::Request && f.level > 0)).collect()
}

/// The request groups' chain at the top group: its number and the chain below it (none open: 0 and zeros).
pub fn group_chain(frames: &[Frame]) -> (u64, D32) {
    let mut gn = 0u64;
    let mut gh = [0u8; 32];
    for f in frames.iter().filter(|f| f.msg == Msg::Request && f.level > 0) {
        let mut block = [0u8; 64];
        block[..32].copy_from_slice(&gh);
        block[32..40].copy_from_slice(&gn.to_le_bytes());
        gh = *blake3::hash(&block).as_bytes();
        gn = u64::from(f.group);
    }
    (gn, gh)
}

/// Whether the receipt's commitment is taking the receipt's bytes: the receipt open, and its last field one it
/// takes (or its step writes open).
fn committing(s: &State) -> bool {
    let arms = bst::canonical_arms();
    s.frames.iter().any(|f| {
        f.msg == Msg::Receipt
            && arms.iter().any(|a| a.msg == Msg::Receipt && a.ordered == f.last && a.commit == 1)
    })
}

/// The decode's state as the program holds it between segments: its cells (the stream pointers zero) and its two
/// streams (the commitment's, and a run's, zero when none).
pub fn state_cells(s: &State) -> (Vec<F128>, [Vec<F128>; 2]) {
    let one = gp(0);
    let mut c = zeros(STATE_CELLS);
    let p = gp(M_OFF + s.p);
    let con = committing(s);
    let top = s.frames.last().expect("a frame");
    let (gn, gh) = group_chain(&s.frames);
    let g = &s.got;
    let have = [
        g.request_sig.is_some(),
        g.operation.is_some(),
        g.cert_a.is_some(),
        g.sig_a,
        g.pk_a_read,
        g.cert_b.is_some(),
        g.sig_b,
        g.pk_b_read,
        g.countersign_c,
    ]
    .iter()
    .filter(|x| **x)
    .count();
    c[0] = p;
    c[1] = gp(s.run);
    c[2] = gp(u64::from(bst::run_code(s.kind)));
    c[3] = F128::new(u64::from(con), 0);
    c[4] = if con { p } else { one };
    c[5] = gp(u64::from(bst::msg_level(top.msg)));
    c[6] = if top.msg == Msg::Request { gp(u64::from(top.level)) } else { one };
    c[7] = F128::new(gn, 0);
    let ghc = cells(&gh);
    c[8] = ghc[0];
    c[9] = ghc[1];
    c[13] = gp(have as u64);
    for f in canonical_frames(s) {
        let b = 14 + 6 * bst::msg_level(f.msg) as usize;
        c[b] = gp(M_OFF + f.end);
        c[b + 1] = gp(u64::from(f.last));
        c[b + 2] = gp(u64::from((f.seen & bst::required_bits(f.msg)).count_ones()));
        c[b + 3] = F128::new(u64::from(bst::msg_code(f.msg)), 0);
        if let Some(h) = f.heights {
            let hc = cells(&h);
            c[b + 4] = hc[0];
            c[b + 5] = hc[1];
        }
    }
    // Where the request's kept signature and operation begin (positions, zero until taken).
    if let Some(x) = g.request_sig {
        c[50] = gp(M_OFF + x);
    }
    if let Some(x) = g.operation_at {
        c[51] = gp(M_OFF + x);
    }
    let mut put = |at: usize, v: Option<D32>| {
        if let Some(v) = v {
            let vc = cells(&v);
            c[50 + at] = vc[0];
            c[50 + at + 1] = vc[1];
        }
    };
    put(2, g.operation);
    put(6, g.devid_a);
    put(8, g.devid_b);
    put(10, g.parent_tip);
    put(12, g.child_tip);
    put(14, g.commitment);
    put(18, g.cert_a);
    put(24, g.cert_b);
    put(28, g.b_parent);
    put(30, g.b_child);
    c[82] = F128::new(u64::from(g.a_prior_read), 0);
    c[83] = F128::new(u64::from(g.b_prior_read), 0);
    c[84] = F128::new(u64::from(g.taken5), 0);
    c[85] = F128::new(u64::from(g.taken11), 0);
    let stream = |x: &Option<Stream>| match x {
        Some(st) => stream_cells(st),
        None => zeros(STREAM_CELLS),
    };
    (c, [stream_cells(&s.commit), stream(&s.second)])
}

/// The values given ahead, as the program takes them: A's key, B's key, A's prior flag and prior, B's; then the
/// payer's AK, each side's EK predecessor, and the four messages (cert A's, SIG a's, cert B's, sig b's).
pub fn ahead_cells(a: &bst::Ahead) -> Vec<F128> {
    let mut out: Vec<F128> = a.pk_a.chunks(16).map(cell).collect();
    out.extend(a.pk_b.chunks(16).map(cell));
    for prior in [a.a_prior, a.b_prior] {
        out.push(F128::new(u64::from(prior.is_some()), 0));
        match prior {
            Some(p) => out.extend(cells(&p)),
            None => out.extend(zeros(2)),
        }
    }
    for k in [&a.signers.sender_ak, &a.signers.prev_a, &a.signers.prev_b] {
        out.extend(k.chunks(16).map(cell));
    }
    for m in &a.messages {
        out.extend(cells(m));
    }
    out
}

/// A signature's check, as the program pops its streams.
fn spx_streams(w: &mut Streams, (hints, _): (Witness, [F128; 2])) {
    for (name, entries) in hints {
        if matches!(name.as_str(), "sx_r" | "sx_fors_sk" | "sx_kids" | "sx_wots") {
            for e in entries {
                w.push(&name, e);
            }
        }
    }
}

/// A varint's byte count at q (at most ten counted).
fn varint_len(b: &[u8], q: u64) -> u64 {
    let mut n = 0u64;
    while n < 10 {
        let at = (q + n) as usize;
        if at >= b.len() {
            return n + 1;
        }
        n += 1;
        if b[at] < 0x80 {
            return n;
        }
    }
    n
}

/// The hints of one step, from the state before it and what it did.
pub fn step_hints(arms: &Arms, b: &[u8], s: &State, op: Op, w: &mut Streams) {
    let defaults = crate::acceptance::device_defaults();
    match op {
        Op::Run { take, .. } => {
            w.push("bs_op", vec![gp(u64::from(arms.run() + bst::run_code(s.kind)))]);
            w.push("bs_take", vec![gp(take)]);
            // A signature checked in this piece's bytes; SIG A at the later of its signature and operation.
            let a = &s.ahead;
            let piece = &b[s.p as usize..(s.p + take) as usize];
            let at = |p: u64, n: u64| &b[p as usize..(p + n) as usize];
            let (sig, op) = (bst::SIG_BYTES, bst::OPERATION_BYTES);
            match s.kind {
                RunKind::Sig(Sig::CertA) => spx_streams(w, crate::spx::hints(&a.signers.prev_a, &a.messages[0], piece)),
                RunKind::Sig(Sig::SigA) => spx_streams(w, crate::spx::hints(&a.pk_a, &a.messages[1], piece)),
                RunKind::Sig(Sig::CertB) => spx_streams(w, crate::spx::hints(&a.signers.prev_b, &a.messages[2], piece)),
                RunKind::Sig(Sig::SigB) => spx_streams(w, crate::spx::hints(&a.pk_b, &a.messages[3], piece)),
                RunKind::RequestSig => {
                    if let Some(o) = s.got.operation_at {
                        spx_streams(w, crate::spx::message_hints(&a.signers.sender_ak, at(o, op), piece));
                    }
                }
                RunKind::Op => {
                    if let Some(g) = s.got.request_sig {
                        spx_streams(w, crate::spx::message_hints(&a.signers.sender_ak, piece, at(g, sig)));
                    }
                }
                RunKind::Plain => {}
            }
        }
        Op::End(msg) => {
            let e = END_MSGS.iter().position(|&c| c == bst::msg_code(msg)).expect("an end arm") as u32;
            w.push("bs_op", vec![gp(u64::from(arms.end() + e))]);
        }
        Op::Field(msg, number) => {
            let k = arms.field(msg, number).expect("a canonical arm");
            let a = &arms.canonical[k as usize];
            w.push("bs_op", vec![gp(u64::from(k))]);
            let kn = key_bytes(a).0;
            let n = varint_len(b, s.p + kn);
            w.push("bs_n", vec![gp(n - 1)]);
            if a.kind == 9 {
                let top = s.frames.last().expect("a frame");
                let hs = match top.heights {
                    Some(h) => h,
                    None => [0u8; 32],
                };
                let v = (s.p + kn + n) as usize;
                let mut j = 0usize;
                for x in 0..256usize {
                    if hs[x / 8] >> (7 - x % 8) & 1 == 1 {
                        let at = v + 32 * j;
                        let differs = b.get(at..at + 16).is_some_and(|sib| sib != &defaults[x][..16]);
                        w.push("bs_sx", vec![gp(x as u64), F128::new(u64::from(differs), 0)]);
                        j += 1;
                    }
                }
            }
        }
        Op::Request { number, wire, last, inner } => {
            let r = if inner {
                match wire {
                    4 => 12,
                    0 => 13,
                    1 => 14,
                    2 => 15,
                    5 => 16,
                    _ => 17,
                }
            } else {
                match (number, wire) {
                    (5, _) => u32::from(last),
                    (11, _) => 2 + u32::from(last),
                    (15, _) => 4,
                    (13, _) => 5,
                    (14, _) => 6,
                    (_, 0) => 7,
                    (_, 1) => 8,
                    (_, 2) => 9,
                    (_, 5) => 10,
                    _ => 11,
                }
            };
            w.push("bs_op", vec![gp(u64::from(arms.req() + r))]);
            let n1 = varint_len(b, s.p);
            w.push("bs_n", vec![gp(n1 - 1)]);
            if matches!(r, 0..=7 | 9 | 13 | 15) {
                w.push("bs_n", vec![gp(varint_len(b, s.p + n1) - 1)]);
            }
            if r == 12 {
                let below = &s.frames[..s.frames.len() - 1];
                let (gn, gh) = group_chain(below);
                let ghc = cells(&gh);
                w.push("bs_gpop", vec![F128::new(gn, 0), ghc[0], ghc[1]]);
            }
        }
    }
}

/// Hints for any arm at the state s (tests: what a prover could offer at a step the reference refuses): the key's
/// and length's byte counts as the bytes give them, a run taken whole, the siblings the frame's height set names,
/// the group chain below.
pub fn arm_hints(arms: &Arms, b: &[u8], s: &State, arm: u32, w: &mut Streams) {
    let defaults = crate::acceptance::device_defaults();
    w.push("bs_op", vec![gp(u64::from(arm))]);
    if arm < arms.end() {
        let a = &arms.canonical[arm as usize];
        let kn = key_bytes(a).0;
        let n = varint_len(b, s.p + kn);
        w.push("bs_n", vec![gp(n - 1)]);
        if a.kind == 9 {
            if let Some(hs) = s.frames.last().and_then(|f| f.heights) {
                let v = (s.p + kn + n) as usize;
                let mut j = 0usize;
                for x in 0..256usize {
                    if hs[x / 8] >> (7 - x % 8) & 1 == 1 {
                        let at = v + 32 * j;
                        let differs = b.get(at..at + 16).is_some_and(|sib| sib != &defaults[x][..16]);
                        w.push("bs_sx", vec![gp(x as u64), F128::new(u64::from(differs), 0)]);
                        j += 1;
                    }
                }
            }
        }
    } else if arm >= arms.run() && arm < arms.req() {
        w.push("bs_take", vec![gp(s.run)]);
        let a = &s.ahead;
        let piece = &b[s.p as usize..(s.p + s.run).min(b.len() as u64) as usize];
        let code = arm - arms.run();
        if piece.len() == crate::spx::SIG_BYTES && (2..=5).contains(&code) {
            let (k, m) = match code {
                3 => (&a.signers.prev_a, &a.messages[0]),
                2 => (&a.pk_a, &a.messages[1]),
                5 => (&a.signers.prev_b, &a.messages[2]),
                _ => (&a.pk_b, &a.messages[3]),
            };
            spx_streams(w, crate::spx::hints(k, m, piece));
        }
    } else if arm >= arms.req() {
        let n1 = varint_len(b, s.p);
        w.push("bs_n", vec![gp(n1 - 1)]);
        w.push("bs_n", vec![gp(varint_len(b, s.p + n1) - 1)]);
        if s.frames.len() > 1 {
            let (gn, gh) = group_chain(&s.frames[..s.frames.len() - 1]);
            let ghc = cells(&gh);
            w.push("bs_gpop", vec![F128::new(gn, 0), ghc[0], ghc[1]]);
        }
    }
}

fn cell_bytes(c: F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The state's digest as a segment states it: BLAKE3 of the state's cells (its stream pointers zero), its two
/// streams, the address's stream and the values given ahead, 237 cells.
pub fn state_digest(s: &State) -> D32 {
    let (mut c, streams) = state_cells(s);
    for i in [10, 11, 12] {
        c[i] = F128::new(0, 0);
    }
    for st in streams {
        c.extend(st);
    }
    c.extend(stream_cells(&s.addr));
    c.extend(ahead_cells(&s.ahead));
    debug_assert_eq!(c.len(), 237);
    let bytes: Vec<u8> = c.into_iter().flat_map(cell_bytes).collect();
    *blake3::hash(&bytes).as_bytes()
}

/// One segment's hints: the decode's steps `steps` from the state `from` (the bundle's start when `first`), over M's
/// bytes up to `x1` (a bundle offset), `last` when it ends the bundle.
pub fn segment_hints(b: &[u8], from: &State, steps: &[(State, Op)], x1: u64, first: bool, last: bool, w: &mut Streams) {
    let arms = Arms::new();
    let one = |x: bool| F128::new(u64::from(x), 0);
    let (p0, p1) = (M_OFF + from.p, M_OFF + x1);
    // From the cell before the first byte's: realigning a range reads the cell before it.
    let c0 = p0 / 16 - 1;
    let mut m = vec![0u8; M_OFF as usize];
    m.extend_from_slice(b);
    let hi = (p1.div_ceil(16) + 8).min(m.len().div_ceil(16) as u64 + 8);
    let mut cs = byte_cells(&m);
    cs.resize(hi as usize, F128::new(0, 0));
    let mut cs = cs[c0 as usize..].to_vec();
    let nch = cs.len().div_ceil(16);
    cs.resize(nch * 16, F128::new(0, 0));
    w.push("bs_ahead", ahead_cells(&from.ahead));
    w.push("bs_first", vec![one(first)]);
    w.push("bs_last", vec![one(last)]);
    w.push("bs_x1", vec![gp(p1)]);
    w.push("bs_c0", vec![gp(c0)]);
    w.push("bs_nch", vec![gp(nch as u64)]);
    w.push("bs_steps", vec![gp(steps.len() as u64)]);
    for ch in cs.chunks(16) {
        w.push("bs_src", ch.to_vec());
    }
    if first {
        w.push("bs_len", vec![gp(b.len() as u64)]);
    } else {
        let (c, streams) = state_cells(from);
        w.push("bs_s0", c);
        for (name, st) in ["bs_c0s", "bs_c2s"].iter().zip(streams) {
            w.push(name, st);
        }
        w.push("bs_ads", stream_cells(&from.addr));
    }
    for (s, op) in steps {
        step_hints(&arms, b, s, *op, w);
    }
}

/// The program's constants and functions for another program to take in: its constants without the ones every
/// program shares (the BLAKE3 IV, `Y_TOWER`, `TWO_32`), and its functions up to its `main`.
pub fn parts() -> (String, String) {
    let at = SOURCE.find(FUNCTIONS).expect("the functions");
    let (consts, rest) = SOURCE.split_at(at);
    let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 ="];
    let consts: String = consts.lines().filter(|l| !shared.iter().any(|x| l.starts_with(x))).map(|l| format!("{l}\n")).collect();
    let main = rest.find(MAIN).expect("the main marker");
    (consts, rest[..main].to_string())
}

/// The program's placeholders without the BLAKE3 IV's (another program's).
pub fn own_placeholders() -> BTreeMap<String, String> {
    placeholders().into_iter().filter(|(k, _)| !k.starts_with("B3_IV")).collect()
}

/// A segment: the state it starts from, its steps, and where it ends (a bundle offset).
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: State,
    pub steps: Vec<(State, Op)>,
    pub x1: u64,
}

/// A bundle's segments and its acceptance fact.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
    pub fact: crate::credit_facts::AcceptanceFact,
}

impl Plan {
    /// The bundle cut near the bundle offsets `cuts` (a plain run is cut exactly there; a field, a signature, a
    /// certificate or the operation at the first boundary after where a segment may end), its signatures by
    /// `signers`; `None` when the reference refuses the bundle.
    pub fn new(b: &[u8], signers: &crate::credit_facts::Signers, cuts: &[u64]) -> Option<Plan> {
        let next_cut = |p: u64| cuts.iter().copied().find(|&c| c > p);
        let (trace, last, fact) = crate::bundle_stream::trace_until(b, signers, &|p| next_cut(p).map(|c| c - p));
        let fact = fact.ok()?;
        let mut segments: Vec<Segment> = Vec::new();
        let mut cur: Option<Segment> = None;
        for (s, op) in trace {
            let start_new = match &cur {
                None => true,
                Some(seg) => s.cuttable() && cuts.iter().any(|&c| c > seg.from.p && c <= s.p),
            };
            if start_new {
                if let Some(mut seg) = cur.take() {
                    seg.x1 = s.p;
                    segments.push(seg);
                }
                cur = Some(Segment { from: s.clone(), steps: Vec::new(), x1: 0 });
            }
            if let Some(seg) = cur.as_mut() {
                seg.steps.push((s, op));
            }
        }
        let mut seg = cur?;
        seg.x1 = last.p;
        segments.push(seg);
        Some(Plan { segments, fact })
    }

    /// Segment `k`'s statement: the digest it starts from, the digest it ends at or (the last) the acceptance fact.
    pub fn digests(&self, k: usize) -> (D32, D32) {
        let din = state_digest(&self.segments[k].from);
        let dout = match self.segments.get(k + 1) {
            Some(next) => state_digest(&next.from),
            None => self.fact.digest(),
        };
        (din, dout)
    }

    /// Segment `k`'s hints.
    pub fn hints(&self, b: &[u8], k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        segment_hints(b, &seg.from, &seg.steps, seg.x1, k == 0, k + 1 == self.segments.len(), w);
    }
}

/// The key-sync node's source (`guests/ek_sync.py`), which the second program takes in after this one.
pub const EK_SYNC_SOURCE: &str = include_str!("../../../guests/ek_sync.py");

/// The key-sync node's constants and functions.
pub fn ek_sync_parts() -> (String, String) {
    let at = EK_SYNC_SOURCE.find("\ndef ").expect("the functions");
    let (consts, defs) = EK_SYNC_SOURCE.split_at(at);
    (consts.to_string(), defs.to_string())
}

/// The key-sync node's placeholders: the streams after the relationship's and the certificate message's tags.
pub fn ek_sync_placeholders() -> BTreeMap<String, String> {
    [
        ("EKS_SMT0_PLACEHOLDER", cell_list(&stream_cells(&Stream::tagged(crate::ek::TAG_SMT_KEY)))),
        ("EKS_CERT0_PLACEHOLDER", cell_list(&stream_cells(&Stream::tagged(crate::ek::TAG_EK_CERT)))),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}
