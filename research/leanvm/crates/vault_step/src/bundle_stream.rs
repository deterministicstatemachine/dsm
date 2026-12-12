//! The acceptance bundle decoded as a stream (research build): Core's decode of `PeerTransferAcceptanceEvidenceV1`
//! (`verify_peer_transfer_acceptance`'s, as [`crate::acceptance::acceptance`] restates it) taken one field at a
//! time from a state that can be cut between any two fields, so the decode spans several proofs, each continuing from
//! the state the previous one ended in.
//!
//! What the state holds: the position; the BLAKE3 state of the bundle's address `H(DSM/peer-transfer-acceptance/v1 ‖
//! bytes)` and of the receipt's commitment `H(DSM/receipt-commit ‖ committed fields)`; the frames of the messages the
//! position is inside; what has been read so far; and the values needed before the bundle states them, given at the
//! start: each side's key (read after its certificate) and prior (read last), required equal when read, and the key
//! and message each signature verifies under, which the acceptance fact names for the credit step to check.
//!
//! Each signature is verified where its bytes are: its run is taken in one piece, so its bytes lie in the one segment
//! whose address stream hashes them, and verified there under the key and over the message given ahead. SIG A, over
//! the whole operation, is verified at the later of the request's kept signature and operation; a segment never ends
//! between the two, so both lie in it.
//!
//! Decoding is Core's: the bundle, the receipt, the countersign and the step writes canonically (fields ascending,
//! minimal varints, the known fields only, each length as Core bounds it), the transfer request as prost decodes it
//! (any order, a field's last occurrence its value, unknown fields skipped, groups to prost's depth). The credit
//! refuses more than the decode alone: a request without its signature and operation, signatures and certificates of
//! another length than SPX256f's and an operation of another length than the payer's; Core's acceptance check refuses
//! each of these (the operation must equal the 213-byte validated debit, each signature must verify).

use crate::credit_facts::{AcceptanceFact, Signers};
use crate::econ::TAG_OPERATION_DIGEST;
use crate::econ::Refused;
use crate::reference::D32;
use crate::spx::{self, PK_BYTES};

type Checked<T> = Result<T, Refused>;

fn require(holds: bool, what: &'static str) -> Checked<()> {
    if holds { Ok(()) } else { Err(Refused(what)) }
}

// ── BLAKE3, with its state explicit ─────────────────────────────────────────────────────────────────────────────

pub const IV: [u32; 8] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
pub const CHUNK_START: u32 = 1;
pub const CHUNK_END: u32 = 2;
pub const PARENT: u32 = 4;
pub const ROOT: u32 = 8;
const PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[allow(clippy::many_single_char_names)]
fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

/// The compression function: the first eight words of its output are the next chaining value.
pub fn compress(cv: &[u32; 8], block: &[u8; 64], counter: u64, len: u32, flags: u32) -> [u32; 8] {
    let mut m = [0u32; 16];
    for (i, w) in block.chunks(4).enumerate() {
        m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
    }
    let mut s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], IV[0], IV[1], IV[2], IV[3], counter as u32,
        (counter >> 32) as u32, len, flags,
    ];
    for r in 0..7 {
        g(&mut s, 0, 4, 8, 12, m[0], m[1]);
        g(&mut s, 1, 5, 9, 13, m[2], m[3]);
        g(&mut s, 2, 6, 10, 14, m[4], m[5]);
        g(&mut s, 3, 7, 11, 15, m[6], m[7]);
        g(&mut s, 0, 5, 10, 15, m[8], m[9]);
        g(&mut s, 1, 6, 11, 12, m[10], m[11]);
        g(&mut s, 2, 7, 8, 13, m[12], m[13]);
        g(&mut s, 3, 4, 9, 14, m[14], m[15]);
        if r < 6 {
            let old = m;
            for i in 0..16 {
                m[i] = old[PERM[i]];
            }
        }
    }
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = s[i] ^ s[i + 8];
    }
    out
}

pub fn cv_bytes(cv: &[u32; 8]) -> D32 {
    let mut out = [0u8; 32];
    for (i, w) in cv.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn parent(l: &[u32; 8], r: &[u32; 8], root: bool) -> [u32; 8] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(&cv_bytes(l));
    block[32..].copy_from_slice(&cv_bytes(r));
    compress(&IV, &block, 0, 64, PARENT | if root { ROOT } else { 0 })
}

/// Subtree slots: enough for 2^10 - 1 chunks (just under 1 MiB), more than a bundle's tag and three parts of at most
/// 256 KiB each.
pub const SLOTS: usize = 10;

/// A BLAKE3 hash in progress. A block is compressed only once a byte follows it, and a chunk is pushed only once
/// its last block is compressed; slot `l` holds the subtree of 2^l chunks that bit `l` of `chunks` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream {
    /// Bytes absorbed.
    pub n: u64,
    /// The current chunk's chaining value after its compressed blocks.
    pub cv: [u32; 8],
    /// Blocks compressed in the current chunk (0..16).
    pub blocks: u32,
    /// The block not yet compressed: its first `buffered()` bytes, then zeros.
    pub buf: [u8; 64],
    /// Chunks completed (the current chunk's index).
    pub chunks: u64,
    pub slots: [[u32; 8]; SLOTS],
}

impl Default for Stream {
    fn default() -> Self {
        Stream { n: 0, cv: IV, blocks: 0, buf: [0; 64], chunks: 0, slots: [[0; 8]; SLOTS] }
    }
}

impl Stream {
    /// `H(tag ‖ 0 ‖ …)` begun.
    pub fn tagged(tag: &[u8]) -> Self {
        let mut s = Stream::default();
        s.absorb(tag);
        s.absorb(&[0]);
        s
    }

    pub fn buffered(&self) -> usize {
        (self.n - 64 * (16 * self.chunks + u64::from(self.blocks))) as usize
    }

    pub fn absorb(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.buffered() == 64 {
                let flags = if self.blocks == 0 { CHUNK_START } else { 0 } | if self.blocks == 15 { CHUNK_END } else { 0 };
                self.cv = compress(&self.cv, &self.buf, self.chunks, 64, flags);
                self.buf = [0; 64];
                self.blocks += 1;
                if self.blocks == 16 {
                    let cv = self.cv;
                    self.push(cv);
                    self.cv = IV;
                    self.blocks = 0;
                }
            }
            let at = self.buffered();
            self.buf[at] = b;
            self.n += 1;
        }
    }

    fn push(&mut self, mut cv: [u32; 8]) {
        let mut l = 0;
        while self.chunks >> l & 1 == 1 {
            cv = parent(&self.slots[l], &cv, false);
            self.slots[l] = [0; 8];
            l += 1;
        }
        self.slots[l] = cv;
        self.chunks += 1;
    }

    pub fn finalize(&self) -> D32 {
        let only = self.chunks == 0;
        let flags = CHUNK_END | if self.blocks == 0 { CHUNK_START } else { 0 } | if only { ROOT } else { 0 };
        let mut cv = compress(&self.cv, &self.buf, self.chunks, self.buffered() as u32, flags);
        let top = (0..SLOTS).rev().find(|&l| self.chunks >> l & 1 == 1);
        for l in 0..SLOTS {
            if self.chunks >> l & 1 == 1 {
                cv = parent(&self.slots[l], &cv, Some(l) == top);
            }
        }
        cv_bytes(&cv)
    }
}

// ── the decode ──────────────────────────────────────────────────────────────────────────────────────────────────

pub const TAG_PEER_TRANSFER_ACCEPTANCE: &[u8] = crate::acceptance::TAG_PEER_TRANSFER_ACCEPTANCE;
pub const TAG_RECEIPT_COMMIT: &[u8] = crate::acceptance::TAG_RECEIPT_COMMIT;
pub const TAG_EK_CERT_STEP: &[u8] = b"DSM/ek-cert-step/v1";
/// SPX256f's signature length: a signature or certificate of another length does not verify.
pub const SIG_BYTES: u64 = 49_856;
/// The validated debit operation's length (a native transfer, its signature cleared).
pub const OPERATION_BYTES: u64 = 213;
pub const PART_MAX: u64 = 262_144;

/// The messages the decode enters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Msg {
    Bundle,
    Request,
    Receipt,
    Countersign,
    WriteSet,
    Write,
    Witness { receive: bool },
    Path,
}

/// A message the position is inside.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub msg: Msg,
    /// Where it ends (a request group: where its request ends; it ends at its end-group key).
    pub end: u64,
    /// The last field number read (the canonical messages ascend).
    pub last: u32,
    /// The fields read, bit n.
    pub seen: u64,
    /// A request group's number and nesting level (the request itself: level 0).
    pub group: u32,
    pub level: u32,
    /// A path's or write's height set, once read.
    pub heights: Option<D32>,
}

impl Frame {
    fn new(msg: Msg, end: u64) -> Self {
        Frame { msg, end, last: 0, seen: 0, group: 0, level: 0, heights: None }
    }
}

/// What the decode has read so far, and the values given ahead.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Got {
    /// Where the request's kept signature and operation begin, once taken.
    pub request_sig: Option<u64>,
    pub operation_at: Option<u64>,
    /// The operation's cleared digest.
    pub operation: Option<D32>,
    pub devid_a: Option<D32>,
    pub devid_b: Option<D32>,
    pub parent_tip: Option<D32>,
    pub child_tip: Option<D32>,
    pub commitment: Option<D32>,
    /// Each side's new EK step's address, once its certificate is read.
    pub cert_a: Option<D32>,
    pub sig_a: bool,
    pub pk_a_read: bool,
    pub cert_b: Option<D32>,
    pub sig_b: bool,
    pub pk_b_read: bool,
    pub countersign_c: bool,
    pub b_parent: Option<D32>,
    pub b_child: Option<D32>,
    pub a_prior_read: bool,
    pub b_prior_read: bool,
    /// The request's last field 5 and 11 taken: no later occurrence may follow.
    pub taken5: bool,
    pub taken11: bool,
}

/// The values needed before the bundle states them: what the EK step addresses take, and what each signature
/// verifies under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ahead {
    pub pk_a: [u8; PK_BYTES],
    pub pk_b: [u8; PK_BYTES],
    pub a_prior: Option<D32>,
    pub b_prior: Option<D32>,
    pub signers: Signers,
    /// The messages: cert A's, SIG a's, cert B's, sig b's.
    pub messages: [D32; 4],
}

/// The decode's state between two fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub p: u64,
    pub addr: Stream,
    pub commit: Stream,
    pub frames: Vec<Frame>,
    pub got: Got,
    pub ahead: Ahead,
    /// A run the position is inside: bytes left (the address absorbs them, the commitment when `run_commit`, and
    /// the run's own streams).
    pub run: u64,
    pub run_commit: bool,
    pub kind: RunKind,
    /// A run's stream: a certificate's EK step address, an operation's cleared digest.
    pub second: Option<Stream>,
}

/// What a run is: bytes only passed over, or a signature, certificate or operation, taken in one piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunKind {
    Plain,
    RequestSig,
    Sig(Sig),
    Op,
}

/// What one step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// A piece of the run the position is inside; `end` when it finishes the run.
    Run { take: u64, end: bool },
    /// The message on top of the frames ended.
    End(Msg),
    /// A canonical message's field: its key and length, and its value unless the value is a run or a message.
    Field(Msg, u32),
    /// A request field (`last`: a field 5 or 11 prost keeps) or, inside a group (`inner`), a field or the group's end.
    Request { number: u32, wire: u8, last: bool, inner: bool },
}

/// What the prover decides at a field: whether a request field 5 or 11 is its last occurrence, and how much of an
/// opaque run to take before a cut.
#[derive(Clone, Copy, Debug, Default)]
pub struct Hint {
    pub last: bool,
    pub take: Option<u64>,
}

const STRICT: &str = "the acceptance bundle does not decode as Core decodes it";
const PROST: &str = "the transfer request does not decode";
const WRITES: &str = "the receipt's step writes do not decode as Core decodes them";

/// A varint at `p`: `minimal` as prost writes it (the canonical messages), else any of at most ten bytes (prost's
/// decode). The tenth byte carries bit 63 only. Answers the value and the bytes read.
fn varint(b: &[u8], p: u64, end: u64, minimal: bool, what: &'static str) -> Checked<(u64, u64)> {
    let mut value = 0u64;
    for i in 0..10u64 {
        require(p + i < end, what)?;
        let byte = b[(p + i) as usize];
        require(i < 9 || byte < 2, what)?;
        value |= u64::from(byte & 0x7F) << (7 * i);
        if byte < 0x80 {
            require(!minimal || i == 0 || byte != 0, what)?;
            return Ok((value, i + 1));
        }
    }
    Err(Refused(what))
}

/// What a canonical message's field is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Bytes of length `min..=max`, nothing read from them.
    Opaque { min: u64, max: u64 },
    /// 32 bytes, kept as `Slot`.
    Value(Slot),
    /// A side's EK key (64 bytes), equal to the one given ahead.
    Key(bool),
    /// A signature or certificate (SPX256f's length), verified in place; a certificate's EK step address kept.
    Sig(Sig),
    /// A part or nested message, of length `min..=max`.
    Nested(Msg, u64, u64),
    /// The relationship leaf: an empty message.
    Empty,
    /// A `uint64`: nonzero (proto3 writes no zero) or, `optional`, any.
    Uint { nonzero: bool },
    Heights,
    Siblings,
    /// A side's prior EK step address (32 bytes), equal to the one given ahead.
    Prior(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
enum Slot {
    DevidA,
    DevidB,
    ParentTip,
    ChildTip,
    Countersigned,
    BParent,
    BChild,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sig {
    SigA,
    CertA,
    SigB,
    CertB,
}

struct Spec {
    wire: u8,
    kind: Kind,
    committed: bool,
    repeated: bool,
}

const fn spec(wire: u8, kind: Kind) -> Option<Spec> {
    Some(Spec { wire, kind, committed: false, repeated: false })
}

const fn committed(kind: Kind) -> Option<Spec> {
    Some(Spec { wire: 2, kind, committed: true, repeated: false })
}

const fn repeated(kind: Kind) -> Option<Spec> {
    Some(Spec { wire: 2, kind, committed: false, repeated: true })
}

const B32: Kind = Kind::Opaque { min: 32, max: 32 };

/// The canonical messages' fields: the bundle's, the receipt's (`ReceiptCommit`, the committed fields 1-7, 10, 21,
/// 22), the countersign's, and the step writes' (`StepWriteSet`, `StepWrite`, its offline witnesses and paths).
fn schema(msg: Msg, n: u32) -> Option<Spec> {
    use Kind::*;
    match (msg, n) {
        (Msg::Bundle, 1) => spec(2, Nested(Msg::Request, 1, PART_MAX)),
        (Msg::Bundle, 2) => spec(2, Nested(Msg::Receipt, 1, PART_MAX)),
        (Msg::Bundle, 3) => spec(2, Nested(Msg::Countersign, 1, PART_MAX)),
        (Msg::Bundle, 4) => spec(2, Prior(true)),
        (Msg::Bundle, 5) => spec(2, Prior(false)),
        (Msg::Receipt, 1) | (Msg::Receipt, 6) | (Msg::Receipt, 7) | (Msg::Receipt, 21) => committed(B32),
        (Msg::Receipt, 2) => committed(Value(Slot::DevidA)),
        (Msg::Receipt, 3) => committed(Value(Slot::DevidB)),
        (Msg::Receipt, 4) => committed(Value(Slot::ParentTip)),
        (Msg::Receipt, 5) => committed(Value(Slot::ChildTip)),
        (Msg::Receipt, 10) => committed(Opaque { min: 1, max: 128 * 1024 }),
        (Msg::Receipt, 12) => spec(2, Sig(self::Sig::SigA)),
        (Msg::Receipt, 14) => spec(2, Sig(self::Sig::CertA)),
        (Msg::Receipt, 16) => spec(2, Key(true)),
        (Msg::Receipt, 13) | (Msg::Receipt, 15) | (Msg::Receipt, 17) => spec(2, Opaque { min: 1, max: 65_535 }),
        (Msg::Receipt, 22) => committed(Nested(Msg::WriteSet, 0, 128 * 1024)),
        (Msg::Countersign, 1) => spec(2, Value(Slot::Countersigned)),
        (Msg::Countersign, 2) | (Msg::Countersign, 9) => spec(2, B32),
        (Msg::Countersign, 3) => spec(2, Sig(self::Sig::SigB)),
        (Msg::Countersign, 4) => spec(2, Sig(self::Sig::CertB)),
        (Msg::Countersign, 5) => spec(2, Key(false)),
        (Msg::Countersign, 7) => spec(2, Value(Slot::BParent)),
        (Msg::Countersign, 8) => spec(2, Value(Slot::BChild)),
        (Msg::WriteSet, 1) => repeated(Nested(Msg::Write, 0, u64::MAX)),
        (Msg::Write, 1) => spec(2, Empty),
        (Msg::Write, 6) => spec(2, Nested(Msg::Witness { receive: false }, 0, u64::MAX)),
        (Msg::Write, 7) => spec(2, Nested(Msg::Witness { receive: true }, 0, u64::MAX)),
        (Msg::Write, 4) | (Msg::Path, 1) => spec(2, Heights),
        (Msg::Write, 5) | (Msg::Path, 2) => spec(2, Siblings),
        (Msg::Witness { .. }, 1) | (Msg::Witness { .. }, 4) | (Msg::Witness { .. }, 5) => spec(2, B32),
        (Msg::Witness { receive }, 2) => spec(0, Uint { nonzero: !receive }),
        (Msg::Witness { .. }, 3) => spec(0, Uint { nonzero: true }),
        (Msg::Witness { .. }, 6) => repeated(Nested(Msg::Path, 0, u64::MAX)),
        _ => None,
    }
}

/// The fields a canonical message must hold by its end.
fn required(msg: Msg) -> u64 {
    let bits = |ns: &[u32]| ns.iter().fold(0u64, |a, n| a | 1 << n);
    match msg {
        // The request, receipt and countersign: present (Core's check refuses a credit without each).
        Msg::Bundle => bits(&[1, 2, 3]),
        Msg::Receipt => bits(&[1, 2, 3, 4, 5, 6, 7, 21, 22]),
        Msg::Countersign => bits(&[1, 2, 3, 4, 5, 7, 8]),
        Msg::Witness { .. } => bits(&[1, 4, 5]),
        // A write's and a path's height set: 32 bytes (`smt_path::decode`).
        Msg::Write => bits(&[4]),
        Msg::Path => bits(&[1]),
        Msg::WriteSet | Msg::Request => 0,
    }
}

/// The device tree's default node at each height (`sparse_merkle_tree::default_node`).
fn defaults() -> &'static [D32] {
    static D: std::sync::OnceLock<Vec<D32>> = std::sync::OnceLock::new();
    D.get_or_init(crate::acceptance::device_defaults)
}

fn d32(b: &[u8]) -> D32 {
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    out
}

/// An EK step address's stream after the key and the certificate's key and length: `H(DSM/ek-cert-step/v1 ‖ 0a 40
/// ek_pk ‖ 12 c0 85 03 …)`.
fn ek_prefix(pk: &[u8]) -> Stream {
    let mut s = Stream::tagged(TAG_EK_CERT_STEP);
    s.absorb(&[0x0a, 0x40]);
    s.absorb(pk);
    s.absorb(&[0x12, 0xc0, 0x85, 0x03]);
    s
}

impl State {
    /// The state before the bundle's first byte.
    pub fn start(len: u64, ahead: Ahead) -> Self {
        State {
            p: 0,
            addr: Stream::tagged(TAG_PEER_TRANSFER_ACCEPTANCE),
            commit: Stream::tagged(TAG_RECEIPT_COMMIT),
            frames: vec![Frame::new(Msg::Bundle, len)],
            got: Got::default(),
            ahead,
            run: 0,
            run_commit: false,
            kind: RunKind::Plain,
            second: None,
        }
    }

    fn top(&mut self) -> &mut Frame {
        let i = self.frames.len() - 1;
        &mut self.frames[i]
    }

    /// Inside a committed receipt field: its key, length and value (the step writes, field 22, while its frame is
    /// open).
    fn committing(&self) -> bool {
        self.run_commit || self.frames.iter().any(|f| f.msg == Msg::WriteSet)
    }

    /// Move over `len` bytes: the address absorbs them, and the commitment inside a committed field.
    fn pass(&mut self, b: &[u8], len: u64) {
        let bytes = &b[self.p as usize..(self.p + len) as usize];
        self.addr.absorb(bytes);
        if self.committing() {
            self.commit.absorb(bytes);
        }
        self.p += len;
    }

    /// Whether a segment may end here: never between the request's kept signature and operation, which SIG A's
    /// check reads together.
    pub fn cuttable(&self) -> bool {
        self.got.request_sig.is_some() == self.got.operation_at.is_some()
    }

    /// The bundle read to its end, nothing open.
    pub fn done(&self, len: u64) -> bool {
        self.p == len && self.frames.len() == 1 && self.run == 0
    }

    /// One step: a piece of an opaque run, the end of the message the position is at the end of, or the next field's
    /// key and length (and its value, unless the value is an opaque run or a message).
    pub fn step(&mut self, b: &[u8], hint: Hint) -> Checked<Op> {
        if self.run > 0 {
            // A signature, certificate or operation is taken whole: its bytes in one segment.
            let whole = self.kind != RunKind::Plain;
            let take = if whole { self.run } else { hint.take.unwrap_or(self.run).min(self.run) };
            require(take > 0, STRICT)?;
            let piece = &b[self.p as usize..(self.p + take) as usize];
            self.verify(b, piece)?;
            if let Some(s) = self.second.as_mut() {
                s.absorb(piece);
            }
            self.pass(b, take);
            self.run -= take;
            let end = self.run == 0;
            if end {
                self.run_commit = false;
                self.end_run()?;
            }
            return Ok(Op::Run { take, end });
        }
        let f = self.frames.last().ok_or(Refused(STRICT))?.clone();
        if f.msg == Msg::Bundle && self.p == f.end {
            return Err(Refused("nothing follows the bundle's end"));
        }
        if self.p == f.end && !(f.msg == Msg::Request && f.level > 0) {
            self.end_message()?;
            return Ok(Op::End(f.msg));
        }
        match f.msg {
            Msg::Request => self.request_field(b, hint),
            _ => self.canonical_field(b),
        }
    }

    /// A whole signature, certificate or operation at the position: each signature verified in its own bytes under
    /// the key and over the message given ahead; SIG A at the later of the request's kept signature and operation.
    fn verify(&mut self, b: &[u8], piece: &[u8]) -> Checked<()> {
        const BAD: &str = "a signature of the bundle does not verify";
        let a = &self.ahead;
        let [m_cert_a, m_sig_a, m_cert_b, m_sig_b] = a.messages;
        let at = |p: u64, n: u64| &b[p as usize..(p + n) as usize];
        match self.kind {
            RunKind::Plain => {}
            RunKind::Sig(Sig::CertA) => require(spx::verifies(&a.signers.prev_a, &m_cert_a, piece), BAD)?,
            RunKind::Sig(Sig::SigA) => require(spx::verifies(&a.pk_a, &m_sig_a, piece), BAD)?,
            RunKind::Sig(Sig::CertB) => require(spx::verifies(&a.signers.prev_b, &m_cert_b, piece), BAD)?,
            RunKind::Sig(Sig::SigB) => require(spx::verifies(&a.pk_b, &m_sig_b, piece), BAD)?,
            RunKind::RequestSig => {
                if let Some(op) = self.got.operation_at {
                    require(spx::verifies(&a.signers.sender_ak, at(op, OPERATION_BYTES), piece), BAD)?;
                }
                self.got.request_sig = Some(self.p);
            }
            RunKind::Op => {
                if let Some(sg) = self.got.request_sig {
                    require(spx::verifies(&a.signers.sender_ak, piece, at(sg, SIG_BYTES)), BAD)?;
                }
                self.got.operation_at = Some(self.p);
            }
        }
        Ok(())
    }

    /// A run finished: what it read.
    fn end_run(&mut self) -> Checked<()> {
        let kind = std::mem::replace(&mut self.kind, RunKind::Plain);
        let second = self.second.take();
        let digest = |s: Option<Stream>| s.map(|s| s.finalize()).ok_or(Refused(STRICT));
        let step = |second: Option<Stream>, tip: Option<D32>, prior: Option<D32>| -> Checked<D32> {
            let mut ek = second.ok_or(Refused(STRICT))?;
            ek.absorb(&[0x1a, 0x20]);
            ek.absorb(&tip.ok_or(Refused(STRICT))?);
            if let Some(p) = prior {
                ek.absorb(&[0x22, 0x20]);
                ek.absorb(&p);
            }
            Ok(ek.finalize())
        };
        match kind {
            RunKind::Plain | RunKind::RequestSig => {}
            RunKind::Sig(Sig::SigA) => self.got.sig_a = true,
            RunKind::Sig(Sig::SigB) => self.got.sig_b = true,
            RunKind::Sig(Sig::CertA) => self.got.cert_a = Some(step(second, self.got.parent_tip, self.ahead.a_prior)?),
            RunKind::Sig(Sig::CertB) => self.got.cert_b = Some(step(second, self.got.parent_tip, self.ahead.b_prior)?),
            RunKind::Op => self.got.operation = Some(digest(second)?),
        }
        Ok(())
    }

    fn end_message(&mut self) -> Checked<()> {
        let f = self.frames.pop().ok_or(Refused(STRICT))?;
        let what = match f.msg {
            Msg::WriteSet | Msg::Write | Msg::Witness { .. } | Msg::Path => WRITES,
            Msg::Request => PROST,
            _ => STRICT,
        };
        require(f.seen & required(f.msg) == required(f.msg), what)?;
        match f.msg {
            Msg::Write => require(f.seen & (1 << 1 | 1 << 6 | 1 << 7) != 0, WRITES)?,
            Msg::Request => require(self.got.taken5 && self.got.taken11, PROST)?,
            Msg::Receipt => self.got.commitment = Some(self.commit.finalize()),
            _ => {}
        }
        // A height set with no siblings after it names no height.
        if (f.msg == Msg::Write && f.seen & 1 << 5 == 0) || (f.msg == Msg::Path && f.seen & 1 << 2 == 0) {
            let hs = f.heights.ok_or(Refused(WRITES))?;
            require(hs.iter().all(|&x| x == 0), WRITES)?;
        }
        Ok(())
    }

    fn canonical_field(&mut self, b: &[u8]) -> Checked<Op> {
        let f = self.frames.last().ok_or(Refused(STRICT))?.clone();
        let what = match f.msg {
            Msg::WriteSet | Msg::Write | Msg::Witness { .. } | Msg::Path => WRITES,
            _ => STRICT,
        };
        let (key, kn) = varint(b, self.p, f.end, true, what)?;
        let number = u32::try_from(key >> 3).map_err(|_| Refused(what))?;
        let wire = (key & 7) as u8;
        require(number != 0, what)?;
        let s = schema(f.msg, number).ok_or(Refused(what))?;
        require(wire == s.wire, what)?;
        let ordered = if f.msg == Msg::Write && matches!(number, 1 | 6 | 7) { 1 } else { number };
        require(ordered > f.last || (s.repeated && number == f.last), what)?;
        // A write's one leaf comes first, its height set and siblings after it.
        if f.msg == Msg::Write {
            let leaf = f.seen & (1 << 1 | 1 << 6 | 1 << 7) != 0;
            require(if matches!(number, 1 | 6 | 7) { f.last == 0 } else { leaf }, WRITES)?;
        }
        {
            // prost writes a write's oneof leaf where its lowest tag (1) would go: before the height set.
            let ordered = if f.msg == Msg::Write && matches!(number, 1 | 6 | 7) { 1 } else { number };
            let t = self.top();
            t.last = ordered;
            t.seen |= 1u64 << number;
        }
        self.run_commit = s.committed;
        self.pass(b, kn);
        if wire == 0 {
            let (v, vn) = varint(b, self.p, f.end, true, what)?;
            if let Kind::Uint { nonzero: true } = s.kind {
                require(v != 0, what)?;
            }
            self.pass(b, vn);
            self.run_commit = false;
            return Ok(Op::Field(f.msg, number));
        }
        let (len, ln) = varint(b, self.p, f.end, true, what)?;
        self.pass(b, ln);
        require(len <= f.end - self.p, what)?;
        let v = self.p;
        let value = &b[v as usize..(v + len) as usize];
        match s.kind {
            Kind::Opaque { min, max } => {
                require(len >= min && len <= max, what)?;
                // An opaque run: the next steps move over it (`run_commit` stays while it lasts).
                self.run = len;
                return Ok(Op::Field(f.msg, number));
            }
            Kind::Nested(msg, min, max) => {
                require(len >= min && len <= max, what)?;
                self.run_commit = false;
                self.frames.push(Frame::new(msg, v + len));
                return Ok(Op::Field(f.msg, number));
            }
            Kind::Value(slot) => {
                require(len == 32, what)?;
                let d = d32(value);
                match slot {
                    Slot::DevidA => self.got.devid_a = Some(d),
                    Slot::DevidB => self.got.devid_b = Some(d),
                    Slot::ParentTip => self.got.parent_tip = Some(d),
                    Slot::ChildTip => self.got.child_tip = Some(d),
                    Slot::Countersigned => {
                        let c = self.got.commitment.ok_or(Refused(STRICT))?;
                        require(d == c, "the countersign is for another receipt commitment")?;
                        self.got.countersign_c = true;
                    }
                    Slot::BParent => self.got.b_parent = Some(d),
                    Slot::BChild => self.got.b_child = Some(d),
                }
            }
            Kind::Key(a) => {
                require(len == PK_BYTES as u64, what)?;
                let given = if a { &self.ahead.pk_a } else { &self.ahead.pk_b };
                require(value == given.as_slice(), "an EK key is not the one given ahead")?;
                if a { self.got.pk_a_read = true } else { self.got.pk_b_read = true }
            }
            Kind::Prior(a) => {
                require(len == 32, "a prior EK step address is not 32 bytes")?;
                let given = if a { self.ahead.a_prior } else { self.ahead.b_prior };
                require(given == Some(d32(value)), "a prior is not the one given ahead")?;
                if a { self.got.a_prior_read = true } else { self.got.b_prior_read = true }
            }
            Kind::Sig(which) => {
                // A run verified in place, and a certificate's EK step address after its key (given ahead):
                // `EkCertStepV1 { ek_pk, ek_cert, h_n, prior }`, the cert at byte 90.
                require(len == SIG_BYTES, "a signature is not SPX256f's length")?;
                self.second = match which {
                    Sig::CertA => Some(ek_prefix(&self.ahead.pk_a)),
                    Sig::CertB => Some(ek_prefix(&self.ahead.pk_b)),
                    Sig::SigA | Sig::SigB => None,
                };
                self.kind = RunKind::Sig(which);
                self.run = len;
                return Ok(Op::Field(f.msg, number));
            }
            Kind::Empty => require(len == 0, WRITES)?,
            Kind::Heights => {
                require(len == 32, WRITES)?;
                self.top().heights = Some(d32(value));
            }
            Kind::Siblings => {
                require(len > 0 && len % 32 == 0, WRITES)?;
                let hs = f.heights.ok_or(Refused(WRITES))?;
                let named: Vec<usize> = (0..256).filter(|&x| hs[x / 8] >> (7 - x % 8) & 1 == 1).collect();
                require(named.len() as u64 == len / 32, WRITES)?;
                for (x, sib) in named.iter().zip(value.chunks(32)) {
                    require(sib != defaults()[*x], WRITES)?;
                }
            }
            Kind::Uint { .. } => return Err(Refused(what)),
        }
        self.pass(b, len);
        self.run_commit = false;
        Ok(Op::Field(f.msg, number))
    }

    /// One field of the transfer request as prost reads it, or a group's end.
    fn request_field(&mut self, b: &[u8], hint: Hint) -> Checked<Op> {
        let f = self.frames.last().ok_or(Refused(PROST))?.clone();
        let (key, kn) = varint(b, self.p, f.end, false, PROST)?;
        require(key <= u64::from(u32::MAX), PROST)?;
        let wire = (key & 7) as u8;
        require(wire <= 5, PROST)?;
        let number = (key as u32) >> 3;
        require(number >= 1, PROST)?;
        self.pass(b, kn);
        let op = Op::Request { number, wire, last: false, inner: f.level > 0 };
        if f.level > 0 {
            if wire == 4 {
                require(number == f.group, PROST)?;
                self.frames.pop();
                return Ok(op);
            }
            // Skipped at prost's depth 100 - level, which must stay above zero.
            require(f.level < 100, PROST)?;
            self.request_skip(b, wire, number, f.level)?;
            return Ok(op);
        }
        match number {
            5 | 11 => {
                require(wire == 2, PROST)?;
                let (len, ln) = varint(b, self.p, f.end, false, PROST)?;
                self.pass(b, ln);
                require(len <= f.end - self.p, PROST)?;
                require(!if number == 5 { self.got.taken5 } else { self.got.taken11 }, PROST)?;
                self.run = len;
                if !hint.last {
                    return Ok(op);
                }
                // The occurrence prost keeps: SIG A, verified in place, or the operation, its cleared digest streamed.
                if number == 5 {
                    require(len == SIG_BYTES, "a signature is not SPX256f's length")?;
                    self.got.taken5 = true;
                    self.kind = RunKind::RequestSig;
                } else {
                    require(len == OPERATION_BYTES, "the request's operation is not the debit's length")?;
                    self.got.taken11 = true;
                    self.second = Some(Stream::tagged(TAG_OPERATION_DIGEST));
                    self.kind = RunKind::Op;
                }
                Ok(Op::Request { number, wire, last: true, inner: false })
            }
            15 => {
                require(wire == 2, PROST)?;
                let (len, ln) = varint(b, self.p, f.end, false, PROST)?;
                self.pass(b, ln);
                require(len <= f.end - self.p, PROST)?;
                self.run = len;
                Ok(op)
            }
            13 | 14 => {
                require(wire == 0, PROST)?;
                let (_, vn) = varint(b, self.p, f.end, false, PROST)?;
                self.pass(b, vn);
                Ok(op)
            }
            _ => {
                self.request_skip(b, wire, number, 0)?;
                Ok(op)
            }
        }
    }

    /// prost's `skip_field` for a field read at group level `level` (0 at the request's top).
    fn request_skip(&mut self, b: &[u8], wire: u8, number: u32, level: u32) -> Checked<()> {
        let end = self.frames.last().ok_or(Refused(PROST))?.end;
        let len = match wire {
            0 => {
                let (_, vn) = varint(b, self.p, end, false, PROST)?;
                self.pass(b, vn);
                return Ok(());
            }
            1 => 8,
            5 => 4,
            2 => {
                let (len, ln) = varint(b, self.p, end, false, PROST)?;
                self.pass(b, ln);
                len
            }
            3 => {
                let mut g = Frame::new(Msg::Request, end);
                g.group = number;
                g.level = level + 1;
                self.frames.push(g);
                return Ok(());
            }
            _ => return Err(Refused(PROST)),
        };
        require(len <= end - self.p, PROST)?;
        self.run = len;
        Ok(())
    }

    /// The acceptance fact, once the bundle has been read to its end.
    pub fn finish(&self, len: u64) -> Checked<AcceptanceFact> {
        require(self.done(len), STRICT)?;
        require(self.frames[0].seen & required(Msg::Bundle) == required(Msg::Bundle), STRICT)?;
        let g = &self.got;
        let need = |x: Option<D32>| x.ok_or(Refused(STRICT));
        require(g.pk_a_read && g.pk_b_read && g.countersign_c, STRICT)?;
        require(g.a_prior_read == self.ahead.a_prior.is_some() && g.b_prior_read == self.ahead.b_prior.is_some(), STRICT)?;
        require(g.request_sig.is_some() && g.sig_a && g.sig_b, STRICT)?;
        let cleared = g.operation.ok_or(Refused(PROST))?;
        let a_step = g.cert_a.ok_or(Refused(STRICT))?;
        let b_step = g.cert_b.ok_or(Refused(STRICT))?;
        let [m_cert_a, m_sig_a, m_cert_b, m_sig_b] = self.ahead.messages;
        Ok(AcceptanceFact {
            addr: self.addr.finalize(),
            cleared,
            devid_a: need(g.devid_a)?,
            devid_b: need(g.devid_b)?,
            child_tip: need(g.child_tip)?,
            parent_tip: need(g.parent_tip)?,
            commitment: need(g.commitment)?,
            ek_pk_a: self.ahead.pk_a,
            ek_pk_b: self.ahead.pk_b,
            sender_ak: self.ahead.signers.sender_ak,
            prev_a: self.ahead.signers.prev_a,
            prev_b: self.ahead.signers.prev_b,
            m_cert_a,
            m_sig_a,
            m_cert_b,
            m_sig_b,
            b_parent: need(g.b_parent)?,
            b_child: need(g.b_child)?,
            a_prior: self.ahead.a_prior,
            b_prior: self.ahead.b_prior,
            a_step,
            b_step,
        })
    }
}

/// The messages, by the code the segment program gives them.
pub const MSGS: [Msg; 9] = [
    Msg::Bundle,
    Msg::Request,
    Msg::Receipt,
    Msg::Countersign,
    Msg::WriteSet,
    Msg::Write,
    Msg::Witness { receive: false },
    Msg::Witness { receive: true },
    Msg::Path,
];

/// A message's code in the segment program.
pub fn msg_code(m: Msg) -> u32 {
    MSGS.iter().position(|x| *x == m).expect("a message") as u32
}

/// The level a message's frame sits at: each message type is entered only from its one parent.
pub fn msg_level(m: Msg) -> u32 {
    match m {
        Msg::Bundle => 0,
        Msg::Request | Msg::Receipt | Msg::Countersign => 1,
        Msg::WriteSet => 2,
        Msg::Write => 3,
        Msg::Witness { .. } => 4,
        Msg::Path => 5,
    }
}

/// The fields a message must hold by its end, bit n.
pub fn required_bits(m: Msg) -> u64 {
    required(m)
}

/// How many fields a message must hold by its end.
pub fn required_count(m: Msg) -> u32 {
    required(m).count_ones()
}

/// Whether field `number` of `msg` is one the message must hold.
pub fn is_required(m: Msg, number: u32) -> bool {
    required(m) >> number & 1 == 1
}

/// A run's code in the segment program: plain, the request's signature, SIG A, EK cert A, SIG B, EK cert B, the
/// operation.
pub fn run_code(k: RunKind) -> u32 {
    match k {
        RunKind::Plain => 0,
        RunKind::RequestSig => 1,
        RunKind::Sig(Sig::SigA) => 2,
        RunKind::Sig(Sig::CertA) => 3,
        RunKind::Sig(Sig::SigB) => 4,
        RunKind::Sig(Sig::CertB) => 5,
        RunKind::Op => 6,
    }
}

/// One arm of the segment program for a canonical message's field: what `schema` says of it, as integers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalArm {
    pub msg: Msg,
    pub number: u32,
    pub wire: u8,
    /// 0 opaque (p1..=p2 bytes), 1 nested (p1 the message's code, p2..=p3 bytes, p3 = 0 unbounded), 2 a 32-byte
    /// value (p1 its slot), 3 an EK key (p1 = 1 for A), 4 a prior (p1 = 1 for A), 5 a signature (p1 its run code),
    /// 6 empty, 7 a uint (p1 = 1 nonzero), 8 a height set, 9 siblings.
    pub kind: u32,
    pub p1: u64,
    pub p2: u64,
    pub p3: u64,
    pub required: bool,
    pub repeated: bool,
    /// 1 the receipt's commitment takes it, 0 a receipt field it does not take, 2 outside the receipt.
    pub commit: u32,
    /// Its place in the ascending order (a write's leaf: 1).
    pub ordered: u32,
}

/// The segment program's canonical arms: every field `schema` names, messages in code order, numbers ascending.
pub fn canonical_arms() -> Vec<CanonicalArm> {
    let mut out = Vec::new();
    for msg in MSGS {
        for number in 1..64u32 {
            let Some(s) = schema(msg, number) else { continue };
            let (kind, p1, p2, p3) = match s.kind {
                Kind::Opaque { min, max } => (0, min, max, 0),
                Kind::Nested(m, min, max) => (1, u64::from(msg_code(m)), min, if max == u64::MAX { 0 } else { max }),
                Kind::Value(slot) => (2, slot as u64, 0, 0),
                Kind::Key(a) => (3, u64::from(a), 0, 0),
                Kind::Prior(a) => (4, u64::from(a), 0, 0),
                Kind::Sig(which) => (5, u64::from(run_code(RunKind::Sig(which))), 0, 0),
                Kind::Empty => (6, 0, 0, 0),
                Kind::Uint { nonzero } => (7, u64::from(nonzero), 0, 0),
                Kind::Heights => (8, 0, 0, 0),
                Kind::Siblings => (9, 0, 0, 0),
            };
            let commit = match msg {
                Msg::Receipt => u32::from(s.committed),
                Msg::WriteSet | Msg::Write | Msg::Witness { .. } | Msg::Path => 1,
                _ => 2,
            };
            let ordered = if msg == Msg::Write && matches!(number, 1 | 6 | 7) { 1 } else { number };
            out.push(CanonicalArm {
                msg,
                number,
                wire: s.wire,
                kind,
                p1,
                p2,
                p3,
                required: is_required(msg, number),
                repeated: s.repeated,
                commit,
                ordered,
            });
        }
    }
    out
}

/// The prover's side: where the transfer request's last top-level fields 5 and 11 begin (the ones prost keeps), by
/// prost's own reading of the request.
pub fn request_lasts(b: &[u8]) -> Vec<u64> {
    // The request is the bundle's field 1, when it is first: its key, its length, its bytes.
    let Ok((key, kn)) = varint(b, 0, b.len() as u64, true, STRICT) else { return vec![] };
    if key != 0x0a {
        return vec![];
    }
    let Ok((len, ln)) = varint(b, kn, b.len() as u64, true, STRICT) else { return vec![] };
    let (start, end) = (kn + ln, (kn + ln).saturating_add(len).min(b.len() as u64));
    let mut p = start;
    let mut lasts = [None, None];
    let mut depth_groups: Vec<u32> = Vec::new();
    while p < end {
        let Ok((key, n)) = varint(b, p, end, false, PROST) else { break };
        let (number, wire) = ((key >> 3) as u32, (key & 7) as u8);
        if depth_groups.is_empty() {
            match number {
                5 => lasts[0] = Some(p),
                11 => lasts[1] = Some(p),
                _ => {}
            }
        }
        p += n;
        match wire {
            0 => {
                let Ok((_, n)) = varint(b, p, end, false, PROST) else { break };
                p += n;
            }
            1 => p += 8,
            5 => p += 4,
            2 => {
                let Ok((len, n)) = varint(b, p, end, false, PROST) else { break };
                p = p.saturating_add(n).saturating_add(len);
            }
            3 => depth_groups.push(number),
            4 => {
                depth_groups.pop();
            }
            _ => break,
        }
    }
    lasts.into_iter().flatten().collect()
}

/// The prover's side: the values given ahead, as Core's decode reads them, with the signers `s` (the credit's).
pub fn prover_ahead(b: &[u8], s: &Signers) -> Checked<Ahead> {
    let a = crate::acceptance::acceptance(b)?;
    Ok(Ahead {
        pk_a: a.ek_pk_a,
        pk_b: a.ek_pk_b,
        a_prior: a.a_prior,
        b_prior: a.b_prior,
        signers: *s,
        messages: [
            crate::ek::cert_hash(&a.ek_pk_a, &a.parent_tip),
            crate::acceptance::a_target(&a.commitment),
            crate::ek::cert_hash(&a.ek_pk_b, &a.parent_tip),
            crate::acceptance::b_target(&a.commitment, &a.b_parent, &a.b_child),
        ],
    })
}

/// Values given ahead for a bundle Core's decode refuses (its trace stops where the reference refuses it).
pub fn zero_ahead(s: &Signers) -> Ahead {
    Ahead { pk_a: [0; PK_BYTES], pk_b: [0; PK_BYTES], a_prior: None, b_prior: None, signers: *s, messages: [[0; 32]; 4] }
}

/// The whole decode in one run: the fact, and the state before each step.
pub fn decode(b: &[u8], s: &Signers) -> Checked<(AcceptanceFact, Vec<State>)> {
    decode_with(b, prover_ahead(b, s)?, &request_lasts(b), &|_| None).map(|(f, t)| (f, t.into_iter().map(|(s, _)| s).collect()))
}

/// The decode as the prover traces it: the fact, and each step's state before it and what it did.
pub fn trace(b: &[u8], s: &Signers, take: &dyn Fn(u64) -> Option<u64>) -> Checked<(AcceptanceFact, Vec<(State, Op)>)> {
    decode_with(b, prover_ahead(b, s)?, &request_lasts(b), take)
}

/// The prover's trace up to where the decode stops: each step's state before it and what it did, the state it
/// reached, and why it stopped if it refused (the fact when it did not).
pub fn trace_until(b: &[u8], s: &Signers, take: &dyn Fn(u64) -> Option<u64>) -> (Vec<(State, Op)>, State, Checked<AcceptanceFact>) {
    trace_with(b, s, &request_lasts(b), take)
}

/// As `trace_until`, with the request fields taken as kept at `lasts` (a prover may name others).
pub fn trace_with(
    b: &[u8],
    signers: &Signers,
    lasts: &[u64],
    take: &dyn Fn(u64) -> Option<u64>,
) -> (Vec<(State, Op)>, State, Checked<AcceptanceFact>) {
    let len = b.len() as u64;
    let ahead = match prover_ahead(b, signers) {
        Ok(a) => a,
        Err(_) => zero_ahead(signers),
    };
    let mut s = State::start(len, ahead);
    let mut steps = Vec::new();
    while !s.done(len) {
        let before = s.clone();
        let hint = Hint { last: lasts.contains(&s.p), take: take(s.p) };
        match s.step(b, hint) {
            Ok(op) => steps.push((before, op)),
            Err(e) => return (steps, before, Err(e)),
        }
    }
    let fact = s.finish(len);
    (steps, s, fact)
}

/// The decode with the values given ahead, the request fields taken as last (by key position) and the cut points
/// inside opaque runs (`take(p)`: how much of the run at `p` to take before a cut).
pub fn decode_with(
    b: &[u8],
    ahead: Ahead,
    lasts: &[u64],
    take: &dyn Fn(u64) -> Option<u64>,
) -> Checked<(AcceptanceFact, Vec<(State, Op)>)> {
    let len = b.len() as u64;
    let mut s = State::start(len, ahead);
    let mut steps = Vec::new();
    while !s.done(len) {
        let before = s.clone();
        let hint = Hint { last: lasts.contains(&s.p), take: take(s.p) };
        let op = s.step(b, hint)?;
        steps.push((before, op));
    }
    Ok((s.finish(len)?, steps))
}
