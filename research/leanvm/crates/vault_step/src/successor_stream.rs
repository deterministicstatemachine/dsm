//! Successor evidence read as a stream (research build): Core's `verify_dsm_successor_evidence`
//! (`economic/successor_evidence.rs`) and what `semantic_write_set` (`economic/write_set.rs`) requires of the
//! operation it carries, taken one field at a time from a state that can be cut between any two steps and at any
//! byte inside a run nothing verifies, so the read can span several proofs, each continuing from the state the
//! previous one ended in. It stands beside `econ::successor`, `econ::faucet_successor` and `econ::successor_pair`,
//! which read one layout each; this reads every layout Core accepts of a transfer and of a faucet claim.
//!
//! What Core does with the bytes, and so what a step here does:
//!
//! - `DsmSuccessorEvidenceV1::decode`, then `encode_to_vec() == evidence_bytes`. The message has eight `bytes`
//!   fields, the sixth optional. The bytes that survive the comparison are the ones prost writes: each field's key in
//!   one byte (wire type 2), fields in ascending order, each at most once, a minimal length, a field that is not
//!   optional left out when empty, the optional one written whenever present (empty too), nothing else.
//! - fields 1, 2, 3 and 7 are 32 bytes (`fixed32`).
//! - `relationship_chain_tip_v2` over fields 1, 2, 3, the operation behind its length as four little-endian bytes,
//!   the entropy behind its length (written also when the field is absent), and `00`, or `01`, the encapsulated
//!   part's length and its bytes: equal to field 7.
//! - `Operation::from_bytes` and `to_bytes() == operation_bytes`: a transfer (tag 39) is its seven fields, each
//!   behind four little-endian length bytes, then nothing or the 74-byte authority policy; a faucet claim (tag 31)
//!   is its reserve id behind its length and its generation, eight bytes. Both decoders consume the operation
//!   exactly, and each encoder is its decoder's inverse, so the comparison refuses nothing the decoder accepts.
//! - `dsm_operation_digest` of the operation, `substrate_signing_digest` and the device's signature (field 8), which
//!   `dsm_sphincs::verify` refuses at any length but SPX256f's 49,856 bytes. The signature check itself is returned
//!   as owed, as `econ::successor` returns it: [`Summary::signature_at`] says where its bytes are.
//! - `semantic_write_set`'s transfer arm: `moved_token_policy` (the carried policy hashes under `DSM/policy` to the
//!   operation's `policy_commit`, `parse_token_policy` accepts it, it is transferable), no `OfflineBearerRequired`
//!   policy, a recipient of 32 bytes.
//!
//! Core's predicate bounds none of the lengths read here. The one bound applied is the store's, not the predicate's:
//! [`MAX_EVIDENCE_BYTES`], `storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`, on the evidence's whole length
//! ([`State::step`] refuses longer evidence before reading it). Successor evidence reaches Core's check only as an
//! immutable object (`PeerEvidenceFetcher::immutable`), and a storage node takes none longer. Every inner length is
//! then bounded by the bytes left, as Core's decoders bound it. A stream's eleven subtree slots ([`SLOTS`]) are what
//! the address of evidence of that length needs.
//!
//! Operations other than a transfer and a faucet claim are refused with "no reference here": Core decodes them, and
//! this does not say what Core says of them.

use crate::bundle_stream::{CHUNK_END, CHUNK_START, IV, PARENT, ROOT, compress, cv_bytes};
use crate::econ::{
    AUTHORITY_MODE_ONLINE_CHECKED, AUTHORITY_POLICY_TAG_V1, AUTHORITY_TAIL_BYTES, OP_FAUCET_CLAIM, OP_TRANSFER,
    Refused, TAG_CHAIN_TIP, TAG_OPERATION_DIGEST, TAG_POLICY, TAG_SUCCESSOR_EVIDENCE,
};
use crate::reference::D32;
use crate::spx::PK_BYTES;

type Checked<T> = Result<T, Refused>;

fn require(holds: bool, what: &'static str) -> Checked<()> {
    if holds { Ok(()) } else { Err(Refused(what)) }
}

// ── BLAKE3, with its state explicit, the slot count a parameter ────────────────────────────────────────────────

/// A BLAKE3 hash in progress, as `bundle_stream::Stream` holds one, with `S` subtree slots: enough for a message of
/// `2^S - 1` whole chunks and one more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream<const S: usize> {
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
    pub slots: [[u32; 8]; S],
}

impl<const S: usize> Default for Stream<S> {
    fn default() -> Self {
        Stream {
            n: 0,
            cv: IV,
            blocks: 0,
            buf: [0; 64],
            chunks: 0,
            slots: [[0; 8]; S],
        }
    }
}

fn parent(l: &[u32; 8], r: &[u32; 8], root: bool) -> [u32; 8] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(&cv_bytes(l));
    block[32..].copy_from_slice(&cv_bytes(r));
    compress(&IV, &block, 0, 64, PARENT | if root { ROOT } else { 0 })
}

impl<const S: usize> Stream<S> {
    /// `H(tag ‖ 0 ‖ …)` begun.
    pub fn tagged(tag: &[u8]) -> Self {
        let mut s = Self::default();
        s.absorb(tag);
        s.absorb(&[0]);
        s
    }

    pub fn buffered(&self) -> usize {
        (self.n - 64 * (16 * self.chunks + u64::from(self.blocks))) as usize
    }

    /// A block is compressed only once a byte follows it, and a chunk is pushed only once its last block is
    /// compressed.
    pub fn absorb(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.buffered() == 64 {
                let flags =
                    if self.blocks == 0 { CHUNK_START } else { 0 } | if self.blocks == 15 { CHUNK_END } else { 0 };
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
        assert!(l < S, "a message of more chunks than the stream's slots hold");
        self.slots[l] = cv;
        self.chunks += 1;
    }

    pub fn finalize(&self) -> D32 {
        let only = self.chunks == 0;
        let flags = CHUNK_END | if self.blocks == 0 { CHUNK_START } else { 0 } | if only { ROOT } else { 0 };
        let mut cv = compress(&self.cv, &self.buf, self.chunks, self.buffered() as u32, flags);
        let top = (0..S).rev().find(|&l| self.chunks >> l & 1 == 1);
        for l in 0..S {
            if self.chunks >> l & 1 == 1 {
                cv = parent(&self.slots[l], &cv, Some(l) == top);
            }
        }
        cv_bytes(&cv)
    }
}

/// Subtree slots of a successor stream: the address hashes a 39-byte prefix and at most 1,048,576 bytes of evidence,
/// 1,025 chunks, so 1,024 completed chunks are pushed and bit 10 of their count is used.
pub const SLOTS: usize = 11;

/// A stream of successor evidence.
pub type Hash = Stream<SLOTS>;

// ── economic/token_policy.rs ────────────────────────────────────────────────────────────────────────────────────

/// What `semantic_write_set` reads of a parsed policy: a transfer reads `transferable`, a burn `burn_enabled`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenPolicy {
    pub transferable: bool,
    pub burn_enabled: bool,
}

const POLICY: &str = "TokenPolicyDoesNotParse";

/// `token_policy::Reader`.
struct PolicyReader<'a> {
    b: &'a [u8],
}

impl<'a> PolicyReader<'a> {
    fn bytes(&mut self, n: usize) -> Checked<&'a [u8]> {
        let (head, rest) = self.b.split_at_checked(n).ok_or(Refused(POLICY))?;
        self.b = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Checked<u8> {
        Ok(self.bytes(1)?[0])
    }
    fn u16be(&mut self) -> Checked<usize> {
        let s = self.bytes(2)?;
        Ok(usize::from(s[0]) << 8 | usize::from(s[1]))
    }
    fn utf8(&mut self, n: usize) -> Checked<&'a str> {
        std::str::from_utf8(self.bytes(n)?).map_err(|_| Refused(POLICY))
    }
}

/// `parse_token_policy`: the bytes are the canonical `TokenPolicyV3` of a blob `parse_token_policy_blob` accepts.
/// `TokenPolicyV3` has one field, `bytes policy_bytes = 1`: the canonical encoding of a blob that is not empty is
/// `0a`, its minimal length, the blob, and an empty blob does not parse.
pub fn parse_token_policy(policy_proto: &[u8]) -> Checked<TokenPolicy> {
    let (&key, rest) = policy_proto.split_first().ok_or(Refused(POLICY))?;
    require(key == 0x0a, POLICY)?;
    let (len, read) = varint(rest, 0, rest.len() as u64, POLICY)?;
    let blob = &rest[read as usize..];
    require(len >= 1 && len == blob.len() as u64, POLICY)?;
    parse_token_policy_blob(blob)
}

/// `parse_token_policy_blob`, check for check; what it returns of the blob is what a write set reads.
pub fn parse_token_policy_blob(blob: &[u8]) -> Checked<TokenPolicy> {
    let mut r = PolicyReader { b: blob };
    require(r.u8()? == 3, POLICY)?;
    require(r.u8()? == 0, POLICY)?;
    require(r.u8()? == 0, POLICY)?;
    let flags = r.u8()?;
    require(flags & !7 == 0, POLICY)?;
    match r.u8()? {
        // All at creation: the creator's genesis and device, then the signer set.
        0 => {
            r.bytes(64)?;
            let threshold = usize::from(r.u8()?);
            let signer_count = usize::from(r.u8()?);
            require((1..=16).contains(&signer_count), POLICY)?;
            require(threshold >= 1 && threshold <= signer_count, POLICY)?;
            let mut signers: Vec<&[u8]> = Vec::new();
            for _ in 0..signer_count {
                let pk_len = r.u16be()?;
                require(pk_len != 0, POLICY)?;
                let pk = r.bytes(pk_len)?;
                require(!signers.contains(&pk), POLICY)?;
                signers.push(pk);
            }
        }
        // Faucet: the ticker follows.
        1 => {}
        _ => return Err(Refused(POLICY)),
    }
    let ticker_len = usize::from(r.u8()?);
    let ticker = r.utf8(ticker_len)?;
    require((2..=8).contains(&ticker.chars().count()), POLICY)?;
    let alias_len = r.u16be()?;
    require(!r.utf8(alias_len)?.trim().is_empty(), POLICY)?;
    require(r.u8()? <= 18, POLICY)?;
    let supply: [u8; 16] = r.bytes(16)?.try_into().map_err(|_| Refused(POLICY))?;
    require(u128::from_be_bytes(supply) != 0, POLICY)?;
    let description_len = r.u16be()?;
    r.utf8(description_len)?;
    let icon_len = r.u16be()?;
    r.utf8(icon_len)?;
    let allowlist_kind = r.u8()?;
    let allowlist_count = r.u16be()?;
    match allowlist_kind {
        0 => require(allowlist_count == 0, POLICY)?,
        1 => {
            require(allowlist_count != 0, POLICY)?;
            r.bytes(32 * allowlist_count)?;
        }
        _ => return Err(Refused(POLICY)),
    }
    // The flag says an allowlist is carried exactly when one is.
    require((flags & 4 != 0) == (allowlist_count != 0), POLICY)?;
    require(r.b.is_empty(), POLICY)?;
    Ok(TokenPolicy {
        transferable: flags & 2 != 0,
        burn_enabled: flags & 1 != 0,
    })
}

/// `moved_token_policy` and the transfer arm's use of it, on bytes already known to hash to the operation's commit:
/// they parse and the token is transferable.
pub fn lets_a_transfer_move(policy_proto: &[u8]) -> Checked<()> {
    require(parse_token_policy(policy_proto)?.transferable, "TokenNotTransferable")
}

// ── the read ────────────────────────────────────────────────────────────────────────────────────────────────────

/// `storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`: the longest successor evidence a storage node takes or answers
/// with. Not a bound of Core's predicate.
pub const MAX_EVIDENCE_BYTES: u64 = 1_048_576;
/// SPX256f's signature length: the device's signature of another length does not verify.
pub const SIG_BYTES: u64 = crate::spx::SIG_BYTES as u64;

const DECODE: &str = "the successor evidence does not decode";
const SHORT: &str = "the operation does not decode: short input";
const OVER: &str = "successor evidence longer than a storage object (the store's cap, not the predicate's)";

/// A varint at `p` before `end`, in the one form prost writes (minimal), of at most ten bytes as prost reads one.
/// Answers the value and the bytes read.
fn varint(b: &[u8], p: u64, end: u64, what: &'static str) -> Checked<(u64, u64)> {
    let mut value = 0u64;
    for i in 0..10u64 {
        require(p + i < end, what)?;
        let byte = b[(p + i) as usize];
        require(i < 9 || byte < 2, what)?;
        value |= u64::from(byte & 0x7F) << (7 * i);
        if byte < 0x80 {
            require(i == 0 || byte != 0, what)?;
            return Ok((value, i + 1));
        }
    }
    Err(Refused(what))
}

/// What the next step reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// An evidence field's key: the field after [`State::last`], or a later one where the fields between are ones
    /// the evidence may leave out (5 and 6).
    Evidence,
    /// The operation's tag.
    OpTag,
    ToDevice,
    ToGenesis,
    Amount,
    PolicyCommit,
    Terms,
    PolicyLen,
    SigLen,
    /// After a transfer's signature: the operation's end, or its authority policy and then its end.
    OpEnd,
    Reserve,
    Generation,
    /// Inside a run.
    Run,
    /// The evidence is read.
    Done,
}

/// A run of bytes nothing reads but the digests: which digests take it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    None,
    /// The carried token policy: the address, the tip, the operation digest, the cleared digest, the policy digest.
    Policy,
    /// The operation's own signature field: the address, the tip, the operation digest.
    OpSig,
    /// The entropy: the address, the tip.
    Entropy,
    /// The encapsulated part: the address, the tip.
    Encapsulated,
}

/// A transfer's authority policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tail {
    /// None declared: the operation ends after its signature field.
    Absent,
    /// `AuthorityMode::OnlineChecked`: 74 bytes after the signature field.
    OnlineChecked,
}

/// What the read has kept so far. A value not yet read is zero.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Got {
    /// The operation's tag, once read.
    pub kind: u8,
    pub embedded_parent: D32,
    pub c_dsm_plus: D32,
    pub operation_digest: D32,
    /// A transfer's digest with its signature field empty.
    pub cleared_digest: D32,
    pub to_device: D32,
    /// The value half of a transfer's amount.
    pub amount: u64,
    pub policy_commit: D32,
    /// Whether a transfer declares the `OnlineChecked` policy.
    pub online_checked: bool,
    /// Where the carried policy's bytes are, and how many.
    pub policy_at: u64,
    pub policy_len: u64,
    pub reserve_id: D32,
    pub generation: u64,
    /// Where the device's signature begins.
    pub signature_at: u64,
}

/// The read's state between two steps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// Evidence bytes read.
    pub p: u64,
    pub at: At,
    /// The last evidence field read (0 before the first).
    pub last: u8,
    /// Where the operation ends.
    pub op_end: u64,
    /// A run the position is inside: its bytes left.
    pub run: u64,
    pub run_kind: Run,
    /// `H(DSM/economic-dsm-successor-evidence/v1 ‖ 0 ‖ evidence)`.
    pub addr: Hash,
    /// `relationship_chain_tip_v2`.
    pub tip: Hash,
    /// `dsm_operation_digest`.
    pub od: Hash,
    /// The same of the transfer with its signature field empty.
    pub cleared: Hash,
    /// `H(DSM/policy ‖ 0 ‖ token_policy)`.
    pub policy: Hash,
    pub got: Got,
}

/// What one step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// An evidence field's key and length; of fields 1, 2, 3, 7 and 8, its bytes too.
    Field(u8),
    /// The operation's tag.
    OpTag(u8),
    ToDevice,
    ToGenesis,
    Amount,
    PolicyCommit,
    Terms,
    PolicyLen,
    SigLen,
    /// A transfer ends after its signature field.
    NoTail,
    /// A transfer's authority policy, and its end.
    Tail,
    Reserve,
    /// A faucet claim's generation, and its end.
    Generation,
    /// A piece of the run the position is inside; `end` when it finishes the run.
    Run {
        kind: Run,
        take: u64,
        end: bool,
    },
}

/// What the prover decides at a step: how much of a run to take before a cut (all of it when `None`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Hint {
    pub take: Option<u64>,
}

/// What the evidence's read establishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// `successor_evidence_addr`.
    pub addr: D32,
    pub embedded_parent: D32,
    /// `relationship_chain_tip_v2`, equal to the evidence's field 7.
    pub c_dsm_plus: D32,
    /// `dsm_operation_digest` of the operation as carried.
    pub operation_digest: D32,
    pub operation: Operation,
    /// Where the device's signature begins: its [`SIG_BYTES`] end the evidence. Its check is owed.
    pub signature_at: u64,
}

/// The operation the evidence carries, as far as Core reads it on this path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    Transfer {
        to_device: D32,
        /// `amount.value()`.
        amount: u64,
        policy_commit: D32,
        /// `dsm_operation_digest` of `with_cleared_signature().to_bytes()`.
        cleared_digest: D32,
        tail: Tail,
        /// Where the carried policy's bytes are, and how many: they hash to `policy_commit`. That they parse and
        /// let the token move is not the stream's to say ([`lets_a_transfer_move`]).
        policy_at: u64,
        policy_len: u64,
    },
    FaucetClaim {
        reserve_id: D32,
        generation: u64,
    },
}

fn le32(n: u64) -> [u8; 4] {
    (n as u32).to_le_bytes()
}

impl State {
    /// Before the evidence's first byte.
    pub fn start() -> Self {
        State {
            p: 0,
            at: At::Evidence,
            last: 0,
            op_end: 0,
            run: 0,
            run_kind: Run::None,
            addr: Hash::tagged(TAG_SUCCESSOR_EVIDENCE),
            tip: Hash::tagged(TAG_CHAIN_TIP),
            od: Hash::default(),
            cleared: Hash::default(),
            policy: Hash::default(),
            got: Got::default(),
        }
    }

    pub fn done(&self) -> bool {
        self.at == At::Done
    }

    /// The next step of the evidence `b`: reads `b` from the position on, and nothing before it.
    pub fn step(&mut self, b: &[u8], hint: Hint) -> Checked<Op> {
        let end = b.len() as u64;
        require(end <= MAX_EVIDENCE_BYTES, OVER)?;
        match self.at {
            At::Done => Err(Refused("the successor evidence is read")),
            At::Run => self.run_piece(b, hint),
            At::Evidence => self.evidence_field(b),
            At::OpTag => {
                let tag = self.op_bytes(b, 1)?[0];
                self.od.absorb(&[tag]);
                match tag {
                    OP_TRANSFER => {
                        self.cleared = Hash::tagged(TAG_OPERATION_DIGEST);
                        self.cleared.absorb(&[tag]);
                        self.at = At::ToDevice;
                    }
                    OP_FAUCET_CLAIM => self.at = At::Reserve,
                    _ => {
                        return Err(Refused(
                            "an operation other than a transfer or a faucet claim has no reference here",
                        ));
                    }
                }
                self.got.kind = tag;
                Ok(Op::OpTag(tag))
            }
            At::ToDevice => {
                // The decoder takes any length; `semantic_write_set` requires 32 (`MalformedRecipient`).
                self.got.to_device = self.op_fixed(b, "MalformedRecipient")?;
                self.at = At::ToGenesis;
                Ok(Op::ToDevice)
            }
            At::ToGenesis => {
                self.op_fixed::<32>(b, "expected a 32-byte field")?;
                self.at = At::Amount;
                Ok(Op::ToGenesis)
            }
            At::Amount => {
                // `dec_balance`: the value, then the locked half, which nothing on this path reads.
                let amount: [u8; 16] = self.op_fixed(b, "an operation amount is 16 bytes")?;
                let mut value = [0u8; 8];
                value.copy_from_slice(&amount[..8]);
                self.got.amount = u64::from_le_bytes(value);
                self.at = At::PolicyCommit;
                Ok(Op::Amount)
            }
            At::PolicyCommit => {
                self.got.policy_commit = self.op_fixed(b, "transfer policy_commit must be 32 bytes")?;
                self.at = At::Terms;
                Ok(Op::PolicyCommit)
            }
            At::Terms => {
                self.op_fixed::<32>(b, "expected a 32-byte field")?;
                self.at = At::PolicyLen;
                Ok(Op::Terms)
            }
            At::PolicyLen => {
                let n = self.op_len(b)?;
                self.got.policy_at = self.p;
                self.got.policy_len = n;
                self.policy = Hash::tagged(TAG_POLICY);
                self.begin(Run::Policy, n)?;
                Ok(Op::PolicyLen)
            }
            At::SigLen => {
                // The cleared operation has the field empty: its four length bytes zero, no bytes.
                let len = self.op_bytes(b, 4)?;
                let n = u64::from(u32::from_le_bytes([len[0], len[1], len[2], len[3]]));
                require(n <= self.op_end - self.p, SHORT)?;
                self.od.absorb(len);
                self.cleared.absorb(&[0; 4]);
                self.begin(Run::OpSig, n)?;
                Ok(Op::SigLen)
            }
            At::OpEnd => {
                let op = if self.p == self.op_end {
                    Op::NoTail
                } else {
                    // `AuthorityPolicy`: its tag, its mode, two 32-byte ids, each behind its length; then the end.
                    require(self.op_end - self.p >= 2, SHORT)?;
                    let head = self.op_bytes(b, 2)?;
                    let (tag, mode) = (head[0], head[1]);
                    require(tag == AUTHORITY_POLICY_TAG_V1, "unknown authority_policy tag")?;
                    require(mode <= 1, "bad authority_policy mode")?;
                    self.op_digests(head);
                    self.op_fixed::<32>(b, "authority_policy policy_id must be 32 bytes")?;
                    self.op_fixed::<32>(b, "authority_policy anchor_set_id must be 32 bytes")?;
                    require(self.p == self.op_end, "the operation does not decode: trailing bytes")?;
                    // `OfflineBearerRequired` decodes, and has no economic write set.
                    require(mode == AUTHORITY_MODE_ONLINE_CHECKED, "NoEconomicWriteSet")?;
                    self.got.online_checked = true;
                    Op::Tail
                };
                self.got.operation_digest = self.od.finalize();
                self.got.cleared_digest = self.cleared.finalize();
                self.at = At::Evidence;
                Ok(op)
            }
            At::Reserve => {
                self.got.reserve_id = self.op_fixed(b, "faucet claim: reserve_id is not 32 bytes")?;
                self.at = At::Generation;
                Ok(Op::Reserve)
            }
            At::Generation => {
                let g = self.op_bytes(b, 8)?;
                self.od.absorb(g);
                let mut generation = [0u8; 8];
                generation.copy_from_slice(g);
                self.got.generation = u64::from_le_bytes(generation);
                require(self.p == self.op_end, "the operation does not decode: trailing bytes")?;
                self.got.operation_digest = self.od.finalize();
                self.at = At::Evidence;
                Ok(Op::Generation)
            }
        }
    }

    /// `n` bytes of the operation at the position, into the address and the tip, the position after them. The
    /// operation's own digests are the caller's.
    fn op_bytes<'a>(&mut self, b: &'a [u8], n: u64) -> Checked<&'a [u8]> {
        require(n <= self.op_end - self.p, SHORT)?;
        let bytes = &b[self.p as usize..(self.p + n) as usize];
        self.addr.absorb(bytes);
        self.tip.absorb(bytes);
        self.p += n;
        Ok(bytes)
    }

    /// A field's four little-endian length bytes, into every digest of the operation: a length within the operation.
    fn op_len(&mut self, b: &[u8]) -> Checked<u64> {
        let len = self.op_bytes(b, 4)?;
        self.op_digests(len);
        let n = u64::from(u32::from_le_bytes([len[0], len[1], len[2], len[3]]));
        require(n <= self.op_end - self.p, SHORT)?;
        Ok(n)
    }

    /// Bytes of the operation into its digest, and into a transfer's cleared digest (a faucet claim has none: its
    /// stream stays as it began).
    fn op_digests(&mut self, bytes: &[u8]) {
        self.od.absorb(bytes);
        if self.got.kind == OP_TRANSFER {
            self.cleared.absorb(bytes);
        }
    }

    /// A field of exactly `N` bytes behind its length, into every digest of the operation.
    fn op_fixed<const N: usize>(&mut self, b: &[u8], what: &'static str) -> Checked<[u8; N]> {
        let n = self.op_len(b)?;
        require(n == N as u64, what)?;
        let bytes = self.op_bytes(b, n)?;
        self.op_digests(bytes);
        bytes.try_into().map_err(|_| Refused(what))
    }

    /// A run of `n` bytes begins, or, empty, has ended.
    fn begin(&mut self, kind: Run, n: u64) -> Checked<()> {
        self.run = n;
        self.run_kind = kind;
        self.at = At::Run;
        if n == 0 { self.end_run() } else { Ok(()) }
    }

    fn run_piece(&mut self, b: &[u8], hint: Hint) -> Checked<Op> {
        let take = match hint.take {
            Some(t) => t,
            None => self.run,
        };
        require(
            take >= 1 && take <= self.run,
            "a piece of a run is one of its bytes at least, and no more than are left",
        )?;
        let bytes = &b[self.p as usize..(self.p + take) as usize];
        self.addr.absorb(bytes);
        self.tip.absorb(bytes);
        match self.run_kind {
            Run::Policy => {
                self.od.absorb(bytes);
                self.cleared.absorb(bytes);
                self.policy.absorb(bytes);
            }
            Run::OpSig => self.od.absorb(bytes),
            Run::Entropy | Run::Encapsulated => {}
            Run::None => return Err(Refused("no run to take a piece of")),
        }
        self.p += take;
        self.run -= take;
        let kind = self.run_kind;
        let end = self.run == 0;
        if end {
            self.end_run()?;
        }
        Ok(Op::Run { kind, take, end })
    }

    fn end_run(&mut self) -> Checked<()> {
        match self.run_kind {
            Run::Policy => {
                // `moved_token_policy`: the carried bytes are the token's.
                require(
                    self.policy.finalize() == self.got.policy_commit,
                    "TokenPolicyNotTheToken",
                )?;
                self.at = At::SigLen;
            }
            Run::OpSig => self.at = At::OpEnd,
            Run::Entropy | Run::Encapsulated => self.at = At::Evidence,
            Run::None => return Err(Refused("no run to end")),
        }
        self.run_kind = Run::None;
        Ok(())
    }

    /// An evidence field: its key, its length, and of a 32-byte field or the device's signature its bytes.
    fn evidence_field(&mut self, b: &[u8]) -> Checked<Op> {
        let end = b.len() as u64;
        require(self.p < end, DECODE)?;
        let key = b[self.p as usize];
        // One key byte, wire type 2, a known field after the last one read, no field skipped that must be there.
        require(key & 7 == 2 && key < 0x80, DECODE)?;
        let number = key >> 3;
        let admitted = match self.last {
            4 => (5..=7).contains(&number),
            5 => (6..=7).contains(&number),
            last => number == last + 1 && number <= 8,
        };
        require(admitted, DECODE)?;
        let (len, read) = varint(b, self.p + 1, end, DECODE)?;
        let body = self.p + 1 + read;
        require(len <= end - body, DECODE)?;
        let head = &b[self.p as usize..body as usize];
        // The tip takes the entropy's length and the encapsulated part's flag also when the field is not written.
        if self.last < 5 && number > 5 {
            self.tip.absorb(&le32(0));
        }
        if self.last < 6 && number > 6 {
            self.tip.absorb(&[0]);
        }
        self.addr.absorb(head);
        self.p = body;
        self.last = number;
        match number {
            1..=3 => {
                require(len == 32, "a 32-byte field of the successor evidence is not 32 bytes")?;
                let value = self.take32(b);
                self.tip.absorb(&value);
                if number == 2 {
                    self.got.embedded_parent = value;
                }
            }
            4 => {
                // An operation that is empty is not written, and does not decode.
                require(len >= 1, DECODE)?;
                self.tip.absorb(&le32(len));
                self.od = Hash::tagged(TAG_OPERATION_DIGEST);
                self.op_end = body + len;
                self.at = At::OpTag;
            }
            5 => {
                // Entropy that is empty is not written.
                require(len >= 1, DECODE)?;
                self.tip.absorb(&le32(len));
                self.begin(Run::Entropy, len)?;
            }
            6 => {
                self.tip.absorb(&[1]);
                self.tip.absorb(&le32(len));
                self.begin(Run::Encapsulated, len)?;
            }
            7 => {
                require(len == 32, "a 32-byte field of the successor evidence is not 32 bytes")?;
                let value = self.take32(b);
                require(self.tip.finalize() == value, "CommitmentMismatch")?;
                self.got.c_dsm_plus = value;
            }
            _ => {
                // Field 8: a signature of another length does not verify, and nothing follows it.
                require(len == SIG_BYTES, "SignatureInvalid")?;
                self.got.signature_at = body;
                let sig = &b[body as usize..(body + len) as usize];
                self.addr.absorb(sig);
                self.p = body + len;
                require(self.p == end, DECODE)?;
                self.at = At::Done;
            }
        }
        Ok(Op::Field(number))
    }

    /// 32 bytes at the position, into the address.
    fn take32(&mut self, b: &[u8]) -> D32 {
        let mut value = [0u8; 32];
        value.copy_from_slice(&b[self.p as usize..self.p as usize + 32]);
        self.addr.absorb(&value);
        self.p += 32;
        value
    }

    /// What the read established, once the evidence is read.
    pub fn finish(&self) -> Checked<Summary> {
        require(self.done(), "the successor evidence is not read to its end")?;
        let g = &self.got;
        let operation = match g.kind {
            OP_TRANSFER => Operation::Transfer {
                to_device: g.to_device,
                amount: g.amount,
                policy_commit: g.policy_commit,
                cleared_digest: g.cleared_digest,
                tail: if g.online_checked {
                    Tail::OnlineChecked
                } else {
                    Tail::Absent
                },
                policy_at: g.policy_at,
                policy_len: g.policy_len,
            },
            OP_FAUCET_CLAIM => Operation::FaucetClaim {
                reserve_id: g.reserve_id,
                generation: g.generation,
            },
            _ => return Err(Refused("no operation read")),
        };
        Ok(Summary {
            addr: self.addr.finalize(),
            embedded_parent: g.embedded_parent,
            c_dsm_plus: g.c_dsm_plus,
            operation_digest: g.operation_digest,
            operation,
            signature_at: g.signature_at,
        })
    }

    /// Steps from this state until the position is `until` (a cut) or, with none, the evidence is read. A cut is
    /// where a step ends, or any byte inside a run; the device's signature field is one step from its key to the
    /// evidence's end, so no cut falls in it.
    pub fn run_to(&mut self, b: &[u8], until: Option<u64>) -> Checked<Vec<Op>> {
        let mut ops = Vec::new();
        loop {
            match until {
                Some(u) if self.p == u => return Ok(ops),
                Some(u) => require(self.p < u && !self.done(), "no cut there")?,
                None if self.done() => return Ok(ops),
                None => {}
            }
            let take = match (until, self.at) {
                (Some(u), At::Run) if u - self.p < self.run => Some(u - self.p),
                _ => None,
            };
            ops.push(self.step(b, Hint { take })?);
        }
    }
}

/// The evidence's read to its end, and of a transfer `moved_token_policy`'s parse: everything Core's check of a step
/// requires of the successor evidence's bytes but the device's signature, which is owed.
pub fn read(evidence: &[u8]) -> Checked<Summary> {
    let mut s = State::start();
    s.run_to(evidence, None)?;
    let summary = s.finish()?;
    if let Operation::Transfer {
        policy_at, policy_len, ..
    } = summary.operation
    {
        lets_a_transfer_move(&evidence[policy_at as usize..(policy_at + policy_len) as usize])?;
    }
    Ok(summary)
}

/// The device's signature in evidence [`read`] accepted.
pub fn signature<'a>(evidence: &'a [u8], summary: &Summary) -> &'a [u8] {
    &evidence[summary.signature_at as usize..]
}

/// Where a cut may fall in evidence the read accepts: after each step, and at every byte inside the runs
/// (`(first, end)`: the positions strictly between are cuts).
pub struct Cuts {
    pub steps: Vec<u64>,
    pub runs: Vec<(Run, u64, u64)>,
}

pub fn cuts(evidence: &[u8]) -> Checked<Cuts> {
    let mut s = State::start();
    let mut out = Cuts {
        steps: Vec::new(),
        runs: Vec::new(),
    };
    while !s.done() {
        let from = s.p;
        if let Op::Run { kind, .. } = s.step(evidence, Hint::default())? {
            out.runs.push((kind, from, s.p));
        }
        if !s.done() && out.steps.last() != Some(&s.p) {
            out.steps.push(s.p);
        }
    }
    Ok(out)
}

// ── the three facts, unchanged ──────────────────────────────────────────────────────────────────────────────────

/// What the register (`genesis`, `device`) signed in evidence of this summary: `substrate_signing_digest`.
pub fn signed(summary: &Summary, genesis: &D32, device: &D32) -> D32 {
    crate::econ::substrate_sign_digest(genesis, device, &summary.c_dsm_plus, &summary.operation_digest)
}

/// The evidence read, and its device's signature verified under `key` for the register: the summary and the digest
/// signed.
fn accepted(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; PK_BYTES]) -> Option<(Summary, D32)> {
    let summary = read(evidence).ok()?;
    let digest = signed(&summary, genesis, device);
    crate::spx::verifies(key, &digest, signature(evidence, &summary)).then_some((summary, digest))
}

/// `facts::successor` for evidence Core accepts as a debit's of the register (`genesis`, `device`) whose authority
/// key is `key`: a transfer to another device. `None` when Core refuses the evidence, or it is not that.
pub fn successor_fact(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; PK_BYTES]) -> Option<D32> {
    let (s, digest) = accepted(evidence, genesis, device, key)?;
    match s.operation {
        Operation::Transfer {
            to_device,
            cleared_digest,
            ..
        } if to_device != *device => Some(crate::facts::successor(
            &s.addr,
            &s.c_dsm_plus,
            &s.operation_digest,
            &cleared_digest,
            key,
            &digest,
        )),
        _ => None,
    }
}

/// `facts::credit_successor` for evidence Core accepts as a credit's: a transfer to the register's own device.
pub fn credit_successor_fact(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; PK_BYTES]) -> Option<D32> {
    let (s, digest) = accepted(evidence, genesis, device, key)?;
    match s.operation {
        Operation::Transfer {
            to_device,
            amount,
            policy_commit,
            ..
        } if to_device == *device => Some(crate::facts::credit_successor(
            &s.addr,
            &s.c_dsm_plus,
            &s.operation_digest,
            &s.embedded_parent,
            key,
            &digest,
            &to_device,
            &policy_commit,
            amount,
        )),
        _ => None,
    }
}

/// `facts::faucet_successor` for evidence Core accepts of a claim on the network's reserve
/// (`verify_credit_source`'s canonical-id rule, as `econ_final_program::faucet_successor_fact_of` holds it).
pub fn faucet_successor_fact(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; PK_BYTES]) -> Option<D32> {
    let (s, digest) = accepted(evidence, genesis, device, key)?;
    match s.operation {
        Operation::FaucetClaim { reserve_id, generation }
            if reserve_id == crate::econ::era_reserve_id(crate::facts::NETWORK) =>
        {
            Some(crate::facts::faucet_successor(
                &s.addr,
                &s.c_dsm_plus,
                &s.operation_digest,
                generation,
                key,
                &digest,
            ))
        }
        _ => None,
    }
}

/// The authority policy's length in a transfer's bytes.
pub const TAIL_BYTES: u64 = AUTHORITY_TAIL_BYTES as u64;
