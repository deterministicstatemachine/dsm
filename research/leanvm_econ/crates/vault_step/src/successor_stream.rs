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
//!   behind four little-endian length bytes, then nothing or the 74-byte authority policy; a burn (tag 5) is its
//!   amount, token id, policy commit, token policy and message, each behind four little-endian length bytes, the
//!   message UTF-8 (`get_str`); a faucet claim (tag 31) is its reserve id behind its length and its generation,
//!   eight bytes. Each decoder consumes the operation exactly, and each encoder is its decoder's inverse, so the
//!   comparison refuses nothing the decoder accepts.
//! - `dsm_operation_digest` of the operation, `substrate_signing_digest` and the device's signature (field 8), which
//!   `dsm_sphincs::verify` refuses at any length but SPX256f's 49,856 bytes. The signature check itself is returned
//!   as owed, as `econ::successor` returns it: [`Summary::signature_at`] says where its bytes are.
//! - `semantic_write_set`'s transfer arm: `moved_token_policy` (the carried policy hashes under `DSM/policy` to the
//!   operation's `policy_commit`, `parse_token_policy` accepts it, it is transferable), no `OfflineBearerRequired`
//!   policy, a recipient of 32 bytes; its burn arm: the same `moved_token_policy`, and `burn_enabled`.
//!
//! Core's predicate bounds none of the lengths read here. The one bound applied is the store's, not the predicate's:
//! [`MAX_EVIDENCE_BYTES`], `storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`, on the evidence's whole length
//! ([`State::step`] refuses longer evidence before reading it). Successor evidence reaches Core's check only as an
//! immutable object (`PeerEvidenceFetcher::immutable`), and a storage node takes none longer. Every inner length is
//! then bounded by the bytes left, as Core's decoders bound it. A stream's eleven subtree slots ([`SLOTS`]) are what
//! the address of evidence of that length needs.
//!
//! Operations other than a transfer, a burn and a faucet claim are refused with "no reference here": Core decodes them, and
//! this does not say what Core says of them.

use crate::bundle_stream::{CHUNK_END, CHUNK_START, IV, PARENT, ROOT, compress, cv_bytes};
use crate::econ::{
    AUTHORITY_MODE_ONLINE_CHECKED, AUTHORITY_POLICY_TAG_V1, AUTHORITY_TAIL_BYTES, OP_BURN, OP_CREATE_TOKEN, OP_FAUCET_CLAIM, OP_TRANSFER,
    Refused, TAG_CHAIN_TIP, TAG_OPERATION_DIGEST, TAG_POLICY, TAG_SUCCESSOR_EVIDENCE, TOKEN_CREATION_FEE, OP_SOFI_SETUP,
    OP_SOFI_VAULT_CREATE, SofiSemantic, is_sofi,
};
use crate::reference::D32;
use primitives::field::F128;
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

/// The chaining value of the whole chunks `bytes` (1,024 times a power of two of them), the first of which is chunk
/// `first` of its message: the node of BLAKE3's tree over them, never the root. `first` is a multiple of their count
/// (an aligned subtree), which is what makes them one node.
pub fn subtree_cv(bytes: &[u8], first: u64) -> [u32; 8] {
    let chunks = bytes.len() / 1024;
    assert!(bytes.len() % 1024 == 0 && chunks.is_power_of_two(), "a subtree of whole chunks");
    assert!(first % chunks as u64 == 0, "an aligned subtree");
    if chunks == 1 {
        let mut cv = IV;
        for (b, block) in bytes.chunks(64).enumerate() {
            let flags = if b == 0 { CHUNK_START } else { 0 } | if b == 15 { CHUNK_END } else { 0 };
            cv = compress(&cv, block.try_into().expect("a 64-byte block"), first, 64, flags);
        }
        cv
    } else {
        let half = bytes.len() / 2;
        let right = first + (chunks / 2) as u64;
        parent(&subtree_cv(&bytes[..half], first), &subtree_cv(&bytes[half..], right), false)
    }
}

/// What a stream that has absorbed `n` bytes (one at least) skips of `len` more that no step reads
/// (`guests/succ_seg.py`, ss_skip): the bytes `d` to its current chunk's end, and the whole chunks `q` after them that
/// end before the last of the `len` bytes. `q` is 0 when no whole chunk fits, and then nothing is skipped.
pub fn skipped(n: u64, len: u64) -> (u64, u64) {
    let d = (1024 - n % 1024) % 1024;
    let q = if len > d { (len - d - 1) / 1024 } else { 0 };
    (d, q)
}

/// The aligned subtrees [`skipped`]'s `q` chunks enter a stream as (`guests/succ_seg.py`, ss_skip's hints), the chunks
/// from `c0`: at each of `slots` levels rising, a subtree of 2^l chunks where the counter's bit l is set and it fits,
/// then at each level falling, one where it fits. Answers, for each of the 2 `slots` places, its level if a subtree
/// enters there.
pub fn subtrees(c0: u64, q: u64, slots: usize) -> Vec<Option<usize>> {
    let end = c0 + q;
    let mut c = c0;
    let mut out = vec![None; 2 * slots];
    for l in 0..slots {
        if c >> l & 1 == 1 && c + (1 << l) <= end {
            out[l] = Some(l);
            c += 1 << l;
        }
    }
    for j in 0..slots {
        let l = slots - 1 - j;
        if c + (1 << l) <= end {
            out[slots + j] = Some(l);
            c += 1 << l;
        }
    }
    assert_eq!(c, end, "the subtrees hold the chunks skipped");
    out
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

/// `moved_token_policy` and the burn arm's use of it: the bytes parse and the token's holders may burn it.
pub fn lets_a_burn_destroy(policy_proto: &[u8]) -> Checked<()> {
    require(parse_token_policy(policy_proto)?.burn_enabled, "TokenNotBurnable")
}

// ── the carried policy's parse, one step at a time ──────────────────────────────────────────────────────────────

/// The UTF-8 automaton the parse runs over a text's bytes: Rust's `str::from_utf8` (no overlong form, no surrogate,
/// nothing past U+10FFFF), with whether a character that is not `White_Space` (what `str::trim` removes) has been
/// read. States `P*` are past such a character, states `U*` before one; `REJECT` takes every byte to itself.
pub mod utf8 {
    /// Between characters (P0), or inside one with 1, 2, 3 continuation bytes to come, or after E0, ED, F0, F4.
    pub const P0: u8 = 0;
    pub const P1: u8 = 1;
    pub const P2: u8 = 2;
    pub const P3: u8 = 3;
    pub const PE0: u8 = 4;
    pub const PED: u8 = 5;
    pub const PF0: u8 = 6;
    pub const PF4: u8 = 7;
    /// Between characters, every one read so far white space; then inside a character that may yet be one of the
    /// white space characters of more than one byte (U+0085, U+00A0, U+1680, U+2000..U+200A, U+2028, U+2029,
    /// U+202F, U+205F, U+3000), after the bytes the name gives.
    pub const U0: u8 = 8;
    pub const UC2: u8 = 9;
    pub const UE1: u8 = 10;
    pub const UE19A: u8 = 11;
    pub const UE2: u8 = 12;
    pub const UE280: u8 = 13;
    pub const UE281: u8 = 14;
    pub const UE3: u8 = 15;
    pub const UE380: u8 = 16;
    pub const REJECT: u8 = 17;
    pub const STATES: usize = 18;

    /// The state after the byte `b` in the state `s`.
    pub fn next(s: u8, b: u8) -> u8 {
        let cont = (0x80..=0xBF).contains(&b);
        // A lead byte from between characters: the state its character continues in.
        let lead = |b: u8| match b {
            0x00..=0x7F => P0,
            0xC2..=0xDF => P1,
            0xE0 => PE0,
            0xE1..=0xEC | 0xEE | 0xEF => P2,
            0xED => PED,
            0xF0 => PF0,
            0xF1..=0xF3 => P3,
            0xF4 => PF4,
            _ => REJECT,
        };
        match s {
            P0 => lead(b),
            P1 if cont => P0,
            P2 if cont => P1,
            P3 if cont => P2,
            PE0 if (0xA0..=0xBF).contains(&b) => P1,
            PED if (0x80..=0x9F).contains(&b) => P1,
            PF0 if (0x90..=0xBF).contains(&b) => P2,
            PF4 if (0x80..=0x8F).contains(&b) => P2,
            U0 => match b {
                0x09..=0x0D | 0x20 => U0,
                0xC2 => UC2,
                0xE1 => UE1,
                0xE2 => UE2,
                0xE3 => UE3,
                _ => lead(b),
            },
            UC2 if b == 0x85 || b == 0xA0 => U0,
            UC2 if cont => P0,
            UE1 if b == 0x9A => UE19A,
            UE1 if cont => P1,
            UE19A if b == 0x80 => U0,
            UE19A if cont => P0,
            UE2 if b == 0x80 => UE280,
            UE2 if b == 0x81 => UE281,
            UE2 if cont => P1,
            UE280 if (0x80..=0x8A).contains(&b) || b == 0xA8 || b == 0xA9 || b == 0xAF => U0,
            UE280 if cont => P0,
            UE281 if b == 0x9F => U0,
            UE281 if cont => P0,
            UE3 if b == 0x80 => UE380,
            UE3 if cont => P1,
            UE380 if b == 0x80 => U0,
            UE380 if cont => P0,
            _ => REJECT,
        }
    }

    /// A text that is valid UTF-8 ends between characters.
    pub fn complete(s: u8) -> bool {
        s == P0 || s == U0
    }

    /// The bytes in classes of equal columns of [`next`]: each byte's class, and each class's column.
    pub fn classes() -> ([u8; 256], Vec<[u8; STATES]>) {
        let column = |b: u8| -> [u8; STATES] { std::array::from_fn(|s| next(s as u8, b)) };
        let mut cols: Vec<[u8; STATES]> = Vec::new();
        let mut class = [0u8; 256];
        for b in 0..=255u8 {
            let c = column(b);
            let k = cols.iter().position(|x| *x == c).unwrap_or_else(|| {
                cols.push(c);
                cols.len() - 1
            });
            class[b as usize] = k as u8;
        }
        (class, cols)
    }
}

/// The signer keys a policy names, at most 16: each key's fingerprint, `F(r) + g^len r^65536` with `F(r)` the
/// key's bytes in order as Horner's polynomial at `r`, the first cell of the policy commit, and `len` its length.
/// Two keys of different bytes give different polynomials of degree at most 65,536, so their fingerprints at the
/// commit (fixed by the policy's bytes, these keys among them) differ but with probability 2^-112.
pub const MAX_SIGNERS: usize = 16;

/// The parse's own state, from the policy's length on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parse {
    /// Where the policy ends.
    pub end: u64,
    pub flags: u8,
    /// Signer keys still to read.
    pub keys_left: u8,
    /// The UTF-8 automaton's state ([`utf8`]) in a text.
    pub dfa: u8,
    /// Characters of the text read (its bytes that are not continuation bytes).
    pub chars: u64,
    /// The key being read: its length, and its Horner sum so far.
    pub key_len: u64,
    pub acc: F128,
    /// The fingerprints of the keys read, the latest first, zero where none.
    pub prints: [F128; MAX_SIGNERS],
}

impl Default for Parse {
    fn default() -> Self {
        let z = F128::new(0, 0);
        Parse { end: 0, flags: 0, keys_left: 0, dfa: 0, chars: 0, key_len: 0, acc: z, prints: [z; MAX_SIGNERS] }
    }
}

/// A key's fingerprint from its Horner sum and its length, at the challenge `r`.
pub fn fingerprint(acc: F128, len: u64, r: F128) -> F128 {
    let mut r16 = r;
    for _ in 0..16 {
        r16 = r16.square();
    }
    acc + crate::program::gp(len) * r16
}

/// The key's Horner sum `acc` after the bytes `b` at `r`, a 16-byte chunk at a time, each chunk the cell of its bytes
/// and the last zero-padded. A piece of a key that does not end it is whole chunks, so the sum of the key's pieces is
/// the sum of the key.
pub fn key_sum(acc: F128, r: F128, b: &[u8]) -> F128 {
    b.chunks(16).fold(acc, |a, chunk| {
        let mut c = [0u8; 16];
        c[..chunk.len()].copy_from_slice(chunk);
        a * r + crate::program::cell(&c)
    })
}

/// The challenge: the policy commit's first cell.
pub fn challenge(policy_commit: &D32) -> F128 {
    crate::program::cell(&policy_commit[..16])
}

// ── the read ────────────────────────────────────────────────────────────────────────────────────────────────────

/// `storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`: the longest successor evidence a storage node takes or answers
/// with. Not a bound of Core's predicate.
pub const MAX_EVIDENCE_BYTES: u64 = 1_048_576;
/// SPX256f's signature length: the device's signature of another length does not verify.
pub const SIG_BYTES: u64 = crate::spx::SIG_BYTES as u64;

const DECODE: &str = "the successor evidence does not decode";
const SHORT: &str = "the operation does not decode: short input";
/// Research build: `EscrowKind::decode`'s refusal.
const TERMS: &str = "the escrow vault creation's terms is not canonical";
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
    /// A burn's token id's length.
    TokenIdLen,
    /// A burn's message's length.
    MsgLen,
    /// The carried policy (`parse_token_policy`): its wrapper's key and length and the blob's version, kind, class,
    /// flags and rule.
    PolHead,
    /// All at creation: the creator (64 bytes nothing reads here), the threshold and the signer count.
    PolRule,
    /// A signer key's length.
    PolKey,
    /// The ticker's length.
    PolTicker,
    /// The alias's length.
    PolAlias,
    /// The decimals, the supply, the description's length.
    PolDec,
    /// The icon's length.
    PolIcon,
    /// The allowlist's kind and count.
    PolAllow,
    /// A creation's fee (eight bytes, little-endian) and its name's length.
    Fee,
    /// A creation's symbol's length.
    SymbolLen,
    /// A creation's decimals and its metadata flag, and with the flag set the metadata's length.
    DecMeta,
    /// Research build: a SoFi operation's head, one step: a setup's body; a market vault creation's preimage,
    /// record, market policy, funded commits and its funding policies' count; an escrow vault creation's preimage,
    /// record, and its terms' length, class, token and external commitment.
    SofiHead,
    /// Research build: signed escrow terms' branch count; one branch; the rest of computed escrow terms. The terms'
    /// last step also reads the funding policies' count.
    SofiBranches,
    SofiBranch,
    SofiComputed,
}

/// A run of bytes nothing reads but the digests: which digests take it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    None,
    /// The carried token policy: the address, the tip, the operation digest, the policy digest.
    Policy,
    /// The operation's own signature field: the address, the tip, the operation digest.
    OpSig,
    /// The entropy: the address, the tip.
    Entropy,
    /// The encapsulated part: the address, the tip.
    Encapsulated,
    /// A burn's token id: the address, the tip, the operation digest.
    TokenId,
    /// A burn's message, UTF-8: the address, the tip, the operation digest.
    Message,
    /// Parts of the carried policy, each taken by the address, the tip, the operation digest and the policy digest:
    /// a signer key, the ticker, the alias, the description, the icon (each but the key UTF-8), the allowlist's ids.
    Key,
    Ticker,
    Alias,
    Description,
    Icon,
    Ids,
    /// A creation's name, symbol and metadata (each UTF-8, `get_str`): the address, the tip, the operation digest.
    Name,
    Symbol,
    Meta,
}

impl Run {
    /// Whether the run's bytes are the carried policy's.
    pub fn in_policy(self) -> bool {
        matches!(self, Run::Policy | Run::Key | Run::Ticker | Run::Alias | Run::Description | Run::Icon | Run::Ids)
    }

    /// Whether the parse reads the run's bytes one at a time: the UTF-8 automaton's (a text) or the fingerprint's
    /// (a key).
    pub fn read_bytewise(self) -> bool {
        matches!(
            self,
            Run::Key | Run::Ticker | Run::Alias | Run::Description | Run::Icon | Run::Message | Run::Name | Run::Symbol | Run::Meta
        )
    }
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
    pub to_device: D32,
    pub to_genesis: D32,
    /// The value half of a transfer's or a burn's amount, or of a creation's initial supply.
    pub amount: u64,
    pub policy_commit: D32,
    /// Whether a transfer declares the `OnlineChecked` policy, and its policy id and anchor set id.
    pub online_checked: bool,
    pub authority_ids: (D32, D32),
    /// Where the carried policy's bytes are, and how many.
    pub policy_at: u64,
    pub policy_len: u64,
    /// Where a burn's message's bytes are, and how many.
    pub message_at: u64,
    pub message_len: u64,
    pub reserve_id: D32,
    pub generation: u64,
    /// Where the device's signature begins.
    pub signature_at: u64,
    /// Research build: a SoFi operation's semantic, once its head is read; the funded commits whose policies are
    /// still to come after the one being read (`policy_commit`), in order.
    pub sofi: Option<SofiSemantic>,
    pub sofi_values: crate::econ::SofiValues,
    /// The head's span in the evidence.
    pub sofi_span: (usize, usize),
    pub sofi_next: Vec<D32>,
    /// Research build: an escrow vault creation's terms while they are read: where they end, the object all three
    /// of the genesis state's slots name (which they must be), the branches still to read, and the last branch's
    /// label (`EscrowTerms::decode`'s ascending order).
    pub terms_end: u64,
    pub terms_slot: D32,
    pub branches_left: u32,
    pub last_label: Vec<u8>,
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
    /// `H(DSM/policy ‖ 0 ‖ token_policy)`.
    pub policy: Hash,
    pub got: Got,
    pub parse: Parse,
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
    /// A burn's token id's length.
    TokenIdLen,
    /// A burn's message's length.
    MsgLen,
    /// A part of the carried policy that is not a run.
    PolicyPart,
    /// A part of a creation that is not a run: its fee and its name's length, its symbol's length, its decimals and
    /// metadata flag (and the metadata's length).
    CreatePart,
    /// Research build: a SoFi operation's head, and its escrow terms' parts.
    SofiHead,
    SofiTerms,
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
        to_genesis: D32,
        /// `amount.value()`.
        amount: u64,
        policy_commit: D32,
        tail: Tail,
        /// Of `OnlineChecked`, its policy id and anchor set id (zero when none is declared).
        authority_ids: (D32, D32),
        /// Where the carried policy's bytes are, and how many: they hash to `policy_commit`. That they parse and
        /// let the token move is not the stream's to say ([`lets_a_transfer_move`]).
        policy_at: u64,
        policy_len: u64,
    },
    Burn {
        /// `amount.value()`.
        amount: u64,
        policy_commit: D32,
        /// Where the carried policy's bytes are, and how many ([`lets_a_burn_destroy`]).
        policy_at: u64,
        policy_len: u64,
        /// Where the message's bytes are, and how many: they are UTF-8 (`get_str`; [`read`]'s check).
        message_at: u64,
        message_len: u64,
    },
    FaucetClaim {
        reserve_id: D32,
        generation: u64,
    },
    /// `CreateToken`: the token created (its policy commit) and its initial supply's value half. Its fee is the
    /// protocol's and its supply not zero (the read refuses otherwise: `semantic_write_set`'s CreateToken arm); its
    /// name, symbol and metadata are UTF-8 (`get_str`).
    CreateToken {
        policy_commit: D32,
        supply: u64,
    },
    /// Research build: a SoFi setup, market vault creation or escrow vault creation: what the read states of it for
    /// the step (`econ::SofiSemantic`). Its funding policies hash to the funded commits, parse and are transferable
    /// (`funded_tokens_permitted`); its own signature is read as operation bytes and not verified (a peer's check
    /// does not verify it).
    Sofi {
        semantic: SofiSemantic,
        /// What the read states of the head for the step (`econ::sofi_values`); its fact names `values.x`.
        values: crate::econ::SofiValues,
        /// Where the head lies in the evidence: its first byte and the byte after it.
        span: (usize, usize),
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
            policy: Hash::default(),
            got: Got::default(),
            parse: Parse::default(),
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
                    OP_TRANSFER => self.at = At::ToDevice,
                    OP_BURN => self.at = At::Amount,
                    OP_FAUCET_CLAIM => self.at = At::Reserve,
                    OP_CREATE_TOKEN => self.at = At::TokenIdLen,
                    t if is_sofi(t) => self.at = At::SofiHead,
                    _ => {
                        return Err(Refused(
                            "an operation other than a transfer, a burn, a faucet claim or a creation has no reference here",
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
                self.got.to_genesis = self.op_fixed(b, "expected a 32-byte field")?;
                self.at = At::Amount;
                Ok(Op::ToGenesis)
            }
            At::Amount => {
                // `dec_balance`: the value, then the locked half, which nothing on this path reads.
                let amount: [u8; 16] = self.op_fixed(b, "an operation amount is 16 bytes")?;
                let mut value = [0u8; 8];
                value.copy_from_slice(&amount[..8]);
                self.got.amount = u64::from_le_bytes(value);
                self.at = if self.got.kind == OP_BURN { At::TokenIdLen } else { At::PolicyCommit };
                Ok(Op::Amount)
            }
            At::PolicyCommit => {
                self.got.policy_commit = self.op_fixed(b, "transfer policy_commit must be 32 bytes")?;
                self.at = match self.got.kind {
                    OP_BURN => At::PolicyLen,
                    OP_CREATE_TOKEN => At::Fee,
                    _ => At::Terms,
                };
                Ok(Op::PolicyCommit)
            }
            At::TokenIdLen => {
                // A burn's token id, or a creation's.
                let n = self.op_len(b)?;
                self.begin(Run::TokenId, n)?;
                Ok(Op::TokenIdLen)
            }
            At::MsgLen => {
                let n = self.op_len(b)?;
                self.got.message_at = self.p;
                self.got.message_len = n;
                self.parse.dfa = utf8::U0;
                self.parse.chars = 0;
                self.begin(Run::Message, n)?;
                Ok(Op::MsgLen)
            }
            At::Terms => {
                self.op_fixed::<32>(b, "expected a 32-byte field")?;
                self.at = At::PolicyLen;
                Ok(Op::Terms)
            }
            At::PolicyLen => {
                let n = self.op_len(b)?;
                // `parse_token_policy` takes no empty policy.
                require(n != 0, POLICY)?;
                self.got.policy_at = self.p;
                self.got.policy_len = n;
                self.policy = Hash::tagged(TAG_POLICY);
                self.parse = Parse { end: self.p + n, ..Parse::default() };
                self.at = At::PolHead;
                Ok(Op::PolicyLen)
            }
            At::PolHead => {
                // `0a`, the blob's minimal length (of at most three bytes: a longer one is past the policy), the
                // blob to the policy's end, not empty; then version 3, kind 0, class 0, the flags, the rule.
                let key = self.pol_bytes(b, 1)?[0];
                require(key == 0x0a, POLICY)?;
                let end = self.parse.end;
                let (len, read) = varint(b, self.p, end, POLICY)?;
                require(read <= 3, POLICY)?;
                self.pol_bytes(b, read)?;
                require(len >= 1 && len == end - self.p, POLICY)?;
                let h = self.pol_bytes(b, 5)?;
                let (version, kind, class, flags, rule) = (h[0], h[1], h[2], h[3], h[4]);
                require(version == 3 && kind == 0 && class == 0 && flags & !7 == 0, POLICY)?;
                self.parse.flags = flags;
                self.at = match rule {
                    0 => At::PolRule,
                    1 => At::PolTicker,
                    _ => return Err(Refused(POLICY)),
                };
                Ok(Op::PolicyPart)
            }
            At::PolRule => {
                let r = self.pol_bytes(b, 66)?;
                let (threshold, count) = (r[64], r[65]);
                require((1..=16).contains(&count) && threshold >= 1 && threshold <= count, POLICY)?;
                self.parse.keys_left = count;
                self.at = At::PolKey;
                Ok(Op::PolicyPart)
            }
            At::PolKey => {
                let n = self.pol_u16(b)?;
                require(n != 0, POLICY)?;
                self.parse.key_len = n;
                self.parse.acc = F128::new(0, 0);
                self.pol_run(Run::Key, n)?;
                Ok(Op::PolicyPart)
            }
            At::PolTicker => {
                let n = u64::from(self.pol_bytes(b, 1)?[0]);
                self.text(Run::Ticker, n)?;
                Ok(Op::PolicyPart)
            }
            At::PolAlias => {
                let n = self.pol_u16(b)?;
                self.text(Run::Alias, n)?;
                Ok(Op::PolicyPart)
            }
            At::PolDec => {
                let d = self.pol_bytes(b, 17)?;
                require(d[0] <= 18 && d[1..].iter().any(|&x| x != 0), POLICY)?;
                let n = self.pol_u16(b)?;
                self.text(Run::Description, n)?;
                Ok(Op::PolicyPart)
            }
            At::PolIcon => {
                let n = self.pol_u16(b)?;
                self.text(Run::Icon, n)?;
                Ok(Op::PolicyPart)
            }
            At::PolAllow => {
                let kind = self.pol_bytes(b, 1)?[0];
                let count = self.pol_u16(b)?;
                match kind {
                    0 => require(count == 0, POLICY)?,
                    1 => require(count != 0, POLICY)?,
                    _ => return Err(Refused(POLICY)),
                }
                require((self.parse.flags & 4 != 0) == (count != 0), POLICY)?;
                // The ids end the blob: nothing follows them.
                require(self.parse.end - self.p == 32 * count, POLICY)?;
                self.pol_run(Run::Ids, 32 * count)?;
                Ok(Op::PolicyPart)
            }
            At::SigLen => {
                let n = self.op_len(b)?;
                self.begin(Run::OpSig, n)?;
                Ok(Op::SigLen)
            }
            At::SofiHead => {
                // The head's bytes, from the operation's tag on, which the read states by their digest.
                let head_at = self.p - 1;
                let semantic = match self.got.kind {
                    OP_SOFI_SETUP => {
                        let s = crate::econ::sofi_setup_body(self.op_field(b)?)?;
                        self.at = At::SigLen;
                        s
                    }
                    OP_SOFI_VAULT_CREATE => {
                        let (preimage, creation, market) = (self.op_field(b)?, self.op_field(b)?, self.op_field(b)?);
                        let fa = self.op_fixed::<32>(b, "the operation does not decode: a funded commit is 32 bytes")?;
                        let fb = self.op_fixed::<32>(b, "the operation does not decode: a funded commit is 32 bytes")?;
                        let (s, policied) = crate::econ::sofi_vault_head(preimage, creation, market, &fa, &fb)?;
                        self.funding(b, policied)?;
                        s
                    }
                    _ => {
                        let (preimage, creation) = (self.op_field(b)?, self.op_field(b)?);
                        let state = crate::econ::vault_preimage(preimage)?;
                        let (vault_id, root, amount_a, amount_b) = crate::econ::vault_creation(creation)?;
                        let n = self.op_len(b)?;
                        self.got.terms_end = self.p + n;
                        self.policy = Hash::tagged(crate::econ::NS_ESCROW_TERMS);
                        let head = self.terms_bytes(b, 68)?;
                        let class = u16::from_be_bytes([head[0], head[1]]);
                        let schema = u16::from_be_bytes([head[2], head[3]]);
                        let token: D32 = head[4..36].try_into().expect("32 bytes");
                        let terms_kind = match (class, schema) {
                            (crate::econ::CLASS_ESCROW_TERMS, 1) => {
                                self.at = At::SofiBranches;
                                1
                            }
                            (crate::econ::CLASS_COMPUTED_ESCROW_TERMS, 2) => {
                                self.at = At::SofiComputed;
                                2
                            }
                            _ => return Err(Refused(TERMS)),
                        };
                        // All three slots name one object, the terms (checked against them where they end).
                        require(
                            state.fee_policy == state.market_policy && state.release_policy == state.market_policy,
                            "the carried terms are not the object all three of the genesis state's slots name",
                        )?;
                        self.got.terms_slot = state.market_policy;
                        SofiSemantic {
                            kind: crate::econ::SofiKind::Escrow,
                            owner_genesis: state.owner_genesis,
                            owner_device: state.owner_device,
                            position: state.create_position,
                            vault_id,
                            root,
                            state,
                            amount_a,
                            amount_b,
                            token_a: token,
                            token_b: [0; 32],
                            terms_kind,
                        }
                    }
                };
                // The head's rules whose bytes it holds, and what the read states of it for the step.
                let head = &b[head_at as usize..self.p as usize];
                crate::econ::sofi_head_checks(&semantic, head)?;
                self.got.sofi = Some(semantic);
                self.got.sofi_values = crate::econ::sofi_values(head);
                self.got.sofi_span = (head_at as usize, self.p as usize);
                Ok(Op::SofiHead)
            }
            At::SofiBranches => {
                let n = self.terms_bytes(b, 4)?;
                let n = u32::from_be_bytes([n[0], n[1], n[2], n[3]]);
                require((1..=crate::econ::ESCROW_MAX_BRANCHES).contains(&n), TERMS)?;
                self.got.branches_left = n;
                self.got.last_label = Vec::new();
                self.at = At::SofiBranch;
                Ok(Op::SofiTerms)
            }
            At::SofiBranch => {
                let l = self.terms_u32(b)?;
                require((1..=crate::econ::ESCROW_MAX_OUTCOME_BYTES).contains(&l), TERMS)?;
                let label = self.terms_bytes(b, u64::from(l))?.to_vec();
                // Labels strictly ascending (byte order, a prefix first).
                require(self.got.last_label.is_empty() || self.got.last_label < label, TERMS)?;
                self.got.last_label = label;
                let signers = self.terms_u32(b)?;
                require((1..=crate::econ::ESCROW_MAX_SIGNERS).contains(&signers), TERMS)?;
                let mut last: Option<Vec<u8>> = None;
                for _ in 0..signers {
                    let k = self.terms_bytes(b, 70)?.to_vec();
                    require(k[..6] == [0, 2, 0, 0, 0, 64], TERMS)?;
                    require(last.as_ref().is_none_or(|l| *l < k), TERMS)?;
                    last = Some(k);
                }
                self.terms_bytes(b, 64)?;
                self.got.branches_left -= 1;
                if self.got.branches_left == 0 {
                    self.terms_done(b)?;
                }
                Ok(Op::SofiTerms)
            }
            At::SofiComputed => {
                let t = self.terms_bytes(b, 64)?;
                let _ = t;
                let a = self.terms_bytes(b, 70)?.to_vec();
                let k = self.terms_bytes(b, 70)?.to_vec();
                require(a[..6] == [0, 2, 0, 0, 0, 64] && k[..6] == [0, 2, 0, 0, 0, 64] && a != k, TERMS)?;
                self.terms_bytes(b, 64)?;
                require(self.terms_u32(b)? == 3, TERMS)?;
                for label in crate::econ::COMPUTED_LABELS {
                    require(self.terms_u32(b)? == label.len() as u32, TERMS)?;
                    require(self.terms_bytes(b, label.len() as u64)? == label, TERMS)?;
                    self.terms_bytes(b, 64)?;
                }
                self.terms_done(b)?;
                Ok(Op::SofiTerms)
            }
            At::Fee => {
                let f = self.op_bytes(b, 8)?;
                self.od.absorb(f);
                let mut fee = [0u8; 8];
                fee.copy_from_slice(f);
                // `semantic_write_set`'s CreateToken arm, in its order: a supply, then the protocol's fee.
                require(self.got.amount != 0, "NoEconomicWriteSet")?;
                require(u64::from_le_bytes(fee) == TOKEN_CREATION_FEE, "CreationFeeNotTheProtocols")?;
                let n = self.op_len(b)?;
                self.op_text(Run::Name, n)?;
                Ok(Op::CreatePart)
            }
            At::SymbolLen => {
                let n = self.op_len(b)?;
                self.op_text(Run::Symbol, n)?;
                Ok(Op::CreatePart)
            }
            At::DecMeta => {
                let d = self.op_bytes(b, 2)?;
                self.od.absorb(d);
                match d[1] {
                    0 => self.at = At::SigLen,
                    1 => {
                        let n = self.op_len(b)?;
                        self.op_text(Run::Meta, n)?;
                    }
                    _ => return Err(Refused("the operation does not decode: bad opt flag")),
                }
                Ok(Op::CreatePart)
            }
            At::OpEnd => {
                let op = if self.p == self.op_end {
                    Op::NoTail
                } else {
                    // A creation and the SoFi operations end with their signature field.
                    require(
                        self.got.kind != OP_CREATE_TOKEN && !is_sofi(self.got.kind),
                        "the operation does not decode: trailing bytes",
                    )?;
                    // `AuthorityPolicy`: its tag, its mode, two 32-byte ids, each behind its length; then the end.
                    require(self.op_end - self.p >= 2, SHORT)?;
                    let head = self.op_bytes(b, 2)?;
                    let (tag, mode) = (head[0], head[1]);
                    require(tag == AUTHORITY_POLICY_TAG_V1, "unknown authority_policy tag")?;
                    require(mode <= 1, "bad authority_policy mode")?;
                    self.od.absorb(head);
                    let id = self.op_fixed::<32>(b, "authority_policy policy_id must be 32 bytes")?;
                    let anchors = self.op_fixed::<32>(b, "authority_policy anchor_set_id must be 32 bytes")?;
                    self.got.authority_ids = (id, anchors);
                    require(self.p == self.op_end, "the operation does not decode: trailing bytes")?;
                    // `OfflineBearerRequired` decodes, and has no economic write set.
                    require(mode == AUTHORITY_MODE_ONLINE_CHECKED, "NoEconomicWriteSet")?;
                    self.got.online_checked = true;
                    Op::Tail
                };
                self.got.operation_digest = self.od.finalize();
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

    /// A field's four little-endian length bytes, into the operation digest: a length within the operation.
    fn op_len(&mut self, b: &[u8]) -> Checked<u64> {
        let len = self.op_bytes(b, 4)?;
        self.od.absorb(len);
        let n = u64::from(u32::from_le_bytes([len[0], len[1], len[2], len[3]]));
        require(n <= self.op_end - self.p, SHORT)?;
        Ok(n)
    }

    /// Research build: `n` bytes of escrow terms at the position, into the digests that take them (the terms' own
    /// address's inner digest among them).
    fn terms_bytes<'a>(&mut self, b: &'a [u8], n: u64) -> Checked<&'a [u8]> {
        require(n <= self.got.terms_end.saturating_sub(self.p), TERMS)?;
        let bytes = self.op_bytes(b, n)?;
        self.od.absorb(bytes);
        self.policy.absorb(bytes);
        Ok(bytes)
    }

    fn terms_u32(&mut self, b: &[u8]) -> Checked<u32> {
        let x = self.terms_bytes(b, 4)?;
        Ok(u32::from_be_bytes([x[0], x[1], x[2], x[3]]))
    }

    /// Research build: escrow terms read to their last byte: nothing left of them, their address the object the
    /// genesis state's slots name; then the funding policies (the terms' token's, unless pre-rooted).
    fn terms_done(&mut self, b: &[u8]) -> Checked<()> {
        require(self.p == self.got.terms_end, TERMS)?;
        let inner = self.policy.finalize();
        let addr = crate::reference::h(crate::econ::TAG_STORAGE_OBJECT, &[crate::econ::NS_ESCROW_TERMS, &inner]);
        require(addr == self.got.terms_slot, "the carried terms are not the object all three of the genesis state's slots name")?;
        let token = self.got.sofi.as_ref().map(|s| s.token_a).unwrap_or_default();
        self.funding(b, crate::econ::carried_policy_commits(&[token]))
    }

    /// Research build: a creation's funding policies' count, exactly the funded commits not pre-rooted
    /// (`funded_tokens_permitted`); then the first one's policy, or the operation's signature field.
    fn funding(&mut self, b: &[u8], policied: Vec<D32>) -> Checked<()> {
        let count = self.op_bytes(b, 4)?;
        self.od.absorb(count);
        let n = u64::from(u32::from_le_bytes([count[0], count[1], count[2], count[3]]));
        require(n == policied.len() as u64, "FundingPoliciesNotTheFundedTokens")?;
        match policied.split_first() {
            None => self.at = At::SigLen,
            Some((first, rest)) => {
                self.got.policy_commit = *first;
                self.got.sofi_next = rest.to_vec();
                self.at = At::PolicyLen;
            }
        }
        Ok(())
    }

    /// A field of any length behind its length, into the operation digest.
    fn op_field<'a>(&mut self, b: &'a [u8]) -> Checked<&'a [u8]> {
        let n = self.op_len(b)?;
        let bytes = self.op_bytes(b, n)?;
        self.od.absorb(bytes);
        Ok(bytes)
    }

    /// A field of exactly `N` bytes behind its length, into the operation digest.
    fn op_fixed<const N: usize>(&mut self, b: &[u8], what: &'static str) -> Checked<[u8; N]> {
        let n = self.op_len(b)?;
        require(n == N as u64, what)?;
        let bytes = self.op_bytes(b, n)?;
        self.od.absorb(bytes);
        bytes.try_into().map_err(|_| Refused(what))
    }

    /// `n` bytes of the carried policy at the position, into the four digests that take them.
    fn pol_bytes<'a>(&mut self, b: &'a [u8], n: u64) -> Checked<&'a [u8]> {
        require(n <= self.parse.end - self.p, POLICY)?;
        let bytes = self.op_bytes(b, n)?;
        self.od.absorb(bytes);
        self.policy.absorb(bytes);
        Ok(bytes)
    }

    fn pol_u16(&mut self, b: &[u8]) -> Checked<u64> {
        let v = self.pol_bytes(b, 2)?;
        Ok(u64::from(v[0]) << 8 | u64::from(v[1]))
    }

    /// A run of `n` bytes of the policy, within it.
    fn pol_run(&mut self, kind: Run, n: u64) -> Checked<()> {
        require(n <= self.parse.end - self.p, POLICY)?;
        self.begin(kind, n)
    }

    /// A text of `n` bytes of the policy: the automaton begins.
    fn text(&mut self, kind: Run, n: u64) -> Checked<()> {
        self.parse.dfa = utf8::U0;
        self.parse.chars = 0;
        self.pol_run(kind, n)
    }

    /// A text of `n` bytes of the operation (a creation's name, symbol or metadata): the automaton begins.
    fn op_text(&mut self, kind: Run, n: u64) -> Checked<()> {
        self.parse.dfa = utf8::U0;
        self.parse.chars = 0;
        self.begin(kind, n)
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
            k if k.in_policy() => {
                self.od.absorb(bytes);
                self.policy.absorb(bytes);
            }
            Run::OpSig | Run::TokenId | Run::Message | Run::Name | Run::Symbol | Run::Meta => self.od.absorb(bytes),
            Run::Entropy | Run::Encapsulated => {}
            _ => return Err(Refused("no run to take a piece of")),
        }
        match self.run_kind {
            Run::Key => {
                require(
                    take == self.run || take % 16 == 0,
                    "a piece of a signer key that does not end it is whole 16-byte chunks",
                )?;
                self.parse.acc = key_sum(self.parse.acc, challenge(&self.got.policy_commit), bytes);
            }
            k if k.read_bytewise() => {
                for &x in bytes {
                    self.parse.dfa = utf8::next(self.parse.dfa, x);
                    if k == Run::Ticker && !(0x80..=0xBF).contains(&x) {
                        self.parse.chars += 1;
                    }
                }
            }
            _ => {}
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
            Run::Policy => return Err(Refused("the carried policy is read in its parts")),
            Run::Key => {
                let r = challenge(&self.got.policy_commit);
                let f = fingerprint(self.parse.acc, self.parse.key_len, r);
                require(self.parse.prints.iter().all(|x| *x != f), POLICY)?;
                self.parse.prints.rotate_right(1);
                self.parse.prints[0] = f;
                self.parse.keys_left -= 1;
                self.at = if self.parse.keys_left == 0 { At::PolTicker } else { At::PolKey };
            }
            Run::Ticker => {
                require(utf8::complete(self.parse.dfa) && (2..=8).contains(&self.parse.chars), POLICY)?;
                self.at = At::PolAlias;
            }
            Run::Alias => {
                // Not blank under `str::trim`: a character that is not white space was read.
                require(self.parse.dfa == utf8::P0, POLICY)?;
                self.at = At::PolDec;
            }
            Run::Description => {
                require(utf8::complete(self.parse.dfa), POLICY)?;
                self.at = At::PolIcon;
            }
            Run::Icon => {
                require(utf8::complete(self.parse.dfa), POLICY)?;
                self.at = At::PolAllow;
            }
            Run::Ids => {
                // The policy's end. `moved_token_policy`: the carried bytes are the token's; then the transfer
                // arm's `transferable`, the burn arm's `burn_enabled`.
                require(self.policy.finalize() == self.got.policy_commit, "TokenPolicyNotTheToken")?;
                if is_sofi(self.got.kind) {
                    // `funded_tokens_permitted`: the funded token's policy, transferable (`check_market_leg_permitted`);
                    // then the next funded token's, or the operation's own signature field.
                    require(self.parse.flags & 2 != 0, "FundedTokenNotPermitted")?;
                    if self.got.sofi_next.is_empty() {
                        self.at = At::SigLen;
                    } else {
                        self.got.policy_commit = self.got.sofi_next.remove(0);
                        self.at = At::PolicyLen;
                    }
                } else if self.got.kind == OP_BURN {
                    require(self.parse.flags & 1 != 0, "TokenNotBurnable")?;
                    self.at = At::MsgLen;
                } else {
                    require(self.parse.flags & 2 != 0, "TokenNotTransferable")?;
                    self.at = At::SigLen;
                }
            }
            Run::OpSig => self.at = At::OpEnd,
            Run::TokenId => self.at = if self.got.kind == OP_CREATE_TOKEN { At::Amount } else { At::PolicyCommit },
            Run::Name | Run::Symbol | Run::Meta => {
                require(utf8::complete(self.parse.dfa), "the operation does not decode: string")?;
                self.at = match self.run_kind {
                    Run::Name => At::SymbolLen,
                    Run::Symbol => At::DecMeta,
                    _ => At::SigLen,
                };
            }
            Run::Message => {
                // A burn ends with its message, a string (`get_str`: UTF-8).
                require(utf8::complete(self.parse.dfa), "the operation does not decode: string")?;
                require(self.p == self.op_end, "the operation does not decode: trailing bytes")?;
                self.got.operation_digest = self.od.finalize();
                self.at = At::Evidence;
            }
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
                to_genesis: g.to_genesis,
                amount: g.amount,
                policy_commit: g.policy_commit,
                tail: if g.online_checked {
                    Tail::OnlineChecked
                } else {
                    Tail::Absent
                },
                authority_ids: g.authority_ids,
                policy_at: g.policy_at,
                policy_len: g.policy_len,
            },
            OP_BURN => Operation::Burn {
                amount: g.amount,
                policy_commit: g.policy_commit,
                policy_at: g.policy_at,
                policy_len: g.policy_len,
                message_at: g.message_at,
                message_len: g.message_len,
            },
            OP_FAUCET_CLAIM => Operation::FaucetClaim {
                reserve_id: g.reserve_id,
                generation: g.generation,
            },
            OP_CREATE_TOKEN => Operation::CreateToken { policy_commit: g.policy_commit, supply: g.amount },
            t if is_sofi(t) => Operation::Sofi {
                semantic: g.sofi.ok_or(Refused("no operation read"))?,
                values: g.sofi_values,
                span: g.sofi_span,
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

/// The evidence's read to its end, a burn's message's UTF-8 (`get_str`), and of a transfer or a burn
/// `moved_token_policy`'s parse and the flag its arm reads: everything Core's check of a step requires of the
/// successor evidence's bytes but the device's signature, which is owed.
pub fn read(evidence: &[u8]) -> Checked<Summary> {
    let mut s = State::start();
    s.run_to(evidence, None)?;
    let summary = s.finish()?;
    let at = |o: u64, n: u64| &evidence[o as usize..(o + n) as usize];
    match summary.operation {
        Operation::Transfer { policy_at, policy_len, .. } => lets_a_transfer_move(at(policy_at, policy_len))?,
        Operation::Burn { policy_at, policy_len, message_at, message_len, .. } => {
            require(std::str::from_utf8(at(message_at, message_len)).is_ok(), "the operation does not decode: string")?;
            lets_a_burn_destroy(at(policy_at, policy_len))?;
        }
        Operation::FaucetClaim { .. } | Operation::CreateToken { .. } | Operation::Sofi { .. } => {}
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

/// What a debit's successor fact states of the operation: its recipient (zero for a burn), its token, its amount and
/// its kind (`facts::KIND_*`). `None` for an operation that is no debit of the register's device.
pub fn debit_of(op: &Operation, device: &D32) -> Option<crate::facts::Debit> {
    match *op {
        Operation::Transfer { to_device, to_genesis, amount, policy_commit, tail, .. } if to_device != *device => {
            Some(crate::facts::Debit {
                to_device,
                to_genesis,
                policy_commit,
                amount,
                kind: match tail {
                    Tail::Absent => crate::facts::KIND_TRANSFER,
                    Tail::OnlineChecked => crate::facts::KIND_ONLINE_CHECKED,
                },
            })
        }
        Operation::Burn { amount, policy_commit, .. } => Some(crate::facts::Debit {
            to_device: [0; 32],
            to_genesis: [0; 32],
            policy_commit,
            amount,
            kind: crate::facts::KIND_BURN,
        }),
        _ => None,
    }
}

/// `facts::successor` for evidence Core accepts as a debit's of the register (`genesis`, `device`) whose authority
/// key is `key`: a transfer to another device, or a burn. `None` when Core refuses the evidence, or it is not that.
pub fn successor_fact(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; PK_BYTES]) -> Option<D32> {
    let (s, digest) = accepted(evidence, genesis, device, key)?;
    let d = debit_of(&s.operation, device)?;
    Some(crate::facts::successor(&s.addr, &s.c_dsm_plus, &s.operation_digest, key, &digest, &d))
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

/// Research build: `facts::sofi_successor` for evidence Core accepts as the register's SoFi setup or vault creation.
pub fn sofi_successor_fact(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; PK_BYTES]) -> Option<D32> {
    let (s, digest) = accepted(evidence, genesis, device, key)?;
    match s.operation {
        Operation::Sofi { values, .. } => {
            Some(crate::facts::sofi_successor(&s.addr, &s.c_dsm_plus, &s.operation_digest, key, &digest, &values.x))
        }
        _ => None,
    }
}

/// Research build: `facts::create_successor` for evidence Core accepts as the register's creation of a token.
pub fn create_successor_fact(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; PK_BYTES]) -> Option<D32> {
    let (s, digest) = accepted(evidence, genesis, device, key)?;
    match s.operation {
        Operation::CreateToken { policy_commit, supply } => Some(crate::facts::create_successor(
            &s.addr,
            &s.c_dsm_plus,
            &s.operation_digest,
            key,
            &digest,
            &policy_commit,
            supply,
        )),
        _ => None,
    }
}

// ── provenance.rs verify_genesis_release: the anchored policy ──────────────────────────────────────────────────

/// What `verify_genesis_release` establishes of the anchored policy of a creation's commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchoredPolicy {
    pub creator_genesis: D32,
    pub creator_device: D32,
    /// The genesis supply, which fits a `u64`.
    pub supply: u64,
}

/// `verify_genesis_release` on the bytes the store answers for `policy_commit` (`anchored_policy_bytes`, a fetch by
/// the commit, at most a storage object long): they re-hash to the commit, parse (`parse_token_policy`), release
/// all at creation, admit their own creator's device to issuance (`admits_issuance_to`: the allowlist empty or naming
/// it), and their genesis supply fits a `u64`. The creator compared with the register, and the supply with the
/// credit, are the caller's (the fact names them). ERA's own commit is answered from Core's bytes, which release
/// through the reserve and so never pass here.
pub fn anchored_policy(policy: &[u8], policy_commit: &D32) -> Checked<AnchoredPolicy> {
    require(policy.len() as u64 <= MAX_EVIDENCE_BYTES, OVER)?;
    let mut hash = Hash::tagged(TAG_POLICY);
    hash.absorb(policy);
    require(hash.finalize() == *policy_commit, "policy bytes do not re-hash to the token's policy commit")?;
    parse_token_policy(policy)?;
    // The parse holds the layout; read the fields it walked.
    let (_, rest) = policy.split_first().ok_or(Refused(POLICY))?;
    let (_, read) = varint(rest, 0, rest.len() as u64, POLICY)?;
    let blob = &rest[read as usize..];
    require(blob[4] == 0, "the token's release rule does not release its supply at creation")?;
    let creator_genesis: D32 = blob[5..37].try_into().map_err(|_| Refused(POLICY))?;
    let creator_device: D32 = blob[37..69].try_into().map_err(|_| Refused(POLICY))?;
    let mut at = 69 + 1;
    let count = usize::from(blob[at]);
    at += 1;
    for _ in 0..count {
        at += 2 + (usize::from(blob[at]) << 8 | usize::from(blob[at + 1]));
    }
    at += 1 + usize::from(blob[at]);
    at += 2 + (usize::from(blob[at]) << 8 | usize::from(blob[at + 1]));
    at += 1;
    let supply = u128::from_be_bytes(blob[at..at + 16].try_into().map_err(|_| Refused(POLICY))?);
    at += 16;
    at += 2 + (usize::from(blob[at]) << 8 | usize::from(blob[at + 1]));
    at += 2 + (usize::from(blob[at]) << 8 | usize::from(blob[at + 1]));
    let kind = blob[at];
    let ids = &blob[at + 3..];
    if kind == 1 {
        require(
            ids.chunks(32).any(|id| id == creator_device),
            "the token's recipient allowlist does not name its creator",
        )?;
    }
    let supply = u64::try_from(supply).map_err(|_| Refused("the genesis supply exceeds what one balance can hold"))?;
    Ok(AnchoredPolicy { creator_genesis, creator_device, supply })
}

/// `facts::anchored_policy` of the bytes [`anchored_policy`] accepts for `policy_commit`.
pub fn anchored_policy_fact(policy: &[u8], policy_commit: &D32) -> Option<D32> {
    let a = anchored_policy(policy, policy_commit).ok()?;
    Some(crate::facts::anchored_policy(policy_commit, &a.creator_genesis, &a.creator_device, a.supply))
}

/// The authority policy's length in a transfer's bytes.
pub const TAIL_BYTES: u64 = AUTHORITY_TAIL_BYTES as u64;
