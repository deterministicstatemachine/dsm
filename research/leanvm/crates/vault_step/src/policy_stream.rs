//! A token policy read as a stream (research build): Core's `parse_token_policy` and `parse_token_policy_blob`
//! (`economic/token_policy.rs`) and the `DSM/policy` hash `moved_token_policy` (`economic/write_set.rs`) takes of the
//! same bytes, one field at a time from a state that can be cut between any two steps and at any byte inside a
//! field of the policy's own length (a signer's key, the ticker, the alias, the description, the icon, the
//! allowlist), so the read can span several proofs, each continuing from the state the previous one ended in. It
//! stands beside `successor_stream::parse_token_policy`, which reads the bytes whole; a test holds the two, and
//! Core's recorded verdict, equal on every kept policy at every cut.
//!
//! What Core does with the bytes, and so what a step here does:
//!
//! - `TokenPolicyV3::decode`, then `encode_to_vec() == policy_proto`. The message has one field,
//!   `bytes policy_bytes = 1`: the bytes that survive the comparison are `0a`, the blob's length as prost writes one
//!   (minimal) and the blob, or nothing at all when the blob is empty; an empty blob does not parse.
//! - `parse_token_policy_blob`'s `Reader`, check for check: the version (3), the kind (0), the supply class (0), the
//!   flags (no bit but 1, 2, 4), the release rule (0 or 1). Of rule 0 `creator_and_signers`: 64 bytes, the
//!   threshold, the signer count (1 to 16, the threshold 1 to the count), then each key behind its two length bytes
//!   (big-endian, not zero), no key twice. The ticker behind one length byte, UTF-8, 2 to 8 characters. The alias
//!   behind two, UTF-8, not blank under `str::trim` (`char::is_whitespace`: the Unicode White_Space property). The
//!   decimals (at most 18), the genesis supply (16 bytes, not zero). The description and the icon, each behind two
//!   length bytes, UTF-8. The allowlist's kind and count: kind 0 with count 0, or kind 1 with a count that is not
//!   zero and that many 32-byte ids; the flag 4 set exactly when ids are carried. Then the blob's end.
//!
//! The state between two steps is bounded whatever the policy's length:
//!
//! - of text, the UTF-8 automaton's state ([`utf8`]: which bytes may follow inside the character begun, and, of the
//!   few characters that are white space, whether the bytes so far still spell one) and one number: the ticker's
//!   characters so far, or whether the alias has had a character that is not white space;
//! - of the signer set, how many keys are read and are left, the stream hashing the key being read, and the digest
//!   of each key read. Core compares the keys' bytes (`signers.contains(&pk)`); a state that keeps no key compares
//!   their BLAKE3 digests, which are equal for equal keys and, for two keys that differ, equal only by a BLAKE3
//!   collision, the same assumption under which the policy's commit names its bytes;
//! - the `DSM/policy` stream.
//!
//! Core's parse bounds none of the lengths but by their own bytes (one for the ticker, two for a key, the alias, the
//! description, the icon and the allowlist's count): the longest blob it reads is 3,342,670 bytes. The one bound
//! applied here that is not the parse's is the store's: [`MAX_POLICY_BYTES`], `storage_object::
//! MAX_IMMUTABLE_PAYLOAD_BYTES`, on the policy's whole length ([`State::step`] refuses a longer one before reading
//! it). A transfer carries its policy inside successor evidence, which is an immutable object, and a storage node
//! takes none longer; a policy published on its own is an immutable object too.

use crate::econ::{Refused, TAG_POLICY};
use crate::reference::D32;
use crate::successor_stream::Hash;

type Checked<T> = Result<T, Refused>;

fn require(holds: bool, what: &'static str) -> Checked<()> {
    if holds { Ok(()) } else { Err(Refused(what)) }
}

/// `storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`: the longest object a storage node takes or answers with, and so
/// the longest policy a transfer's evidence carries. Not a bound of Core's parse.
pub const MAX_POLICY_BYTES: u64 = 1_048_576;

/// `MAX_POLICY_SIGNERS`.
pub const MAX_SIGNERS: usize = 16;

const POLICY: &str = "TokenPolicyDoesNotParse";
const OVER: &str = "a token policy longer than a storage object (the store's cap, not the parse's)";

// ── UTF-8, characters and white space ───────────────────────────────────────────────────────────────────────────

/// The automaton that reads text a byte at a time: `String::from_utf8`'s rule (the shortest form of each code
/// point, no surrogate, nothing past U+10FFFF), where each character ends, and whether the character ended is one
/// `char::is_whitespace` holds (U+0009 to U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029,
/// U+202F, U+205F, U+3000).
pub mod utf8 {
    /// Between two characters: where text begins, and where it may end.
    pub const ACCEPT: u8 = 0;
    /// One continuation byte ends the character, which is not white space.
    pub const TAIL_1: u8 = 1;
    /// Two continuation bytes end it.
    pub const TAIL_2: u8 = 2;
    /// After `E0`: `A0..=BF`, then one more (a shorter form is refused).
    pub const E0: u8 = 3;
    /// After `ED`: `80..=9F`, then one more (a surrogate is refused).
    pub const ED: u8 = 4;
    /// After `F0`: `90..=BF`, then two more (a shorter form is refused).
    pub const F0: u8 = 5;
    /// After `F1..=F3`: three continuation bytes.
    pub const TAIL_3: u8 = 6;
    /// After `F4`: `80..=8F`, then two more (nothing past U+10FFFF).
    pub const F4: u8 = 7;
    /// After `C2`: U+0085 and U+00A0 are white space.
    pub const C2: u8 = 8;
    /// After `E1`: U+1680 is `E1 9A 80`.
    pub const E1: u8 = 9;
    pub const E1_9A: u8 = 10;
    /// After `E2`: U+2000 to U+200A, U+2028, U+2029 and U+202F are `E2 80 ..`, U+205F is `E2 81 9F`.
    pub const E2: u8 = 11;
    pub const E2_80: u8 = 12;
    pub const E2_81: u8 = 13;
    /// After `E3`: U+3000 is `E3 80 80`.
    pub const E3: u8 = 14;
    pub const E3_80: u8 = 15;
    /// A byte that may not follow: the text is not UTF-8, whatever follows.
    pub const DEAD: u8 = 16;
    pub const STATES: usize = 17;

    /// What a byte does.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Next {
        pub state: u8,
        /// The byte ends a character.
        pub ends: bool,
        /// The byte ends a character that is not white space.
        pub not_white_space: bool,
    }

    /// Inside a character, or past text that is not UTF-8.
    const fn to(state: u8) -> Next {
        Next {
            state,
            ends: false,
            not_white_space: false,
        }
    }

    /// The byte ends a character, white space when `white`.
    const fn ended(white: bool) -> Next {
        Next {
            state: ACCEPT,
            ends: true,
            not_white_space: !white,
        }
    }

    /// The state after `byte` in `state`.
    pub const fn next(state: u8, byte: u8) -> Next {
        let continues = byte >= 0x80 && byte <= 0xBF;
        match state {
            ACCEPT => match byte {
                0x09..=0x0D | 0x20 => ended(true),
                0x00..=0x7F => ended(false),
                0xC2 => to(C2),
                0xC3..=0xDF => to(TAIL_1),
                0xE0 => to(E0),
                0xE1 => to(E1),
                0xE2 => to(E2),
                0xE3 => to(E3),
                0xE4..=0xEC | 0xEE | 0xEF => to(TAIL_2),
                0xED => to(ED),
                0xF0 => to(F0),
                0xF1..=0xF3 => to(TAIL_3),
                0xF4 => to(F4),
                _ => to(DEAD),
            },
            TAIL_1 if continues => ended(false),
            TAIL_2 if continues => to(TAIL_1),
            TAIL_3 if continues => to(TAIL_2),
            E0 if byte >= 0xA0 && continues => to(TAIL_1),
            ED if continues && byte <= 0x9F => to(TAIL_1),
            F0 if byte >= 0x90 && continues => to(TAIL_2),
            F4 if continues && byte <= 0x8F => to(TAIL_2),
            C2 if continues => ended(byte == 0x85 || byte == 0xA0),
            E1 if byte == 0x9A => to(E1_9A),
            E1 if continues => to(TAIL_1),
            E1_9A if continues => ended(byte == 0x80),
            E2 if byte == 0x80 => to(E2_80),
            E2 if byte == 0x81 => to(E2_81),
            E2 if continues => to(TAIL_1),
            E2_80 if continues => ended(byte <= 0x8A || byte == 0xA8 || byte == 0xA9 || byte == 0xAF),
            E2_81 if continues => ended(byte == 0x9F),
            E3 if byte == 0x80 => to(E3_80),
            E3 if continues => to(TAIL_1),
            E3_80 if continues => ended(byte == 0x80),
            _ => to(DEAD),
        }
    }
}

// ── the read ────────────────────────────────────────────────────────────────────────────────────────────────────

/// What the next step reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// The wrapper's key and the blob's length.
    Wrapper,
    /// The version, the kind, the supply class, the flags and the release rule.
    Header,
    /// A device-created policy's creator (64 bytes), its threshold and its signer count.
    Creator,
    /// A signer key's two length bytes.
    SignerLen,
    /// The ticker's length byte.
    TickerLen,
    /// The alias's two length bytes.
    AliasLen,
    /// The decimals and the genesis supply.
    Numbers,
    DescriptionLen,
    IconLen,
    /// The allowlist's kind and count.
    Allowlist,
    /// Inside a run.
    Run,
    /// The blob is read to its end.
    End,
}

/// A run of the policy's own length: what its bytes are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    None,
    /// A signer's key: hashed, to tell it from the keys before it.
    Signer,
    /// Text of 2 to 8 characters.
    Ticker,
    /// Text that is not blank.
    Alias,
    /// Text.
    Description,
    Icon,
    /// The allowlist's ids, 32 bytes each: nothing reads them but the commit.
    Allowlist,
}

/// The read's state between two steps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// Policy bytes read.
    pub p: u64,
    pub at: At,
    /// Where the blob ends (0 before the wrapper is read).
    pub end: u64,
    /// A run the position is inside: its bytes left.
    pub run: u64,
    pub run_kind: Run,
    /// The flags byte (0 before it is read).
    pub flags: u8,
    /// Signer keys still to read, and read.
    pub signers_left: u8,
    pub signers_read: u8,
    /// Inside text: the automaton's state ([`utf8`]).
    pub utf8: u8,
    /// Inside the ticker its characters so far; inside the alias 1 once a character that is not white space is
    /// read; 0 otherwise.
    pub count: u32,
    /// `H(DSM/policy ‖ 0 ‖ policy)`.
    pub commit: Hash,
    /// Inside a signer's key: BLAKE3 of its bytes so far.
    pub signer: Hash,
    /// The digest of each key read, in order; zero past them.
    pub signers: [D32; MAX_SIGNERS],
}

/// What one step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Wrapper,
    Header,
    Creator,
    SignerLen,
    TickerLen,
    AliasLen,
    Numbers,
    DescriptionLen,
    IconLen,
    Allowlist,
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

/// What the policy's read establishes: its commit, and the two fields `semantic_write_set` reads of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parsed {
    /// `H(DSM/policy ‖ 0 ‖ policy)`: `moved_token_policy`'s `derived`.
    pub commit: D32,
    pub transferable: bool,
    pub burn_enabled: bool,
}

/// A length as prost writes one (minimal), of at most ten bytes as prost reads one, at `p` before `end`: the value
/// and the bytes read.
fn varint(b: &[u8], p: u64, end: u64) -> Checked<(u64, u64)> {
    let mut value = 0u64;
    for i in 0..10u64 {
        require(p + i < end, POLICY)?;
        let byte = b[(p + i) as usize];
        require(i < 9 || byte < 2, POLICY)?;
        value |= u64::from(byte & 0x7F) << (7 * i);
        if byte < 0x80 {
            require(i == 0 || byte != 0, POLICY)?;
            return Ok((value, i + 1));
        }
    }
    Err(Refused(POLICY))
}

impl State {
    /// Before the policy's first byte.
    pub fn start() -> Self {
        State {
            p: 0,
            at: At::Wrapper,
            end: 0,
            run: 0,
            run_kind: Run::None,
            flags: 0,
            signers_left: 0,
            signers_read: 0,
            utf8: utf8::ACCEPT,
            count: 0,
            commit: Hash::tagged(TAG_POLICY),
            signer: Hash::default(),
            signers: [D32::default(); MAX_SIGNERS],
        }
    }

    pub fn done(&self) -> bool {
        self.at == At::End
    }

    /// `n` bytes of the blob at the position (`Reader::bytes`: within the blob, or the blob is truncated), into the
    /// commit, the position after them.
    fn bytes<'a>(&mut self, b: &'a [u8], n: u64) -> Checked<&'a [u8]> {
        require(n <= self.end - self.p, POLICY)?;
        let bytes = &b[self.p as usize..(self.p + n) as usize];
        self.commit.absorb(bytes);
        self.p += n;
        Ok(bytes)
    }

    /// `Reader::u16be`.
    fn u16be(&mut self, b: &[u8]) -> Checked<u64> {
        let s = self.bytes(b, 2)?;
        Ok(u64::from(s[0]) << 8 | u64::from(s[1]))
    }

    /// A run of `n` bytes begins: they are within the blob (`Reader::bytes`). Empty, it has ended.
    fn begin(&mut self, kind: Run, n: u64) -> Checked<()> {
        require(n <= self.end - self.p, POLICY)?;
        self.run = n;
        self.run_kind = kind;
        self.at = At::Run;
        self.utf8 = utf8::ACCEPT;
        self.count = 0;
        if n == 0 { self.end_run() } else { Ok(()) }
    }

    /// The next step of the policy `b`: reads `b` from the position on, and nothing before it.
    pub fn step(&mut self, b: &[u8], hint: Hint) -> Checked<Op> {
        let total = b.len() as u64;
        require(total <= MAX_POLICY_BYTES, OVER)?;
        match self.at {
            At::End => Err(Refused("the token policy is read")),
            At::Run => self.run_piece(b, hint),
            At::Wrapper => {
                // The canonical `TokenPolicyV3` of a blob that is not empty: the key, the minimal length, the blob
                // and nothing after it.
                require(total >= 1 && b[0] == 0x0a, POLICY)?;
                let (len, read) = varint(b, 1, total)?;
                let body = 1 + read;
                require(len >= 1 && len == total - body, POLICY)?;
                self.commit.absorb(&b[..body as usize]);
                self.p = body;
                self.end = total;
                self.at = At::Header;
                Ok(Op::Wrapper)
            }
            At::Header => {
                let h = self.bytes(b, 5)?;
                require(h[0] == 3 && h[1] == 0 && h[2] == 0, POLICY)?;
                require(h[3] & !7 == 0, POLICY)?;
                self.flags = h[3];
                self.at = match h[4] {
                    0 => At::Creator,
                    1 => At::TickerLen,
                    _ => return Err(Refused(POLICY)),
                };
                Ok(Op::Header)
            }
            At::Creator => {
                let c = self.bytes(b, 66)?;
                let (threshold, count) = (c[64], c[65]);
                require((1..=MAX_SIGNERS).contains(&usize::from(count)), POLICY)?;
                require(threshold >= 1 && threshold <= count, POLICY)?;
                self.signers_left = count;
                self.at = At::SignerLen;
                Ok(Op::Creator)
            }
            At::SignerLen => {
                let n = self.u16be(b)?;
                require(n != 0, POLICY)?;
                self.signer = Hash::default();
                self.begin(Run::Signer, n)?;
                Ok(Op::SignerLen)
            }
            At::TickerLen => {
                let n = u64::from(self.bytes(b, 1)?[0]);
                self.begin(Run::Ticker, n)?;
                Ok(Op::TickerLen)
            }
            At::AliasLen => {
                let n = self.u16be(b)?;
                self.begin(Run::Alias, n)?;
                Ok(Op::AliasLen)
            }
            At::Numbers => {
                let n = self.bytes(b, 17)?;
                require(n[0] <= 18, POLICY)?;
                require(n[1..].iter().any(|&x| x != 0), POLICY)?;
                self.at = At::DescriptionLen;
                Ok(Op::Numbers)
            }
            At::DescriptionLen => {
                let n = self.u16be(b)?;
                self.begin(Run::Description, n)?;
                Ok(Op::DescriptionLen)
            }
            At::IconLen => {
                let n = self.u16be(b)?;
                self.begin(Run::Icon, n)?;
                Ok(Op::IconLen)
            }
            At::Allowlist => {
                let a = self.bytes(b, 3)?;
                let (kind, count) = (a[0], u64::from(a[1]) << 8 | u64::from(a[2]));
                match kind {
                    0 => require(count == 0, POLICY)?,
                    1 => require(count != 0, POLICY)?,
                    _ => return Err(Refused(POLICY)),
                }
                // The flag says ids are carried exactly when they are.
                require((self.flags & 4 != 0) == (count != 0), POLICY)?;
                // The ids are within the blob and end it: nothing follows them.
                require(32 * count == self.end - self.p, POLICY)?;
                self.begin(Run::Allowlist, 32 * count)?;
                Ok(Op::Allowlist)
            }
        }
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
        self.commit.absorb(bytes);
        match self.run_kind {
            Run::Signer => self.signer.absorb(bytes),
            Run::Ticker | Run::Alias | Run::Description | Run::Icon => {
                for &byte in bytes {
                    let next = utf8::next(self.utf8, byte);
                    self.utf8 = next.state;
                    match self.run_kind {
                        Run::Ticker => self.count += u32::from(next.ends),
                        Run::Alias if next.not_white_space => self.count = 1,
                        _ => {}
                    }
                }
                // `String::from_utf8`.
                require(self.utf8 != utf8::DEAD, POLICY)?;
            }
            Run::Allowlist => {}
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
        // Text ends between two characters (`String::from_utf8`).
        let text = matches!(self.run_kind, Run::Ticker | Run::Alias | Run::Description | Run::Icon);
        require(!text || self.utf8 == utf8::ACCEPT, POLICY)?;
        match self.run_kind {
            Run::Signer => {
                // `signers.contains(&pk)`, by the keys' digests.
                let digest = self.signer.finalize();
                let read = usize::from(self.signers_read);
                require(!self.signers[..read].contains(&digest), POLICY)?;
                self.signers[read] = digest;
                self.signer = Hash::default();
                self.signers_read += 1;
                self.signers_left -= 1;
                self.at = if self.signers_left == 0 {
                    At::TickerLen
                } else {
                    At::SignerLen
                };
            }
            Run::Ticker => {
                // `ticker.chars().count()` is 2 to 8.
                require((2..=8).contains(&self.count), POLICY)?;
                self.at = At::AliasLen;
            }
            Run::Alias => {
                // `alias.trim().is_empty()` is refused: some character is not white space.
                require(self.count != 0, POLICY)?;
                self.at = At::Numbers;
            }
            Run::Description => self.at = At::IconLen,
            Run::Icon => self.at = At::Allowlist,
            Run::Allowlist => {
                // The blob is consumed exactly.
                require(self.p == self.end, POLICY)?;
                self.at = At::End;
            }
            Run::None => return Err(Refused("no run to end")),
        }
        self.run_kind = Run::None;
        self.utf8 = utf8::ACCEPT;
        self.count = 0;
        Ok(())
    }

    /// What the read established, once the policy is read.
    pub fn finish(&self) -> Checked<Parsed> {
        require(self.done(), "the token policy is not read to its end")?;
        Ok(Parsed {
            commit: self.commit.finalize(),
            transferable: self.flags & 2 != 0,
            burn_enabled: self.flags & 1 != 0,
        })
    }

    /// Steps from this state until the position is `until` (a cut) or, with none, the policy is read. A cut is
    /// where a step ends, or any byte inside a run.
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

/// The policy's read to its end: Core's `moved_token_policy` for the commit the bytes hash to.
pub fn read(policy: &[u8]) -> Checked<Parsed> {
    let mut s = State::start();
    s.run_to(policy, None)?;
    s.finish()
}

/// `facts::policy` of bytes the read accepts; `None` of bytes it refuses.
pub fn fact(policy: &[u8]) -> Option<D32> {
    match read(policy) {
        Ok(p) => Some(crate::facts::policy(&p.commit, p.transferable, p.burn_enabled)),
        Err(Refused(_)) => None,
    }
}

/// Where a cut may fall in a policy the read accepts: after each step, and at every byte inside the runs
/// (`(kind, first, end)`: the positions strictly between are cuts).
pub struct Cuts {
    pub steps: Vec<u64>,
    pub runs: Vec<(Run, u64, u64)>,
}

pub fn cuts(policy: &[u8]) -> Checked<Cuts> {
    let mut s = State::start();
    let mut out = Cuts {
        steps: Vec::new(),
        runs: Vec::new(),
    };
    while !s.done() {
        let from = s.p;
        if let Op::Run { kind, .. } = s.step(policy, Hint::default())? {
            out.runs.push((kind, from, s.p));
        }
        if !s.done() && out.steps.last() != Some(&s.p) {
            out.steps.push(s.p);
        }
    }
    Ok(out)
}
