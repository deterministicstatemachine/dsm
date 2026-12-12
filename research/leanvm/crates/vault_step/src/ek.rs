//! The per-step ephemeral-key chain (whitepaper §11.1), as Core checks it in a peer acceptance
//! (`economic/peer_acceptance.rs` `resolve_expected_prev_pk`), without its walk.
//!
//! Each device keeps one chain per relationship. A step `EkCertStepV1` names its key, the relationship
//! tip `h_n` it was made at, its predecessor by address (absent at the relationship's first step), and
//! its authority: the predecessor key's signature over `H(DSM/ek-cert ‖ ek_pk ‖ h_n)`, the AK's at the
//! first step.
//!
//! Core finds a predecessor key by a held record or by fetching back to the AK. Here the keys a register
//! has authenticated are a set, each key bound to its signer device, its relationship and the step that
//! certified it (`(signer, relationship, step address) → key`), and a step is taken in only from a predecessor
//! already in the set under the same signer and relationship (or from the AK at a first step), once, forward.
//! Nothing is fetched behind the set, and nothing is searched: a predecessor is named by its address.

use crate::econ::Refused;
use crate::reference::{h, D32};
use crate::spx;

pub const TAG_EK_CERT: &[u8] = b"DSM/ek-cert";
pub const TAG_EK_CERT_STEP: &[u8] = b"DSM/ek-cert-step/v1";
pub const TAG_SMT_KEY: &[u8] = b"DSM/smt-key";

/// `compute_smt_key`: the relationship of two devices, the lower id first.
pub fn relationship(a: &D32, b: &D32) -> D32 {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    h(TAG_SMT_KEY, &[lo, hi])
}

type Checked<T> = Result<T, Refused>;

fn require(holds: bool, what: &'static str) -> Checked<()> {
    if holds { Ok(()) } else { Err(Refused(what)) }
}

/// One field of a protobuf message in the one form `prost` writes: a length-delimited field's bytes, or a
/// varint (whose value no check here reads).
pub(crate) enum Field<'a> {
    Bytes(&'a [u8]),
    Varint,
}

fn varint(bytes: &[u8], what: &'static str) -> Checked<(u64, usize)> {
    let mut value = 0u64;
    let mut read = 0;
    loop {
        let byte = *bytes.get(read).ok_or(Refused(what))?;
        require(read < 10, what)?;
        // prost's decode_varint: the tenth byte carries bit 63 only.
        require(read < 9 || byte < 0x02, what)?;
        value |= u64::from(byte & 0x7F) << (7 * read);
        read += 1;
        if byte & 0x80 == 0 {
            // Minimal: a varint ends in a nonzero byte, unless it is the one byte of a zero.
            require(byte != 0 || read == 1, what)?;
            return Ok((value, read));
        }
    }
}

/// The fields of a message whose fields are length-delimited or varints, ascending, none repeated: the
/// form a message Core decodes and re-encodes to its own bytes is in.
pub(crate) fn fields<'a>(mut bytes: &'a [u8], what: &'static str) -> Checked<Vec<(u32, Field<'a>)>> {
    let mut out: Vec<(u32, Field<'a>)> = Vec::new();
    while !bytes.is_empty() {
        let (key, read) = varint(bytes, what)?;
        bytes = &bytes[read..];
        let number = u32::try_from(key >> 3).map_err(|_| Refused(what))?;
        require(number != 0, what)?;
        if let Some((last, _)) = out.last() {
            require(number > *last, what)?;
        }
        match key & 7 {
            2 => {
                let (length, read) = varint(bytes, what)?;
                let length = usize::try_from(length).map_err(|_| Refused(what))?;
                let (value, rest) = bytes[read..].split_at_checked(length).ok_or(Refused(what))?;
                out.push((number, Field::Bytes(value)));
                bytes = rest;
            }
            0 => {
                let (_, read) = varint(bytes, what)?;
                out.push((number, Field::Varint));
                bytes = &bytes[read..];
            }
            _ => return Err(Refused(what)),
        }
    }
    Ok(out)
}

pub(crate) fn bytes_field<'a>(fields: &[(u32, Field<'a>)], number: u32, what: &'static str) -> Checked<Option<&'a [u8]>> {
    match fields.iter().find(|(n, _)| *n == number) {
        None => Ok(None),
        Some((_, Field::Bytes(value))) => Ok(Some(value)),
        Some((_, Field::Varint)) => Err(Refused(what)),
    }
}

/// A proto3 `bytes` field that is not optional: absent when empty, never written empty.
pub(crate) fn plain_bytes<'a>(fields: &[(u32, Field<'a>)], number: u32, what: &'static str) -> Checked<&'a [u8]> {
    match bytes_field(fields, number, what)? {
        None => Ok(&[]),
        Some(value) => {
            require(!value.is_empty(), what)?;
            Ok(value)
        }
    }
}

pub(crate) fn known(fields: &[(u32, Field<'_>)], allowed: &[u32], what: &'static str) -> Checked<()> {
    require(fields.iter().all(|(n, _)| allowed.contains(n)), what)
}

fn d32(bytes: &[u8], what: &'static str) -> Checked<D32> {
    bytes.try_into().map_err(|_| Refused(what))
}

pub fn key(bytes: &[u8], what: &'static str) -> Checked<[u8; spx::PK_BYTES]> {
    bytes.try_into().map_err(|_| Refused(what))
}

/// `ek_cert_step_addr`: `H(DSM/ek-cert-step/v1 ‖ bytes)`, the address a step is named by.
pub fn step_addr(bytes: &[u8]) -> D32 {
    h(TAG_EK_CERT_STEP, &[bytes])
}

/// `derive_ek_cert_hash`: what a certificate signs, `H(DSM/ek-cert ‖ ek_pk ‖ h_n)`.
pub fn cert_hash(ek_pk: &[u8], h_n: &D32) -> D32 {
    h(TAG_EK_CERT, &[ek_pk, h_n])
}

/// An ordinary `EkCertStepV1`: certified by its predecessor key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step<'a> {
    pub addr: D32,
    pub ek_pk: [u8; spx::PK_BYTES],
    pub cert: &'a [u8],
    pub h_n: D32,
    pub prior: Option<D32>,
}

/// Decode a step's bytes as Core does: canonical (decode and re-encode give the bytes), the key, `h_n`
/// 32 bytes, a prior address 32 bytes when present. A restart step (DSM Amendment A20) is refused here:
/// its authority is two AK signatures over a restart statement, not proven yet.
pub fn step(bytes: &[u8]) -> Checked<Step<'_>> {
    const WHAT: &str = "an EK step is not an ordinary canonical EkCertStepV1";
    let f = fields(bytes, WHAT)?;
    require(bytes_field(&f, 5, WHAT)?.is_none(), "a restart EK step is not proven yet")?;
    known(&f, &[1, 2, 3, 4], WHAT)?;
    let ek_pk = key(plain_bytes(&f, 1, WHAT)?, "an EK step's key is not an SPX256f key")?;
    let cert = bytes_field(&f, 2, WHAT)?.ok_or(Refused("an EK step carries no authority"))?;
    let h_n = d32(plain_bytes(&f, 3, WHAT)?, "an EK step's h_n is not 32 bytes")?;
    let prior = bytes_field(&f, 4, WHAT)?
        .map(|p| d32(p, "an EK step's prior address is not 32 bytes"))
        .transpose()?;
    Ok(Step { addr: step_addr(bytes), ek_pk, cert, h_n, prior })
}

/// The keys a register has authenticated: `(signer, relationship, addr) → key`, insert-only. A step's key enters
/// only when its predecessor's key is already here under the same signer and relationship (or is the signer's AK at
/// a first step) and the certificate verifies under it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Keys {
    entries: std::collections::BTreeMap<(D32, D32, D32), [u8; spx::PK_BYTES]>,
}

impl Keys {
    /// The key certified by `signer`'s step at `addr` on `relationship`, when it is authenticated.
    pub fn get(&self, signer: &D32, relationship: &D32, addr: &D32) -> Option<&[u8; spx::PK_BYTES]> {
        self.entries.get(&(*signer, *relationship, *addr))
    }

    /// The key a step of `signer` whose predecessor is `prior` must be certified by: the AK at a first
    /// step, else the predecessor's authenticated key. A predecessor not in the set is refused: it is
    /// never fetched.
    pub fn expected<'s>(
        &'s self,
        signer: &D32,
        relationship: &D32,
        ak: &'s [u8; spx::PK_BYTES],
        prior: Option<&D32>,
    ) -> Checked<&'s [u8; spx::PK_BYTES]> {
        match prior {
            None => Ok(ak),
            Some(addr) => {
                self.get(signer, relationship, addr).ok_or(Refused("the EK predecessor is not an authenticated key"))
            }
        }
    }

    /// Take `signer`'s step in, once: its certificate verifies under the expected key over the step's own
    /// key and `h_n`. A step already in the set is refused (it is never taken in twice).
    pub fn take(&mut self, signer: &D32, relationship: &D32, ak: &[u8; spx::PK_BYTES], s: &Step<'_>) -> Checked<()> {
        require(self.get(signer, relationship, &s.addr).is_none(), "the EK step is already authenticated")?;
        let expected = self.expected(signer, relationship, ak, s.prior.as_ref())?;
        require(
            spx::verifies(expected, &cert_hash(&s.ek_pk, &s.h_n), s.cert),
            "the EK step's certificate does not verify under its predecessor key",
        )?;
        self.entries.insert((*signer, *relationship, s.addr), s.ek_pk);
        Ok(())
    }
}

// ------------------------------------------------------------------------------------------------- the committed set

/// A research tag: with its zero byte one cell. The protocol's own is chosen with the specs.
pub const TAG_KEY_LEAF: &[u8; 15] = b"RESEARCH/EKEY/0";

/// A key entry's leaf: BLAKE3(tag ‖ 0 ‖ signer ‖ relationship ‖ step address ‖ key), 176 bytes, one chunk. The
/// signer, its relationship and the step's address name the step in the signer's chain on that relationship; the
/// step's own certificate bound its key to its `h_n`.
pub fn key_leaf(signer: &D32, relationship: &D32, addr: &D32, key: &[u8; spx::PK_BYTES]) -> D32 {
    let mut m = [0u8; 176];
    m[..15].copy_from_slice(TAG_KEY_LEAF);
    m[16..48].copy_from_slice(signer);
    m[48..80].copy_from_slice(relationship);
    m[80..112].copy_from_slice(addr);
    m[112..176].copy_from_slice(key);
    *blake3::hash(&m).as_bytes()
}

/// The authenticated keys as a carry states them: a fixed tree of [`crate::history::DEPTH`] levels whose leaf i is
/// the i-th key taken in, bound to the count, `E = top(root, count)` ([`crate::history::top`]). An opening is one
/// leaf's siblings; taking a key in writes the empty leaf at the count by its siblings. The tree is the same shape as
/// the register's history (`history.rs`), its leaves under another tag.
#[derive(Clone, Debug, Default)]
pub struct KeyTree {
    leaves: Vec<D32>,
    index: std::collections::BTreeMap<(D32, D32, D32), (u64, [u8; spx::PK_BYTES])>,
}

/// The node at height `l`, index `i`, of the tree over `leaves` (the empty leaf past them).
fn tree_node(leaves: &[D32], l: usize, i: u64) -> D32 {
    if (i << l) >= leaves.len() as u64 {
        return crate::history::empty(l);
    }
    if l == 0 {
        return leaves[i as usize];
    }
    crate::history::node(&tree_node(leaves, l - 1, 2 * i), &tree_node(leaves, l - 1, 2 * i + 1))
}

impl KeyTree {
    pub fn count(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn root(&self) -> D32 {
        tree_node(&self.leaves, crate::history::DEPTH, 0)
    }

    /// `E`, what a carry states.
    pub fn commitment(&self) -> D32 {
        crate::history::top(&self.root(), self.count())
    }

    /// Leaf i's siblings, lowest first.
    pub fn siblings(&self, i: u64) -> Vec<D32> {
        (0..crate::history::DEPTH).map(|l| tree_node(&self.leaves, l, (i >> l) ^ 1)).collect()
    }

    /// The entry of `signer`'s step at `addr` on `relationship`: its index and key. (What the prover keeps beside
    /// the tree to give each opening its index; a proof opens by index and siblings, never by search.)
    pub fn find(&self, signer: &D32, relationship: &D32, addr: &D32) -> Option<(u64, [u8; spx::PK_BYTES])> {
        self.index.get(&(*signer, *relationship, *addr)).copied()
    }

    /// The entries taken in, in order: (signer, relationship, step address, key). What a device keeps of its keys.
    pub fn entries(&self) -> Vec<(D32, D32, D32, [u8; spx::PK_BYTES])> {
        let mut out: Vec<(u64, (D32, D32, D32, [u8; spx::PK_BYTES]))> =
            self.index.iter().map(|((s, r, a), (i, k))| (*i, (*s, *r, *a, *k))).collect();
        out.sort_by_key(|(i, _)| *i);
        out.into_iter().map(|(_, e)| e).collect()
    }

    /// The tree of `entries`, taken in in order.
    pub fn of_entries(entries: &[(D32, D32, D32, [u8; spx::PK_BYTES])]) -> KeyTree {
        let mut tree = KeyTree::default();
        for (s, r, a, k) in entries {
            tree.append(s, r, a, k);
        }
        tree
    }

    /// Take a key in at the count: what [`Keys::take`] admits, here recorded in the committed tree.
    pub fn append(&mut self, signer: &D32, relationship: &D32, addr: &D32, key: &[u8; spx::PK_BYTES]) {
        let at = self.count();
        self.index.entry((*signer, *relationship, *addr)).or_insert((at, *key));
        self.leaves.push(key_leaf(signer, relationship, addr, key));
    }
}

/// Whether `E` states the key entry at index `i` by its siblings: `E = top(fold(leaf, i), count)`, `i < count`.
pub fn key_holds(e: &D32, count: u64, i: u64, leaf: &D32, siblings: &[D32]) -> bool {
    i < count
        && siblings.len() == crate::history::DEPTH
        && crate::history::top(&crate::history::fold(*leaf, i, siblings), count) == *e
}

/// `E` after a key is taken in: the empty leaf at the count (checked against `e` by its siblings) written with `leaf`.
pub fn key_appended(e: &D32, count: u64, leaf: &D32, siblings: &[D32]) -> Checked<D32> {
    require(siblings.len() == crate::history::DEPTH && count >> crate::history::DEPTH == 0, "the key tree is full")?;
    require(
        crate::history::top(&crate::history::fold([0u8; 32], count, siblings), count) == *e,
        "the siblings are not the key tree's at its count",
    )?;
    Ok(crate::history::top(&crate::history::fold(*leaf, count, siblings), count + 1))
}
