//! A register's authenticated history (owner, 2026-12-11): every position, the claim accepted at it and the economic
//! root after it, bound to the register, in an append-only Merkle accumulator whose root a carry states. A receiver
//! that kept a payer's head at position q checks it is an ancestor of a newer head q' from one witness against the
//! newer head's history root, without walking the history between them.
//!
//! Two accumulators, benchmarked before one is chosen (`guests/history.py` proves an append under each):
//! - [`Mmr`], a Merkle mountain range: the peaks of the perfect trees over the leaves so far, bagged right to left,
//!   then bound to the leaf count. An append costs about log₂ q compressions, a witness about 2 log₂ q digests.
//! - [`Fixed`], a tree indexed by position, of [`height`] levels: [`DEPTH`] (32) while every position it holds is
//!   below 2^32, [`TOP`] (64, every u64: Core's economic position is a u64) from position 2^32 on. An append is
//!   2·height compressions (and 32 more at position 2^32, which widens the tree), a witness height digests. No
//!   position Core can name is past it; a history below 2^32 has the root it had when the tree had 32 levels only.
//!
//! The hash is BLAKE3 throughout, one compression a Merkle node:
//! - a **leaf** is BLAKE3(tag ‖ 0 ‖ N ‖ G ‖ DevID ‖ position ‖ claim ‖ root), 192 bytes, one chunk, flagged ROOT;
//! - a **node** is the compression of (left ‖ right) flagged PARENT, as BLAKE3 hashes its own parents;
//! - the MMR's **root** is the compression of (bag ‖ count ‖ 0) flagged PARENT | ROOT.
//!
//! The leaf, the node and the root take three different flag sets, so none of them can be read as another. The
//! position and the count are the node's position cell ([`crate::econ_final_program::position_cell`]), 16 bytes,
//! which is how the statement already holds a position; it is injective on u64.
use crate::econ_final_program::position_cell;
use crate::program::{Witness, cell, cells, literal};
use crate::reference::D32;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;
use verifier::blake3::{IV, compress};

pub const SOURCE: &str = include_str!("../../../guests/history.py");

/// A research tag: with its zero byte one cell. The protocol's own is chosen with the specs.
pub const TAG: &[u8; 15] = b"RESEARCH/HIST/0";
/// The fixed tree's height while every position it holds is below 2^32.
pub const DEPTH: usize = 32;
/// The fixed tree's height from position 2^32 on: every u64.
pub const TOP: usize = 64;

/// The fixed tree's height over positions up to `last`: [`DEPTH`] below 2^32, [`TOP`] from 2^32 on.
pub fn height(last: u64) -> usize {
    if last >> DEPTH == 0 { DEPTH } else { TOP }
}

const PARENT: u32 = 4;
const ROOT: u32 = 8;

fn words(b: &[u8]) -> [u32; 16] {
    std::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}

fn bytes(w: &[u32; 8]) -> D32 {
    let mut d = [0u8; 32];
    for (i, x) in w.iter().enumerate() {
        d[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
    d
}

fn cell_bytes(c: F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The position (or count) as the 16 bytes of its cell.
pub fn position_bytes(q: u64) -> [u8; 16] {
    cell_bytes(position_cell(q))
}

/// What a leaf binds: the register (network, genesis, device), a position, the claim accepted at it (its entry
/// digest) and the economic root after it. These are a carry's own fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub network: D32,
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub claim: D32,
    pub root: D32,
}

/// The leaf's 192 bytes.
pub fn leaf_bytes(e: &Entry) -> [u8; 192] {
    let mut m = [0u8; 192];
    m[..15].copy_from_slice(TAG);
    m[16..48].copy_from_slice(&e.network);
    m[48..80].copy_from_slice(&e.genesis);
    m[80..112].copy_from_slice(&e.device);
    m[112..128].copy_from_slice(&position_bytes(e.position));
    m[128..160].copy_from_slice(&e.claim);
    m[160..192].copy_from_slice(&e.root);
    m
}

/// The leaf: BLAKE3 of its bytes.
pub fn leaf(e: &Entry) -> D32 {
    *blake3::hash(&leaf_bytes(e)).as_bytes()
}

/// A Merkle node over two children.
pub fn node(l: &D32, r: &D32) -> D32 {
    bytes(&compress(&IV, &words(&[l.as_slice(), r.as_slice()].concat()), 0, 64, PARENT))
}

/// The MMR's root: the bagged peaks bound to the leaf count.
pub fn top(bag: &D32, count: u64) -> D32 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(bag);
    b[32..48].copy_from_slice(&position_bytes(count));
    bytes(&compress(&IV, &words(&b), 0, 64, PARENT | ROOT))
}

/// The empty subtree of each height: zero bytes at height 0, then a node over two of the height below.
pub fn empty(height: usize) -> D32 {
    (0..height).fold([0u8; 32], |z, _| node(&z, &z))
}

/// Every height's nodes over the leaves so far: level 0 the leaves, level l+1 a node over each whole pair of level l.
#[derive(Clone, Debug, Default)]
struct Levels(Vec<Vec<D32>>);

impl Levels {
    fn push(&mut self, leaf: D32) {
        let mut carry = leaf;
        let mut l = 0;
        loop {
            if self.0.len() == l {
                self.0.push(Vec::new());
            }
            self.0[l].push(carry);
            let n = self.0[l].len();
            if n % 2 == 1 {
                return;
            }
            carry = node(&self.0[l][n - 2], &self.0[l][n - 1]);
            l += 1;
        }
    }

    fn count(&self) -> u64 {
        self.0.first().map_or(0, |v| v.len() as u64)
    }

    /// The node at height `l`, index `i`, if both its subtrees are whole.
    fn at(&self, l: usize, i: u64) -> Option<&D32> {
        self.0.get(l).and_then(|v| v.get(i as usize))
    }
}

// ------------------------------------------------------------------------------------------------- the MMR

/// A Merkle mountain range over a register's positions 1, 2, …: position q is leaf q − 1.
#[derive(Clone, Debug, Default)]
pub struct Mmr(Levels);

/// What a step's merge is given to append position q: the peaks over positions 1 … q − 1, one for each set bit of
/// q − 1, lowest height first.
pub type MmrPeaks = Vec<D32>;

/// An ancestry witness for position q under the root over `count` positions: the siblings from q's leaf up to its
/// peak, lowest first, and the other peaks, lowest height first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MmrWitness {
    pub count: u64,
    pub path: Vec<D32>,
    pub peaks: Vec<D32>,
}

/// Bag peaks given lowest height first: right to left, each higher peak the left child.
fn bag(peaks_low_first: &[D32]) -> D32 {
    let mut it = peaks_low_first.iter();
    match it.next() {
        None => [0u8; 32],
        Some(first) => it.fold(*first, |acc, p| node(p, &acc)),
    }
}

/// The MMR root over `count` positions whose peaks, lowest height first, are `peaks`.
pub fn mmr_root(peaks_low_first: &[D32], count: u64) -> D32 {
    top(&bag(peaks_low_first), count)
}

impl Mmr {
    pub fn count(&self) -> u64 {
        self.0.count()
    }

    /// The peaks, lowest height first.
    pub fn peaks(&self) -> MmrPeaks {
        let n = self.count();
        let mut out = Vec::new();
        for l in 0..64 {
            if n >> l & 1 == 1 {
                let i = (n >> l) - 1;
                out.push(*self.0.at(l, i).expect("a whole peak"));
            }
        }
        out
    }

    pub fn root(&self) -> D32 {
        top(&bag(&self.peaks()), self.count())
    }

    /// Appends position `count + 1`.
    pub fn append(&mut self, e: &Entry) {
        assert_eq!(e.position, self.count() + 1, "positions in order from 1");
        self.0.push(leaf(e));
    }

    /// The ancestry witness for position q (1 ≤ q ≤ count).
    pub fn witness(&self, q: u64) -> MmrWitness {
        let n = self.count();
        assert!((1..=n).contains(&q), "a position the range holds");
        let i = q - 1;
        // The peak holding leaf i: the highest set bit of n whose tree starts at or before i.
        let (mut start, mut h) = (0u64, 0usize);
        for l in (0..64).rev() {
            if n >> l & 1 == 1 {
                if i < start + (1 << l) {
                    h = l;
                    break;
                }
                start += 1 << l;
            }
        }
        let mut path = Vec::new();
        let mut j = i;
        for l in 0..h {
            path.push(*self.0.at(l, j ^ 1).expect("a sibling"));
            j >>= 1;
        }
        let all = self.peaks();
        let mine = (0..h).filter(|l| n >> l & 1 == 1).count();
        let peaks = all.iter().enumerate().filter(|(k, _)| *k != mine).map(|(_, p)| *p).collect();
        MmrWitness { count: n, path, peaks }
    }
}

/// Whether `e` is position `e.position` of the history whose MMR root is `root`, by `w`. Hard-fails (false) on any
/// mismatch: a witness of the wrong shape is no witness.
pub fn mmr_holds(root: &D32, e: &Entry, w: &MmrWitness) -> bool {
    let n = w.count;
    let q = e.position;
    if q == 0 || q > n {
        return false;
    }
    let i = q - 1;
    let (mut start, mut h) = (0u64, None);
    for l in (0..64).rev() {
        if n >> l & 1 == 1 {
            if i < start + (1 << l) {
                h = Some(l);
                break;
            }
            start += 1 << l;
        }
    }
    let Some(h) = h else { return false };
    if w.path.len() != h || w.peaks.len() + 1 != n.count_ones() as usize {
        return false;
    }
    let mut cur = leaf(e);
    let mut j = i - start;
    for s in &w.path {
        cur = if j & 1 == 0 { node(&cur, s) } else { node(s, &cur) };
        j >>= 1;
    }
    let mine = (0..h).filter(|l| n >> l & 1 == 1).count();
    let mut peaks = w.peaks.clone();
    peaks.insert(mine, cur);
    top(&bag(&peaks), n) == *root
}

// ------------------------------------------------------------------------------------------------- the fixed tree

/// The fixed tree over a register's positions, of [`height`] levels: position q is leaf q, leaf 0 stays empty.
#[derive(Clone, Debug)]
pub struct Fixed {
    levels: Levels,
}

/// An ancestry witness under the fixed tree: the siblings from the leaf up, lowest first, one a level of the tree.
pub type FixedWitness = Vec<D32>;

impl Default for Fixed {
    fn default() -> Self {
        let mut levels = Levels::default();
        levels.push([0u8; 32]);
        Fixed { levels }
    }
}

impl Fixed {
    /// The last position appended.
    pub fn last(&self) -> u64 {
        self.levels.count() - 1
    }

    fn sibling(&self, l: usize, i: u64) -> D32 {
        match self.levels.at(l, i) {
            Some(d) => *d,
            None => self.partial(l, i),
        }
    }

    /// The node at height `l`, index `i`, whose subtree is partly filled or empty.
    fn partial(&self, l: usize, i: u64) -> D32 {
        if l == 0 {
            return self.levels.at(0, i).copied().unwrap_or([0u8; 32]);
        }
        if if l < 64 { (i << l) > self.last() } else { i > 0 } {
            return empty(l);
        }
        node(&self.sibling(l - 1, 2 * i), &self.sibling(l - 1, 2 * i + 1))
    }

    pub fn root(&self) -> D32 {
        self.partial(height(self.last()), 0)
    }

    /// The siblings of leaf q, lowest first, in the tree of q's height: what an append at q is given, and the
    /// ancestry witness for q under a root of that height.
    pub fn siblings(&self, q: u64) -> FixedWitness {
        (0..height(q)).map(|l| self.sibling(l, (q >> l) ^ 1)).collect()
    }

    /// Appends position `last + 1`.
    pub fn append(&mut self, e: &Entry) {
        assert_eq!(e.position, self.last() + 1, "positions in order from 1");
        self.levels.push(leaf(e));
    }

    /// The ancestry witness for q under the root over every position appended.
    pub fn witness(&self, q: u64) -> FixedWitness {
        assert!((1..=self.last()).contains(&q), "a position the tree holds");
        (0..height(self.last())).map(|l| self.sibling(l, (q >> l) ^ 1)).collect()
    }
}

/// The fixed tree held by its frontier rather than its leaves: the root over positions 1 ..= `last` and the siblings
/// of leaf `last + 1` (64 of them: each set digit's the whole subtree to its left, each other an empty subtree). It
/// appends as [`Fixed`] does, in 64 compressions, at any position: a history past 2^32 positions is never held whole.
#[derive(Clone, Debug)]
pub struct Frontier {
    last: u64,
    root: D32,
    next: Option<FixedWitness>,
}

impl Frontier {
    /// The frontier of `tree`.
    pub fn of(tree: &Fixed) -> Self {
        let last = tree.last();
        let next = last.checked_add(1).map(|q| (0..TOP).map(|l| tree.sibling(l, (q >> l) ^ 1)).collect());
        Frontier { last, root: tree.root(), next }
    }

    /// A history over positions 1 ..= `last` whose whole subtrees left of leaf `last + 1` are `subtree(l)` at each
    /// level l where `last + 1` has a set digit, its root what they and empty subtrees fold to with leaf `last + 1`
    /// empty (at `last` = 2^32 - 1, the subtree at level 32: the whole tree of 32 levels). For a history too long to hold (a stand-in for every whole subtree, as the merge reads none of them).
    pub fn with_subtrees(last: u64, subtree: impl Fn(usize) -> D32) -> Self {
        let q = last.checked_add(1).expect("a position after the last");
        let next: FixedWitness = (0..TOP).map(|l| if q >> l & 1 == 1 { subtree(l) } else { empty(l) }).collect();
        let h = height(last);
        // At last = 2^32 - 1 leaf 2^32 is past the 32 levels: the whole subtree left of it is the history.
        let root = if h == TOP || q >> h == 0 { fold([0u8; 32], q, &next[..h]) } else { next[h] };
        Frontier { last, root, next: Some(next) }
    }

    pub fn last(&self) -> u64 {
        self.last
    }

    pub fn root(&self) -> D32 {
        self.root
    }

    /// The siblings an append at `last + 1` is given: as many as that position's height.
    pub fn siblings(&self) -> FixedWitness {
        let q = self.last + 1;
        self.next.as_ref().expect("a position after the last")[..height(q)].to_vec()
    }

    /// Appends position `last + 1`.
    pub fn append(&mut self, e: &Entry) {
        let q = self.last.checked_add(1).expect("a position after the last");
        assert_eq!(e.position, q, "positions in order");
        let s = self.next.take().expect("a position after the last");
        let cur = leaf(e);
        self.root = fold(cur, q, &s[..height(q)]);
        // Leaf q + 1: below q's lowest zero digit t its siblings are empty (to its right); at t, the whole subtree
        // holding q (q's digits below t all set, so every sibling under it is to the left); above t, q's own.
        self.next = q.checked_add(1).map(|_| {
            let t = q.trailing_ones() as usize;
            let mut n = s.clone();
            for (l, x) in n.iter_mut().enumerate().take(t) {
                *x = empty(l);
            }
            n[t] = fold(cur, q, &s[..t]);
            n
        });
        self.last = q;
    }
}

/// The root a leaf value at index `i` folds to over `siblings`.
pub fn fold(mut cur: D32, i: u64, siblings: &[D32]) -> D32 {
    for (l, s) in siblings.iter().enumerate() {
        cur = if i >> l & 1 == 0 { node(&cur, s) } else { node(s, &cur) };
    }
    cur
}

/// The witness for kept position `kept` once position `n` (past every position the witness was made over) is
/// appended: the one sibling on `kept`'s path whose subtree holds leaf `n` becomes that subtree with leaf `n` written,
/// folded from `n`'s leaf by `n`'s own siblings before the append. Every other sibling stays; when `n` widens the
/// tree (n = 2^32), the levels it adds are empty subtrees but that one. So a payer keeps a witness current from what
/// each append already gives it, without the tree.
pub fn advance_witness(w: &FixedWitness, kept: u64, n: u64, n_leaf: &D32, n_siblings: &[D32]) -> FixedWitness {
    let h = height(n);
    assert!(n > kept && n_siblings.len() == h && (w.len() == DEPTH || w.len() == TOP), "a later position and whole witnesses");
    let mut out = w.clone();
    out.extend((out.len()..h).map(empty));
    let meet = (0..h).find(|&l| (kept >> l) ^ 1 == n >> l).expect("two leaves of one tree meet below the root");
    out[meet] = fold(*n_leaf, n, &n_siblings[..meet]);
    out
}

/// Whether `e` is position `e.position` of the history whose fixed-tree root is `root`, by `w`: a witness of 32
/// siblings under a root of 32 levels (a position below 2^32), of 64 under one of 64. Leaves, nodes and the empty leaf
/// are three different things (a chunk hash flagged ROOT, a compression flagged PARENT, zero bytes), so a witness of
/// one height folds to no root of the other.
pub fn fixed_holds(root: &D32, e: &Entry, w: &FixedWitness) -> bool {
    let fits = match w.len() {
        DEPTH => e.position >> DEPTH == 0,
        TOP => true,
        _ => false,
    };
    e.position != 0 && fits && fold(leaf(e), e.position, w) == *root
}

// ------------------------------------------------------------------------------------------------- the program

/// Which accumulator a program appends to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Mmr,
    Fixed,
}

/// What an append is given besides the entry and the root before: the peaks before (MMR) or the leaf's siblings
/// (fixed tree).
#[derive(Clone, Debug)]
pub enum AppendWitness {
    Mmr(MmrPeaks),
    Fixed(FixedWitness),
}

pub fn placeholders(kind: Kind) -> BTreeMap<String, String> {
    let iv: Vec<u8> = IV.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut tag = [0u8; 16];
    tag[..15].copy_from_slice(TAG);
    let empties: Vec<String> = (0..=TOP).flat_map(|h| cells(&empty(h))).map(literal).collect();
    [
        ("B3_IV0_PLACEHOLDER", literal(cell(&iv[..16]))),
        ("B3_IV1_PLACEHOLDER", literal(cell(&iv[16..]))),
        ("HX_TAG_PLACEHOLDER", literal(cell(&tag))),
        ("HX_KIND_PLACEHOLDER", (kind as usize).to_string()),
        ("HX_EMPTY_PLACEHOLDER", format!("[{}]", empties.join(", "))),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

/// The standalone append program (`guests/history.py`'s main).
pub fn program(kind: Kind) -> Program {
    let ast = zkdsl_compiler::parse_with_replacements(SOURCE, &placeholders(kind)).expect("the history program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// An entry's eleven cells, in the program's order.
pub fn entry_cells(e: &Entry) -> Vec<F128> {
    let mut v = Vec::with_capacity(11);
    v.extend(cells(&e.network));
    v.extend(cells(&e.genesis));
    v.extend(cells(&e.device));
    v.push(position_cell(e.position));
    v.extend(cells(&e.claim));
    v.extend(cells(&e.root));
    v
}

/// The hints an append of `e` takes under each accumulator: its position's binary digits, then the peaks before or
/// the siblings. The fixed tree's are [`fixed_hints`].
pub fn append_hints(e: &Entry, w: &AppendWitness) -> Vec<(&'static str, Vec<Vec<F128>>)> {
    match w {
        AppendWitness::Mmr(peaks) => vec![
            ("hx_bits", vec![(0..32).map(|l| F128::from(u128::from((e.position >> l) & 1))).collect()]),
            ("hx_peak", peaks.iter().map(|p| cells(p).to_vec()).collect()),
        ],
        AppendWitness::Fixed(sib) => fixed_hints(e.position, sib),
    }
}

/// The hints `hx_fixed` takes to append position `q` by `siblings`: the tree's height (`hx_hi`, 1 from 2^32 on),
/// q's 32 or 64 binary digits, and the siblings, one a level.
pub fn fixed_hints(q: u64, siblings: &[D32]) -> Vec<(&'static str, Vec<Vec<F128>>)> {
    let hi = height(q) == TOP;
    let bits: Vec<F128> = (0..height(q)).map(|l| F128::from(u128::from((q >> l) & 1))).collect();
    vec![
        ("hx_hi", vec![vec![F128::from(u128::from(hi))]]),
        (if hi { "hx_bits64" } else { "hx_bits" }, vec![bits]),
        ("hx_sib", vec![siblings.iter().flat_map(cells).collect()]),
    ]
}

/// The standalone program's hints and its public statement: the compression (old ‖ new) flagged PARENT | ROOT.
pub fn hints(e: &Entry, old: &D32, new: &D32, w: &AppendWitness) -> (Witness, [F128; 2]) {
    let mut witness: Witness = vec![
        ("hx_entry".to_string(), vec![entry_cells(e)]),
        ("hx_old".to_string(), vec![cells(old).to_vec()]),
    ];
    witness.extend(append_hints(e, w).into_iter().map(|(k, v)| (k.to_string(), v)));
    let public = bytes(&compress(&IV, &words(&[old.as_slice(), new.as_slice()].concat()), 0, 64, PARENT | ROOT));
    (witness, cells(&public))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(q: u64) -> Entry {
        let d = |k: u8| -> D32 { std::array::from_fn(|i| k.wrapping_mul(31).wrapping_add(i as u8)) };
        Entry { network: d(1), genesis: d(2), device: d(3), position: q, claim: d(q as u8 ^ 0x5a), root: d(q as u8) }
    }

    #[test]
    fn a_leaf_is_blake3_of_its_bytes_and_a_node_is_blake3s_parent() {
        let e = entry(7);
        assert_eq!(leaf(&e), *blake3::hash(&leaf_bytes(&e)).as_bytes());
        // A root node over two whole chunks' values is BLAKE3 of the 2048 bytes: the same compression as `node`, with
        // ROOT added.
        let (a, b) = ([7u8; 1024], [9u8; 1024]);
        let chunk = |c: &[u8; 1024], counter: u64| -> D32 {
            let mut cv = IV;
            for k in 0..16 {
                let flags = u32::from(k == 0) | 2 * u32::from(k == 15);
                cv = compress(&cv, &words(&c[64 * k..64 * k + 64]), counter, 64, flags);
            }
            bytes(&cv)
        };
        let (ca, cb) = (chunk(&a, 0), chunk(&b, 1));
        let root = bytes(&compress(&IV, &words(&[ca.as_slice(), cb.as_slice()].concat()), 0, 64, PARENT | ROOT));
        assert_eq!(root, *blake3::hash(&[a, b].concat()).as_bytes());
    }

    #[test]
    fn every_position_is_an_ancestor_of_every_later_head_under_both() {
        let (mut m, mut f) = (Mmr::default(), Fixed::default());
        let mut heads = Vec::new();
        for q in 1..=70u64 {
            m.append(&entry(q));
            f.append(&entry(q));
            heads.push((m.clone(), f.clone()));
        }
        for (k, (m, f)) in heads.iter().enumerate() {
            let head = k as u64 + 1;
            for q in 1..=head {
                assert!(mmr_holds(&m.root(), &entry(q), &m.witness(q)), "mmr {q} under {head}");
                assert!(fixed_holds(&f.root(), &entry(q), &f.witness(q)), "fixed {q} under {head}");
            }
        }
    }

    #[test]
    fn a_changed_entry_or_witness_fails_under_both() {
        let (mut m, mut f) = (Mmr::default(), Fixed::default());
        for q in 1..=37u64 {
            m.append(&entry(q));
            f.append(&entry(q));
        }
        for q in [1u64, 2, 17, 32, 33, 37] {
            let e = entry(q);
            let mut other = e;
            other.claim[0] ^= 1;
            let mut moved = e;
            moved.position = if q == 37 { 36 } else { q + 1 };
            let mut another = e;
            another.device[31] ^= 1;
            for bad in [other, moved, another] {
                assert!(!mmr_holds(&m.root(), &bad, &m.witness(q)), "mmr {q}");
                assert!(!fixed_holds(&f.root(), &bad, &f.witness(q)), "fixed {q}");
            }
            let mut w = m.witness(q);
            if let Some(s) = w.path.first_mut().or(w.peaks.first_mut()) {
                s[5] ^= 1;
                assert!(!mmr_holds(&m.root(), &e, &w), "mmr witness {q}");
            }
            let mut w = m.witness(q);
            w.peaks.pop();
            assert!(!mmr_holds(&m.root(), &e, &w), "mmr short witness {q}");
            let mut w = f.witness(q);
            w[3][0] ^= 1;
            assert!(!fixed_holds(&f.root(), &e, &w), "fixed witness {q}");
            let mut w = f.witness(q);
            w.pop();
            assert!(!fixed_holds(&f.root(), &e, &w), "fixed short witness {q}");
        }
        // A position past the head has no witness.
        let mut w = m.witness(37);
        w.count = 37;
        assert!(!mmr_holds(&m.root(), &entry(38), &w));
        assert!(!fixed_holds(&f.root(), &entry(38), &f.siblings(38)));
    }

    #[test]
    fn a_kept_witness_advances_with_each_append() {
        let mut f = Fixed::default();
        f.append(&entry(1));
        let mut w = f.witness(1);
        assert_eq!(w, (0..DEPTH).map(empty).collect::<Vec<_>>(), "position 1 alone: every sibling empty");
        for n in 2..=300u64 {
            let s = f.siblings(n);
            f.append(&entry(n));
            w = advance_witness(&w, 1, n, &leaf(&entry(n)), &s);
            assert_eq!(w, f.witness(1), "kept 1 after {n}");
            assert!(fixed_holds(&f.root(), &entry(1), &w));
        }
    }

    #[test]
    fn the_empty_fixed_tree_is_the_empty_subtree_and_an_append_moves_one_leaf() {
        let mut f = Fixed::default();
        assert_eq!(f.root(), empty(DEPTH));
        for q in 1..=9u64 {
            let s = f.siblings(q);
            assert_eq!(fold([0u8; 32], q, &s), f.root(), "leaf {q} empty before");
            f.append(&entry(q));
            assert_eq!(fold(leaf(&entry(q)), q, &s), f.root(), "the same siblings after");
        }
    }

    /// The frontier appends as the whole tree does: the same roots and the same siblings at every position.
    #[test]
    fn the_frontier_is_the_tree() {
        let mut f = Fixed::default();
        let mut t = Frontier::of(&f);
        for q in 1..=300u64 {
            assert_eq!(t.siblings(), f.siblings(q), "siblings of {q}");
            f.append(&entry(q));
            t.append(&entry(q));
            assert_eq!(t.root(), f.root(), "root after {q}");
            assert_eq!(Frontier::of(&f).siblings(), t.siblings(), "frontier after {q}");
        }
    }

    fn stand_in(l: usize) -> D32 {
        *blake3::hash(&[b"test/history/subtree".as_slice(), &(l as u64).to_le_bytes()].concat()).as_bytes()
    }

    /// Across 2^32 the tree widens from 32 levels to 64: the root after position 2^32 is the root before under the
    /// empty subtrees of heights 32 .. 63, with leaf 2^32 written beside it; a witness kept below 2^32 advances into
    /// the tree of 64 levels; past 2^32 every append is in it.
    #[test]
    fn the_tree_widens_at_two_to_the_32() {
        let q32 = 1u64 << 32;
        let mut t = Frontier::with_subtrees(q32 - 3, stand_in);
        assert_eq!(t.siblings().len(), DEPTH);
        let s = t.siblings();
        t.append(&entry(q32 - 2));
        let mut kept = advance_witness(&s, q32 - 2, q32 - 1, &leaf(&entry(q32 - 1)), &t.siblings());
        let s = t.siblings();
        assert_eq!(s.len(), DEPTH, "2^32 - 1: the last position of 32 levels");
        t.append(&entry(q32 - 1));
        assert!(fixed_holds(&t.root(), &entry(q32 - 2), &kept));
        assert!(fixed_holds(&t.root(), &entry(q32 - 1), &s));
        let before = t.root();
        let s = t.siblings();
        assert_eq!(s.len(), TOP, "2^32: 64 levels");
        assert_eq!(s[DEPTH], before, "the whole tree before, left of leaf 2^32");
        assert!(s.iter().enumerate().all(|(l, x)| l == DEPTH || *x == empty(l)), "every other sibling empty");
        kept = advance_witness(&kept, q32 - 2, q32, &leaf(&entry(q32)), &s);
        t.append(&entry(q32));
        let mut widened = node(&before, &fold(leaf(&entry(q32)), 0, &(0..DEPTH).map(empty).collect::<Vec<_>>()));
        for l in DEPTH + 1..TOP {
            widened = node(&widened, &empty(l));
        }
        assert_eq!(t.root(), widened);
        assert_eq!(kept.len(), TOP);
        assert!(fixed_holds(&t.root(), &entry(q32 - 2), &kept), "kept below 2^32, under the tree of 64 levels");
        assert!(fixed_holds(&t.root(), &entry(q32), &s));
        for q in [q32 + 1, q32 + 2, q32 + 3] {
            let s = t.siblings();
            assert_eq!(s.len(), TOP);
            assert_eq!(fold([0; 32], q, &s), t.root(), "leaf {q} empty before");
            kept = advance_witness(&kept, q32 - 2, q, &leaf(&entry(q)), &s);
            t.append(&entry(q));
            assert!(fixed_holds(&t.root(), &entry(q), &s), "{q}");
            assert!(fixed_holds(&t.root(), &entry(q32 - 2), &kept), "kept, after {q}");
        }
        // A witness of the other height folds to no root: 32 siblings under the root of 64 levels, 64 under one of 32.
        assert!(!fixed_holds(&t.root(), &entry(q32 - 2), &kept[..DEPTH].to_vec()));
        let mut low = Fixed::default();
        for q in 1..=5 {
            low.append(&entry(q));
        }
        let mut w = low.witness(3);
        w.extend((DEPTH..TOP).map(empty));
        assert!(!fixed_holds(&low.root(), &entry(3), &w));
        assert!(fixed_holds(&low.root(), &entry(3), &low.witness(3)));
    }

    /// The last u64: position 2^64 - 1 appends, and none follows it.
    #[test]
    fn the_tree_holds_the_last_u64() {
        let mut t = Frontier::with_subtrees(u64::MAX - 1, stand_in);
        let s = t.siblings();
        assert_eq!(s.len(), TOP);
        assert_eq!(fold([0; 32], u64::MAX, &s), t.root());
        t.append(&entry(u64::MAX));
        assert!(fixed_holds(&t.root(), &entry(u64::MAX), &s));
        assert_eq!(t.last(), u64::MAX);
        assert!(std::panic::catch_unwind(|| t.siblings()).is_err(), "no position after 2^64 - 1");
    }

    #[test]
    fn an_mmr_append_is_the_peaks_merged() {
        let mut m = Mmr::default();
        assert_eq!(m.root(), top(&[0u8; 32], 0));
        for q in 1..=40u64 {
            let before = m.peaks();
            assert_eq!(top(&bag(&before), q - 1), m.root());
            m.append(&entry(q));
            let mut carry = leaf(&entry(q));
            let merges = (q - 1).trailing_ones() as usize;
            for p in &before[..merges] {
                carry = node(p, &carry);
            }
            let mut after = vec![carry];
            after.extend_from_slice(&before[merges..]);
            assert_eq!(m.peaks(), after, "peaks after {q}");
        }
    }
}
