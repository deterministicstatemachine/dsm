//! A register's authenticated history (owner, 2026-12-11): every position, the claim accepted at it and the economic
//! root after it, bound to the register, in an append-only Merkle accumulator whose root a carry states. A receiver
//! that kept a payer's head at position q checks it is an ancestor of a newer head q' from one witness against the
//! newer head's history root, without walking the history between them.
//!
//! Two accumulators, benchmarked before one is chosen (`guests/history.py` proves an append under each):
//! - [`Mmr`], a Merkle mountain range: the peaks of the perfect trees over the leaves so far, bagged right to left,
//!   then bound to the leaf count. An append costs about log₂ q compressions, a witness about 2 log₂ q digests.
//! - [`Fixed`], a fixed-depth tree of [`DEPTH`] levels indexed by position: an append is always 2·DEPTH
//!   compressions, a witness always DEPTH digests. Positions are bounded by 2^DEPTH.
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
/// The fixed tree's depth: positions below 2^32.
pub const DEPTH: usize = 32;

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

/// A fixed-depth tree of [`DEPTH`] levels over a register's positions: position q is leaf q, leaf 0 stays empty.
#[derive(Clone, Debug)]
pub struct Fixed {
    levels: Levels,
}

/// An ancestry witness under the fixed tree: the DEPTH siblings from the leaf up, lowest first.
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
        if (i << l) > self.last() {
            return empty(l);
        }
        node(&self.sibling(l - 1, 2 * i), &self.sibling(l - 1, 2 * i + 1))
    }

    pub fn root(&self) -> D32 {
        self.partial(DEPTH, 0)
    }

    /// The siblings of leaf q, lowest first: what an append at q is given, and the ancestry witness for q.
    pub fn siblings(&self, q: u64) -> FixedWitness {
        (0..DEPTH).map(|l| self.sibling(l, (q >> l) ^ 1)).collect()
    }

    /// Appends position `last + 1`.
    pub fn append(&mut self, e: &Entry) {
        assert_eq!(e.position, self.last() + 1, "positions in order from 1");
        assert!(e.position >> DEPTH == 0, "a position the tree holds");
        self.levels.push(leaf(e));
    }

    pub fn witness(&self, q: u64) -> FixedWitness {
        assert!((1..=self.last()).contains(&q), "a position the tree holds");
        self.siblings(q)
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
/// folded from `n`'s leaf by `n`'s own siblings before the append. Every other sibling stays. So a payer keeps a
/// witness current from what each append already gives it, without the tree.
pub fn advance_witness(w: &FixedWitness, kept: u64, n: u64, n_leaf: &D32, n_siblings: &[D32]) -> FixedWitness {
    assert!(n > kept && w.len() == DEPTH && n_siblings.len() == DEPTH, "a later position and whole witnesses");
    let meet = (0..DEPTH).find(|&l| (kept >> l) ^ 1 == n >> l).expect("two leaves of one tree meet below the root");
    let mut out = w.clone();
    out[meet] = fold(*n_leaf, n, &n_siblings[..meet]);
    out
}

/// Whether `e` is position `e.position` of the history whose fixed-tree root is `root`, by `w`.
pub fn fixed_holds(root: &D32, e: &Entry, w: &FixedWitness) -> bool {
    e.position != 0 && e.position >> DEPTH == 0 && w.len() == DEPTH && fold(leaf(e), e.position, w) == *root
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
    let empties: Vec<String> = (0..=DEPTH).flat_map(|h| cells(&empty(h))).map(literal).collect();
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
/// the siblings.
pub fn append_hints(e: &Entry, w: &AppendWitness) -> Vec<(&'static str, Vec<Vec<F128>>)> {
    let bits: Vec<F128> = (0..32).map(|l| F128::from(u128::from((e.position >> l) & 1))).collect();
    let mut out = vec![("hx_bits", vec![bits])];
    match w {
        AppendWitness::Mmr(peaks) => out.push(("hx_peak", peaks.iter().map(|p| cells(p).to_vec()).collect())),
        AppendWitness::Fixed(sib) => out.push(("hx_sib", vec![sib.iter().flat_map(cells).collect()])),
    }
    out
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
