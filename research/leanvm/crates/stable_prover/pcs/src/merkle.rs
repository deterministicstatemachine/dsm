// CREDIT: https://github.com/succinctlabs/flock (flock-core), MIT OR Apache-2.0.
//! Binary Merkle tree with Keccak-256: the committer's half. What a proof carries lives in [`fiat_shamir::merkle`].

use fiat_shamir::merkle::{Hash, MerklePath};
use primitives::field::F64;
use primitives::hash::{OUT_LEN, RATE, STATE_LANES, hash_many, hash_many_from_state, hash_pair, zero_prefix_state};

/// Nodes a task hashes at a time.
const CHUNK: usize = 1 << 10;

/// The levels a tree does not keep once built: the leaf digests and the three levels above them, 15/16 of its
/// memory. A path's siblings there are hashed again from the committer's rows, which it keeps for the openings
/// anyway: at most 15 leaf digests and 11 pairs a path.
const DROPPED: usize = 4;

/// Hashes rows into leaf digests, a leaf being `zeros(leaf_words - row_words) ‖ row`.
///
/// The leaves' whole blocks of leading zeros are one sponge state, absorbed once for every leaf.
pub(crate) struct LeafHasher {
    state: [u64; STATE_LANES],
    row_bytes: usize,
    /// The bytes each leaf hashes past the shared prefix: its row, behind the zeros left over.
    image: usize,
}

impl LeafHasher {
    pub(crate) fn new(row_words: usize, leaf_words: usize) -> Self {
        assert!(0 < row_words && row_words <= leaf_words, "a leaf holds its row");
        let (row_bytes, leaf_bytes) = (8 * row_words, 8 * leaf_words);
        let zero_blocks = (leaf_bytes - row_bytes) / RATE;
        Self {
            state: zero_prefix_state(zero_blocks),
            row_bytes,
            image: leaf_bytes - zero_blocks * RATE,
        }
    }

    /// The leaf digests of `rows`, one per row, into `out`.
    pub(crate) fn hash(&self, rows: &[F64], out: &mut [Hash]) {
        let (row_bytes, image) = (self.row_bytes, self.image);
        let rows: &[u8] = primitives::cast_slice(rows);
        assert_eq!(rows.len(), out.len() * row_bytes);
        let mut images = vec![0u8; out.len() * image];
        for (slot, row) in images.chunks_exact_mut(image).zip(rows.chunks_exact(row_bytes)) {
            slot[image - row_bytes..].copy_from_slice(row);
        }
        hash_many_from_state(&images, image, &self.state, out.as_flattened_mut());
    }
}

/// A Merkle tree: its levels from level `dropped` up, the root last. The levels below (the leaf digests first) are
/// hashed again where a path needs them ([`DROPPED`]).
pub(crate) struct MerkleTree {
    levels: Vec<Vec<Hash>>,
    dropped: usize,
}

impl MerkleTree {
    /// The tree over its leaf digests.
    pub(crate) fn from_leaves(leaves: Vec<Hash>) -> Self {
        assert!(leaves.len().is_power_of_two());
        let mut levels = vec![leaves];
        while let Some(children) = levels.last().filter(|level| level.len() > 1) {
            let mut parents = vec![[0u8; OUT_LEN]; children.len() / 2];
            parallel::chunks_mut(&mut parents, CHUNK, |i, out| {
                let children = &children[2 * i * CHUNK..][..2 * out.len()];
                hash_many(children.as_flattened(), 2 * OUT_LEN, out.as_flattened_mut());
            });
            levels.push(parents);
        }
        let dropped = DROPPED.min(levels.len() - 1);
        levels.drain(..dropped);
        Self { levels, dropped }
    }

    pub(crate) fn root(&self) -> Hash {
        self.levels[self.levels.len() - 1][0]
    }

    /// The leaves the tree is over.
    fn num_leaves(&self) -> usize {
        self.levels[0].len() << self.dropped
    }

    /// Node `i` of `level` (0: the leaf digests): kept, or hashed again from the rows `hasher` digested.
    fn node<'a>(&self, level: usize, i: usize, hasher: &LeafHasher, row: &impl Fn(usize) -> &'a [F64]) -> Hash {
        if level >= self.dropped {
            return self.levels[level - self.dropped][i];
        }
        if level == 0 {
            let mut out = [[0u8; OUT_LEN]];
            hasher.hash(row(i), &mut out);
            return out[0];
        }
        hash_pair(&self.node(level - 1, 2 * i, hasher, row), &self.node(level - 1, 2 * i + 1, hasher, row))
    }

    /// The paths of `positions`, with `row(q)` the row at `q`, padded to `leaf_words`, and `hasher` the digests'.
    pub(crate) fn open<'a>(
        &self,
        positions: &[usize],
        leaf_words: usize,
        hasher: &LeafHasher,
        row: impl Fn(usize) -> &'a [F64],
    ) -> Vec<MerklePath> {
        let node = |level: usize, i: usize| self.node(level, i, hasher, &row);
        let words = |q| row(q).iter().map(|word| word.0);
        fiat_shamir::merkle::open(self.num_leaves(), positions, leaf_words, node, words)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::hash::{hash, hash_pair};

    /// Every level and every path agree with the tree hashed one leaf and one pair at a time, whether the leaf's
    /// zeros fill whole blocks, a block and a part, or less than a block.
    #[test]
    fn tree_matches_the_sequential_reference() {
        for (num_leaves, row_words, leaf_words) in [
            (1usize, 4usize, 4usize),
            (8, 64, 64),
            (2048, 37, 64),
            (256, 30, 64),
            (64, 1, 64),
            (32, 5, 8),
            (16, 3, 5),
            (1 << 12, 6, 6),
        ] {
            let rows: Vec<F64> = (0..row_words * num_leaves)
                .map(|i| F64(i.wrapping_mul(0x9E37_79B9_7F4A_7C15) as u64 | 1))
                .collect();
            let row = |q: usize| &rows[q * row_words..][..row_words];
            let mut level: Vec<Hash> = (0..num_leaves)
                .map(|q| {
                    let mut image = vec![0u8; 8 * (leaf_words - row_words)];
                    image.extend_from_slice(primitives::cast_slice(row(q)));
                    hash(&image)
                })
                .collect();
            let mut leaves = vec![[0u8; OUT_LEN]; num_leaves];
            let hasher = LeafHasher::new(row_words, leaf_words);
            hasher.hash(&rows, &mut leaves);
            let tree = MerkleTree::from_leaves(leaves);
            let context = format!("num_leaves={num_leaves} row_words={row_words} leaf_words={leaf_words}");
            let height = num_leaves.ilog2() as usize;
            assert_eq!(tree.dropped, DROPPED.min(height), "{context}");
            assert_eq!(tree.levels.len() + tree.dropped, height + 1, "{context}");
            assert_eq!(tree.num_leaves(), num_leaves, "{context}");
            // The kept levels are the reference's from `dropped` up; the dropped ones hash again to its nodes.
            for l in 0..=height {
                for i in [0, level.len() / 2, level.len() - 1] {
                    assert_eq!(tree.node(l, i, &hasher, &row), level[i], "level {l} node {i}, {context}");
                }
                if l >= tree.dropped {
                    assert_eq!(tree.levels[l - tree.dropped], level, "{context}");
                }
                level = level.as_chunks::<2>().0.iter().map(|[a, b]| hash_pair(a, b)).collect();
            }
            let positions = [0, num_leaves / 3, num_leaves - 1, 0];
            for path in tree.open(&positions, leaf_words, &hasher, row) {
                let image: Vec<u8> = path.leaf.iter().flat_map(|w| w.0.to_le_bytes()).collect();
                let mut node = hash(&image);
                for (level, sibling) in path.siblings.iter().enumerate() {
                    node = if (path.leaf_index >> level) & 1 == 0 {
                        hash_pair(&node, sibling)
                    } else {
                        hash_pair(sibling, &node)
                    };
                }
                assert_eq!(node, tree.root(), "path {}, {context}", path.leaf_index);
            }
        }
    }
}
