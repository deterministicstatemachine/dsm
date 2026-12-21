//! One storage fact opened under a member's ByteCommit: the reference (the endpoint's reading of a cell,
//! `econ_final`, uses it), and the placeholders of the hashing helpers the merge takes in from `guests/fact_open.py`.
//!
//! The hashes are Core's (`dsm/src/storage_cell.rs`, `dsm/src/merkle/sparse_merkle_tree.rs`), restated here over the
//! `blake3` crate. Core pins the same inputs to the same bytes in
//! `storage_cell::tests::the_fact_opening_vector_is_pinned`; `tests/fact.rs` holds this reference to that vector.
use crate::program::cell;
use primitives::field::F128;
use std::collections::BTreeMap;
use verifier::blake3::IV;

pub const SOURCE: &str = include_str!("../../../guests/fact_open.py");

pub type D32 = [u8; 32];

/// The entry size the program is written for: with the 26-byte tag it fills whole cells.
pub const ENTRY_BYTES: usize = 390;
/// The depth of a member's tree: one sibling a bit of the leaf key.
pub const DEPTH: usize = 256;

const TAG_ENTRY: &[u8] = b"DSM/storage/cell-entry/v1";
const TAG_RUN_INIT: &[u8] = b"DSM/storage/cell-run-init/v1";
const TAG_RUN: &[u8] = b"DSM/storage/cell-run/v1";
const TAG_LEAF_KEY: &[u8] = b"DSM/storage/cell-leaf-key/v1";
const TAG_LEAF: &[u8] = b"DSM/storage/cell-leaf/v1";
const TAG_COMMIT: &[u8] = b"DSM/storage/bytecommit/v1";
const TAG_SMT_LEAF: &[u8] = b"DSM/smt-leaf";
const TAG_SMT_NODE: &[u8] = b"DSM/smt-node";

/// `H_dom(tag, x) = BLAKE3(tag ‖ 0x00 ‖ x)`.
fn h_dom(tag: &[u8], parts: &[&[u8]]) -> D32 {
    let mut h = blake3::Hasher::new();
    h.update(tag);
    h.update(&[0]);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

pub fn entry_digest(value: &[u8]) -> D32 {
    h_dom(TAG_ENTRY, &[value])
}

pub fn running_hash_init(namespace: &[u8], key: &D32) -> D32 {
    h_dom(TAG_RUN_INIT, &[namespace, key])
}

pub fn running_hash_next(previous: &D32, digest: &D32) -> D32 {
    h_dom(TAG_RUN, &[previous, digest])
}

pub fn leaf_key(namespace: &[u8], key: &D32) -> D32 {
    h_dom(TAG_LEAF_KEY, &[namespace, key])
}

pub fn leaf_value(index: u64, running_hash: &D32) -> D32 {
    h_dom(TAG_LEAF, &[&index.to_be_bytes(), running_hash])
}

pub fn smt_leaf(value: &D32) -> D32 {
    h_dom(TAG_SMT_LEAF, &[value])
}

pub fn smt_node(left: &D32, right: &D32) -> D32 {
    h_dom(TAG_SMT_NODE, &[left, right])
}

/// The empty subtree's hash at each height: 0 a leaf holding nothing, 256 the empty tree.
pub fn default_nodes() -> Vec<D32> {
    let mut table = vec![smt_leaf(&[0; 32])];
    for _ in 0..DEPTH {
        let child = table[table.len() - 1];
        table.push(smt_node(&child, &child));
    }
    table
}

/// Bit `i` of a key, counted from its first bit (Core's `get_bit`).
fn bit(key: &D32, i: usize) -> bool {
    (key[i / 8] >> (7 - i % 8)) & 1 == 1
}

/// A member's ByteCommit, with Core's digest.
#[derive(Clone, Debug)]
pub struct Commit {
    pub member_id: Vec<u8>,
    pub cycle_index: u64,
    pub smt_root: D32,
    pub bytes_used: u64,
    pub parent_digest: D32,
}

impl Commit {
    pub fn digest(&self) -> D32 {
        h_dom(
            TAG_COMMIT,
            &[
                &(self.member_id.len() as u16).to_be_bytes(),
                &self.member_id,
                &self.cycle_index.to_be_bytes(),
                &self.smt_root,
                &self.bytes_used.to_be_bytes(),
                &self.parent_digest,
            ],
        )
    }
}

/// The hash of the subtree `depth` levels below the root that holds `leaves` (leaf key, leaf value).
fn subtree(leaves: &[(D32, D32)], depth: usize, defaults: &[D32]) -> D32 {
    match leaves {
        [] => defaults[DEPTH - depth],
        [(_, value)] if depth == DEPTH => smt_leaf(value),
        _ => {
            assert!(depth < DEPTH, "two leaves at one key");
            let (right, left): (Vec<_>, Vec<_>) = leaves.iter().partition(|(k, _)| bit(k, depth));
            smt_node(
                &subtree(&left, depth + 1, defaults),
                &subtree(&right, depth + 1, defaults),
            )
        }
    }
}

/// The root of the tree holding `leaves` (leaf key, leaf value), and the siblings on `key`'s path, deepest first, as
/// Core's inclusion proof carries them.
pub fn tree(leaves: &[(D32, D32)], key: &D32) -> (D32, Vec<D32>) {
    let defaults = default_nodes();
    let mut siblings = Vec::with_capacity(DEPTH);
    let mut on_path: Vec<(D32, D32)> = leaves.to_vec();
    for depth in 0..DEPTH {
        let (same, other): (Vec<_>, Vec<_>) = on_path.iter().partition(|(k, _)| bit(k, depth) == bit(key, depth));
        siblings.push(subtree(&other, depth + 1, &defaults));
        on_path = same;
    }
    siblings.reverse();
    (subtree(leaves, 0, &defaults), siblings)
}

/// Core's `fold_path`: the root the siblings commit a leaf hash under, the directions from the key.
pub fn fold(key: &D32, leaf_hash: D32, siblings: &[D32]) -> D32 {
    siblings.iter().enumerate().fold(leaf_hash, |acc, (i, sibling)| {
        if bit(key, DEPTH - 1 - i) {
            smt_node(sibling, &acc)
        } else {
            smt_node(&acc, sibling)
        }
    })
}

/// What the program is given for one fact: the cell, the entry, the running hash before it, its index, the siblings
/// of the cell's leaf, and the ByteCommit.
#[derive(Clone, Debug)]
pub struct Fact {
    pub namespace: Vec<u8>,
    pub key: D32,
    pub entry: Vec<u8>,
    pub before: D32,
    pub index: u64,
    pub siblings: Vec<D32>,
    pub commit: Commit,
}

/// What an opening computes on the way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub entry_digest: D32,
    pub running_hash: D32,
    pub leaf_key: D32,
    pub leaf_value: D32,
    pub root: D32,
}

impl Fact {
    pub fn opened(&self) -> Opened {
        let entry_digest = entry_digest(&self.entry);
        let running_hash = running_hash_next(&self.before, &entry_digest);
        let leaf_key = leaf_key(&self.namespace, &self.key);
        let leaf_value = leaf_value(self.index, &running_hash);
        let root = fold(&leaf_key, smt_leaf(&leaf_value), &self.siblings);
        Opened {
            entry_digest,
            running_hash,
            leaf_key,
            leaf_value,
            root,
        }
    }

    /// Whether the ByteCommit commits the entry at the index: Core's `CellCommitProof::verifies` for the leaf this
    /// entry and the running hash before it give.
    pub fn holds(&self) -> bool {
        self.index >= 1 && self.siblings.len() == DEPTH && self.opened().root == self.commit.smt_root
    }
}

// ----------------------------------------------------------------------------------------------- the merge's

fn literal(c: F128) -> String {
    (u128::from(c.c0) | u128::from(c.c1) << 64).to_string()
}

fn list<T: ToString>(v: impl IntoIterator<Item = T>) -> String {
    let v: Vec<String> = v.into_iter().map(|x| x.to_string()).collect();
    format!("[{}]", v.join(", "))
}

/// The placeholders of the helpers the merge takes in from `guests/fact_open.py`: the BLAKE3 IV and the namespace.
pub fn placeholders(namespace: &[u8]) -> BTreeMap<String, String> {
    let iv: Vec<u8> = IV.iter().flat_map(|w| w.to_le_bytes()).collect();
    [
        ("B3_IV0_PLACEHOLDER", literal(cell(&iv[..16]))),
        ("B3_IV1_PLACEHOLDER", literal(cell(&iv[16..]))),
        ("FO_NS_PLACEHOLDER", list(namespace.iter())),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}


/// Core's vector (`storage_cell::tests::the_fact_opening_vector_is_pinned`): the second entry of one cell, committed
/// beside two other cells under one ByteCommit.
pub fn vector() -> Fact {
    fn bytes(first: u8, count: usize) -> Vec<u8> {
        std::iter::successors(Some(first), |b| Some(b.wrapping_mul(7).wrapping_add(13)))
            .take(count)
            .collect()
    }
    let namespace = b"DSM/example-ns".to_vec();
    let key: D32 = bytes(0x40, 32).try_into().expect("32 bytes");
    let entry = bytes(5, ENTRY_BYTES);
    let before = running_hash_next(&running_hash_init(&namespace, &key), &entry_digest(&bytes(1, 120)));
    let running_hash = running_hash_next(&before, &entry_digest(&entry));
    let leaves = [
        (leaf_key(&namespace, &key), leaf_value(2, &running_hash)),
        (leaf_key(&namespace, &[0x11; 32]), leaf_value(1, &[0x33; 32])),
        (leaf_key(&namespace, &[0xE2; 32]), leaf_value(9, &[0x44; 32])),
    ];
    let (root, siblings) = tree(&leaves, &leaves[0].0);
    Fact {
        namespace,
        key,
        entry,
        before,
        index: 2,
        siblings,
        commit: Commit {
            member_id: b"dsm-node-1".to_vec(),
            cycle_index: 5,
            smt_root: root,
            bytes_used: 123_456,
            parent_digest: [0x77; 32],
        },
    }
}
