// SPDX-License-Identifier: MIT OR Apache-2.0

//! A register's history witness for its next merge, kept from the last one alone: the 32 siblings of position `q + 1`
//! in the register's fixed history tree (`vault_step::history::Fixed`) follow from the siblings of `q` and the leaf
//! written at `q`, so the device keeps one witness and never reads an earlier position's entry.
//!
//! Positions fill the tree from the left: before `q + 1` is written every leaf above `q` is empty. At height `l`:
//! - bit `l` of `q + 1` clear: the sibling is the subtree to the right, all empty;
//! - bit `l` set, and `q + 1` a multiple of `2^l`: the sibling is the subtree just completed by `q`, the node on
//!   `q`'s path at height `l` once `q`'s leaf is written;
//! - bit `l` set otherwise: `q + 1` and `q` share their path above `l`, and the sibling is `q`'s at that height.

use econ_vault_step::history::{empty, leaf, node, Entry, Fixed, DEPTH};

pub type D32 = [u8; 32];

/// The siblings for a register's first position.
pub fn first() -> Vec<D32> {
    Fixed::default().siblings(1)
}

/// The siblings for position `entry.position + 1`, from the siblings `before` of `entry.position` (given to the merge
/// that wrote it) and its entry.
pub fn next(before: &[D32], entry: &Entry) -> Result<Vec<D32>, String> {
    if before.len() != DEPTH {
        return Err(format!(
            "a history witness of {} siblings, not {DEPTH}",
            before.len()
        ));
    }
    let q = entry.position;
    let n = q.checked_add(1).ok_or("a position past every position")?;
    if n >> DEPTH != 0 {
        return Err("a position past the history tree".into());
    }
    let path = path(before, entry)?;
    Ok((0..DEPTH)
        .map(|l| {
            if (n >> l).is_multiple_of(2) {
                empty(l)
            } else if n & ((1u64 << l) - 1) == 0 {
                path[l]
            } else {
                before[l]
            }
        })
        .collect())
}

/// The nodes on `entry.position`'s path, from its leaf up, with its leaf written, from its siblings `before`.
pub fn path(before: &[D32], entry: &Entry) -> Result<Vec<D32>, String> {
    if before.len() != DEPTH {
        return Err(format!(
            "a history witness of {} siblings, not {DEPTH}",
            before.len()
        ));
    }
    let q = entry.position;
    let mut path = Vec::with_capacity(DEPTH);
    let mut cur = leaf(entry);
    for (l, s) in before.iter().enumerate() {
        path.push(cur);
        cur = if (q >> l).is_multiple_of(2) {
            node(&cur, s)
        } else {
            node(s, &cur)
        };
    }
    Ok(path)
}

/// A kept leaf's siblings brought up to date once position `q` is written: at each height the subtree holding `q`, if
/// it is the kept leaf's sibling there, is now the node on `q`'s path (`q_path`, [`path`]); every other sibling is as
/// it was. Leaves fill from the left, so a leaf kept at `at < q` follows the tree from one written position to the
/// next without any earlier position's entry.
pub fn track(siblings: &mut [D32], at: u64, q: u64, q_path: &[D32]) {
    for (l, s) in siblings.iter_mut().enumerate() {
        if q >> l == (at >> l) ^ 1 {
            *s = q_path[l];
        }
    }
}

/// Siblings as bytes, and back.
pub fn to_bytes(siblings: &[D32]) -> Vec<u8> {
    siblings.concat()
}

pub fn from_bytes(bytes: &[u8]) -> Result<Vec<D32>, String> {
    if bytes.len() != 32 * DEPTH {
        return Err(format!(
            "a history witness of {} bytes, not {}",
            bytes.len(),
            32 * DEPTH
        ));
    }
    let (siblings, rest) = bytes.as_chunks::<32>();
    if !rest.is_empty() {
        return Err(format!(
            "a history witness with {} bytes past its last sibling",
            rest.len()
        ));
    }
    Ok(siblings.to_vec())
}

/// The entry a carry's statement names.
pub fn entry_of(s: &econ_aggregation::EconomicStatement) -> Entry {
    Entry {
        network: s.network,
        genesis: s.genesis,
        device: s.device,
        position: s.position,
        claim: s.claim,
        root: s.root,
    }
}
