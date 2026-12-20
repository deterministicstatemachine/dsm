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
        return Err(format!("a history witness of {} siblings, not {DEPTH}", before.len()));
    }
    let q = entry.position;
    let n = q.checked_add(1).ok_or("a position past every position")?;
    if n >> DEPTH != 0 {
        return Err("a position past the history tree".into());
    }
    // The nodes on q's path, from its leaf up, with q's leaf written.
    let mut path = Vec::with_capacity(DEPTH);
    let mut cur = leaf(entry);
    for (l, s) in before.iter().enumerate() {
        path.push(cur);
        cur = if (q >> l).is_multiple_of(2) { node(&cur, s) } else { node(s, &cur) };
    }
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

/// Siblings as bytes, and back.
pub fn to_bytes(siblings: &[D32]) -> Vec<u8> {
    siblings.concat()
}

pub fn from_bytes(bytes: &[u8]) -> Result<Vec<D32>, String> {
    if bytes.len() != 32 * DEPTH {
        return Err(format!("a history witness of {} bytes, not {}", bytes.len(), 32 * DEPTH));
    }
    let (siblings, rest) = bytes.as_chunks::<32>();
    if !rest.is_empty() {
        return Err(format!("a history witness with {} bytes past its last sibling", rest.len()));
    }
    Ok(siblings.to_vec())
}

/// The entry a carry's statement names.
/// An entry's bytes: network, genesis, device, position (big-endian), claim, root.
pub fn entry_bytes(e: &Entry) -> Vec<u8> {
    [&e.network[..], &e.genesis, &e.device, &e.position.to_be_bytes(), &e.claim, &e.root].concat()
}

/// An entry from its bytes ([`entry_bytes`]).
pub fn entry_from(bytes: &[u8]) -> Result<Entry, String> {
    if bytes.len() != 32 * 5 + 8 {
        return Err(format!("a history entry of {} bytes", bytes.len()));
    }
    let d = |at: usize| -> D32 {
        let mut out = D32::default();
        out.copy_from_slice(&bytes[at..at + 32]);
        out
    };
    let mut position = [0u8; 8];
    position.copy_from_slice(&bytes[96..104]);
    Ok(Entry { network: d(0), genesis: d(32), device: d(64), position: u64::from_be_bytes(position), claim: d(104), root: d(136) })
}

pub fn entry_of(s: &econ_aggregation::EconomicStatement) -> Entry {
    Entry { network: s.network, genesis: s.genesis, device: s.device, position: s.position, claim: s.claim, root: s.root }
}
