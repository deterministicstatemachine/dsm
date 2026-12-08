// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bytes the set's members already hold, named in a cell write in place of
//! being sent again (storage spec §6, a value in parts).
//!
//! A trade's exercise is the same bytes at every key it is written to and
//! at every seat of each key, and again in each header pointer. Sent whole
//! each time, a two-hop trade sent one 740 kB record twelve times. Here the
//! bytes go to the set once, as an immutable object one member takes and
//! copies to its set-mates, and every cell write that holds them names the
//! object's address. The member puts the same value together and keeps it:
//! nothing of what a cell holds, or of how it is read and checked, changes.
//!
//! Nothing here is trusted. The address is the object's own, so a member
//! can only put together the bytes named; a member that does not hold an
//! object says so and is given it ([`MemberClient::put_cells_proven`]).
//!
//! [`MemberClient::put_cells_proven`]: crate::sdk::storage_node_sdk::MemberClient::put_cells_proven

use std::sync::Arc;

use dsm::crypto::domain::TaggedHashDomain;
use dsm::storage_object::{immutable_addr, MAX_CELL_VALUE_PARTS};
use dsm::types::proto;

/// The shortest run of bytes worth naming: a part costs its address and
/// framing, and a member reads each one it is named.
const WORTH_NAMING: usize = 4096;

/// Objects remembered at once, the oldest forgotten first. One operation
/// publishes a handful; a forgotten one is only sent whole again.
const REMEMBERED: usize = 32;

/// An immutable object this device put at the set: its namespace, its
/// address and its payload.
#[derive(Debug, Clone)]
pub(crate) struct Held {
    pub(crate) namespace: Vec<u8>,
    pub(crate) addr: [u8; 32],
    pub(crate) bytes: Arc<Vec<u8>>,
}

static HELD: parking_lot::Mutex<Vec<Held>> = parking_lot::Mutex::new(Vec::new());

/// Remember that this device put `(namespace, bytes)` at the set, so a cell
/// value that holds `bytes` names the object.
pub(crate) fn remember(namespace: TaggedHashDomain<'_>, bytes: &[u8]) {
    if bytes.len() < WORTH_NAMING {
        return;
    }
    let addr = immutable_addr(namespace, bytes);
    let mut held = HELD.lock();
    if held.iter().any(|known| known.addr == addr) {
        return;
    }
    if held.len() == REMEMBERED {
        held.remove(0);
    }
    held.push(Held {
        namespace: namespace.source_bytes().to_vec(),
        addr,
        bytes: Arc::new(bytes.to_vec()),
    });
}

/// Where `needle` starts in `hay`, first.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    let (first, rest) = needle.split_first()?;
    let last_start = hay.len() - needle.len();
    let mut from = 0usize;
    while from <= last_start {
        let at = from + hay[from..=last_start].iter().position(|b| b == first)?;
        if hay[at + 1..at + needle.len()] == *rest {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// One run of a value: sent as it is, or named.
enum Run {
    Sent(core::ops::Range<usize>),
    Named(Held),
}

/// `value` as runs, in order: each run of it that is a remembered object,
/// and the bytes between.
fn runs_of(value: &[u8]) -> Vec<Run> {
    let mut known: Vec<Held> = HELD
        .lock()
        .iter()
        .filter(|held| held.bytes.len() <= value.len())
        .cloned()
        .collect();
    // The longest first: an object inside another is named as the outer one.
    known.sort_by_key(|held| core::cmp::Reverse(held.bytes.len()));
    let mut runs = vec![Run::Sent(0..value.len())];
    for held in known {
        let mut next = Vec::with_capacity(runs.len() + 2);
        let mut named = runs.len();
        for run in runs {
            let Run::Sent(range) = run else {
                next.push(run);
                continue;
            };
            // Each name adds at most two runs; a value is put in no more
            // than the members take.
            let found = if named + 2 <= MAX_CELL_VALUE_PARTS {
                find(&value[range.clone()], &held.bytes)
            } else {
                None
            };
            match found {
                Some(at) => {
                    let start = range.start + at;
                    let end = start + held.bytes.len();
                    if range.start < start {
                        next.push(Run::Sent(range.start..start));
                    }
                    next.push(Run::Named(held.clone()));
                    if end < range.end {
                        next.push(Run::Sent(end..range.end));
                    }
                    named += 2;
                }
                None => next.push(Run::Sent(range)),
            }
        }
        runs = next;
    }
    runs
}

/// The runs of `value` no remembered object covers that are worth naming:
/// what a writer puts at the set once, before the writes that carry
/// `value` ([`remember`] then names them too).
pub(crate) fn not_yet_named(value: &[u8]) -> Vec<core::ops::Range<usize>> {
    runs_of(value)
        .into_iter()
        .filter_map(|run| match run {
            Run::Sent(range) if range.len() >= WORTH_NAMING => Some(range),
            Run::Sent(..) | Run::Named(..) => None,
        })
        .collect()
}

/// `value` in parts: each run of it that is a remembered object named by the
/// object's address, the bytes between sent as they are, in order. The
/// objects named come with it. `None` when it holds no remembered object:
/// the value is sent whole.
pub(crate) fn in_parts(value: &[u8]) -> Option<(Vec<proto::CellValuePartV1>, Vec<Held>)> {
    if value.len() < WORTH_NAMING {
        return None;
    }
    let runs = runs_of(value);
    let names: Vec<Held> = runs
        .iter()
        .filter_map(|run| match run {
            Run::Named(held) => Some(held.clone()),
            Run::Sent(..) => None,
        })
        .collect();
    if names.is_empty() {
        return None;
    }
    let parts = runs
        .into_iter()
        .map(|run| match run {
            Run::Sent(range) => proto::CellValuePartV1 {
                bytes: value[range].to_vec(),
                held: Vec::new(),
            },
            Run::Named(held) => proto::CellValuePartV1 {
                bytes: Vec::new(),
                held: held.addr.to_vec(),
            },
        })
        .collect();
    Some((parts, names))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dsm::common::domain_tags::TAG_DSM_STORAGE_CELL_VALUE_PART_V1 as PART;

    /// The value a member puts together from `parts`, each named object
    /// taken from `names`.
    fn whole(parts: &[proto::CellValuePartV1], names: &[Held]) -> Vec<u8> {
        let mut value = Vec::new();
        for part in parts {
            if part.held.is_empty() {
                value.extend_from_slice(&part.bytes);
            } else {
                let held = names
                    .iter()
                    .find(|held| held.addr.as_slice() == part.held.as_slice())
                    .expect("a named object comes with the parts");
                value.extend_from_slice(&held.bytes);
            }
        }
        value
    }

    #[test]
    fn a_value_in_parts_is_the_same_value_and_sends_the_named_bytes_once() {
        let object: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let other: Vec<u8> = (0..9_000u32).map(|i| (i % 241) as u8 ^ 0x5a).collect();
        remember(PART, &object);
        remember(PART, &other);
        let mut value = b"head".to_vec();
        value.extend_from_slice(&object);
        value.extend_from_slice(b"between");
        value.extend_from_slice(&other);
        value.extend_from_slice(b"tail");
        let (parts, names) = in_parts(&value).expect("the value holds remembered objects");
        assert_eq!(whole(&parts, &names), value);
        let sent: usize = parts.iter().map(|part| part.bytes.len()).sum();
        assert_eq!(sent, b"head".len() + b"between".len() + b"tail".len());
        assert!(parts.len() <= MAX_CELL_VALUE_PARTS);
        for held in &names {
            assert_eq!(
                held.addr,
                immutable_addr(PART, &held.bytes),
                "a part is named by its own object's address"
            );
        }
    }

    #[test]
    fn a_value_that_holds_no_remembered_object_is_sent_whole() {
        let value: Vec<u8> = (0..30_000u32).map(|i| (i % 239) as u8 ^ 0x33).collect();
        assert!(in_parts(&value).is_none());
        // One byte short of a remembered object is not that object.
        let object: Vec<u8> = (0..12_000u32).map(|i| (i % 233) as u8 ^ 0x71).collect();
        remember(PART, &object);
        let mut nearly = object.clone();
        let last = nearly.len() - 1;
        nearly[last] ^= 1;
        assert!(in_parts(&nearly).is_none());
    }
}
