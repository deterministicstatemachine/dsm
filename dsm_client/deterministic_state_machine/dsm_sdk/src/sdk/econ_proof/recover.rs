// SPDX-License-Identifier: MIT OR Apache-2.0

//! A restore's head carry (24 words, the storage nodes and the device's own Pico; never another device or person). The
//! prover's store is not part of any backup: what the device's next carry rests on is read from what the device itself
//! published on the storage nodes, under its own locators, and verified before the restore installs anything (DSM
//! Amendment A49).
//!
//! - The carry at the register's head: the record under the device's locator at its head position whose carry,
//!   verified with the economic engine, owes nothing and states this device's genesis, device and register set, the
//!   head's root, and the entry digest of the claim Core's one-hop check accepted at the head. It stands for every step
//!   before the head: nothing earlier is read.
//! - The history witness for the next position: the 32 siblings of the next leaf in the register's fixed history tree,
//!   which the device published with its head carry under its witness locator. They are kept only when they fold, with
//!   the next leaf empty, to the history root the verified head carry states; that fold authenticates them. No earlier
//!   position's carry or entry is read.
//!
//! Nothing here accepts anything: acceptance stays Core's, through carries, and a kept carry is only the parent the
//! device's next carry is proven from.

use econ_aggregation::EconomicKind;

use super::bind::{self, NativeOwn};
use super::engine::{self, Node, D32};
use super::store::{self, MetricsRow, Verdict};
use super::{history, transport};

/// The head carry a restore verified, with the witness for the next position: what [`keep`] writes to the prover's
/// store once the restore installed the wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadCarry {
    pub head: u64,
    node: Vec<u8>,
    next_history: Vec<u8>,
}

/// The carries under this device's locator at `position` that state a carry owing nothing with the root Core's
/// one-hop check accepted there, in index order. Cheap checks only: the proof is verified once, in [`head_carry`].
fn published_at(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    genesis: &D32,
    device: &D32,
    position: u64,
    root: &D32,
) -> Result<Vec<Node>, String> {
    let found = runtime
        .block_on(transport::candidates(set, &transport::locator(genesis, device, position)))
        .map_err(|e| format!("reading this device's locator at position {position}: {e}"))?;
    let owes_nothing = |owed: &D32| owed.iter().all(|b| *b == 0);
    Ok(found
        .records
        .into_iter()
        .map(|(node, _)| node)
        .filter(|node| {
            engine::statement(node)
                .is_some_and(|s| s.kind == EconomicKind::Carry && owes_nothing(&s.owed) && s.root == *root)
        })
        .collect())
}

/// The carry this device published at its register's head `head` (`root`, the root Core's one-hop check accepted
/// there, and `claim_entry`, the entry digest of the claim it accepted), verified with the economic engine and bound
/// to that head, with the history witness for the next position, which must fold to the history the carry states.
/// Refused, with every candidate's reason, when no published carry is the head's.
pub fn head_carry(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    genesis: D32,
    device: D32,
    head: u64,
    root: D32,
    claim_entry: D32,
) -> Result<HeadCarry, String> {
    engine::init()?;
    let native = NativeOwn { set_id: set.id(), genesis, device, position: head, root, claim_entry };
    let mut reasons = Vec::new();
    for node in published_at(set, runtime, &genesis, &device, head, &root)? {
        let s = match bind::check_own_carry(&node, &native) {
            Ok(s) => s,
            Err(why) => {
                reasons.push(why);
                continue;
            }
        };
        let next = match head_witness(set, runtime, &genesis, &device, head, &s.history) {
            Ok(w) => w,
            Err(why) => {
                reasons.push(why);
                continue;
            }
        };
        return Ok(HeadCarry { head, node: engine::encode_node(&node)?, next_history: history::to_bytes(&next) });
    }
    Err(if reasons.is_empty() {
        format!("no carry of the head position {head} with the register's root is published under this device's locator")
    } else {
        format!("no published carry of the head position {head} is this device's: {}", reasons.join("; "))
    })
}

/// Keeps `carry`, which [`head_carry`] verified, in this device's prover store as the parent its next carry is proven
/// from, and records the restore's row.
pub fn keep(carry: &HeadCarry) -> Result<(), String> {
    let files = store::Files::of_this_device()?;
    store::at(&files, |st| st.put_carry(carry.head, "recovered", &carry.node, &carry.next_history))?;
    let mut row = MetricsRow::new("restore", carry.head);
    row.verdict = Verdict::Pass;
    store::at(&files, |s| s.record(&row))?;
    log::info!(
        "[econ-proof] kept the carry at position {} and the history witness for {} after the restore",
        carry.head,
        carry.head + 1
    );
    Ok(())
}

/// The history witness the device published with its carry at `q` (the siblings of leaf `q + 1`), the first under its
/// witness locator that folds, with that leaf empty, to `history`, the history the verified head carry states.
fn head_witness(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    genesis: &D32,
    device: &D32,
    q: u64,
    history: &D32,
) -> Result<Vec<D32>, String> {
    let n = q.checked_add(1).ok_or("a position past every position")?;
    let found = runtime
        .block_on(transport::witness_candidates(set, &transport::witness_locator(genesis, device, q)))
        .map_err(|e| format!("reading this device's witness locator at position {q}: {e}"))?;
    found
        .records
        .into_iter()
        .map(|(w, _)| w)
        .find(|w| econ_vault_step::history::fold(econ_vault_step::history::empty(0), n, w) == *history)
        .ok_or(format!(
            "no history witness published with the carry at position {q} folds to its history ({} read)",
            found.read
        ))
}
