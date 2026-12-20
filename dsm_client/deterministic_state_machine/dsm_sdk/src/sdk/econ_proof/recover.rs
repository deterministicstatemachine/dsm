// SPDX-License-Identifier: MIT OR Apache-2.0

//! The prover's store after a restore (24 words, the storage nodes and the device's own Pico; never another device or
//! person). The store is not part of any backup: what the device's next carry rests on is recovered from what the
//! device itself published on the storage nodes, under its own locators, and verified before it is kept.
//!
//! - The carry at the register's head: the record under the device's locator at its head position whose carry, verified
//!   with the economic engine, owes nothing and states this device's genesis, device and register set, the head's root,
//!   and the entry digest of the claim the register holds at the head (read from the register itself, by the claim
//!   reference the restore's replay admitted).
//! - The history witness for the next position: the 32 siblings of the next leaf in the register's fixed history tree.
//!   They follow from every position's entry (its position, claim and root), so each earlier position's entry is taken
//!   from the statement of the carry published under its locator whose root is the one the replay admitted there, and
//!   the siblings rebuilt from them are kept only when they fold, with the next leaf empty, to the history root the
//!   verified head carry states. That fold authenticates every entry read; an entry a carry did not publish cannot be
//!   rebuilt, and the recovery says which position is missing. Every step kind the prover carries publishes its carry
//!   under the device's own locator (a debit or a burn with its objects, a credit, a faucet claim at any position, a
//!   token creation), so the entries of all of them are read the same way, and the head may be any of them.
//!
//! Nothing here accepts anything: acceptance stays Core's, through carries, and a recovered carry is only the parent the
//! device's next carry is proven from.

use dsm::economic::lineage::AdmittedEconomicPosition;
use econ_aggregation::EconomicKind;

use super::bind::{self, NativeOwn};
use super::engine::{self, Node, D32};
use super::store::{self, MetricsRow, Verdict};
use super::{history, transport};

/// What a restore recovered for the prover: the head position whose carry is kept, with the witness for the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    pub head: u64,
}

/// Recovers this device's head carry and next history witness from the storage nodes, after a restore installed the
/// wallet whose replayed register is `admitted` (position 1 to the head, in order). Records a row for the head position
/// either way: on failure, the reason every later carry of this register names.
pub async fn after_restore(
    set: &crate::sdk::storage_set::StorageSet,
    genesis: D32,
    device: D32,
    admitted: &[AdmittedEconomicPosition],
) -> Result<Option<Recovered>, String> {
    let files = store::Files::of_this_device()?;
    let (set, admitted) = (set.clone(), admitted.to_vec());
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let head = admitted.last().map(position_of);
        let outcome = engine::init().and_then(|()| recover(&set, &runtime, &files, genesis, device, &admitted));
        if let Some(head) = head {
            let mut row = MetricsRow::new("restore", head);
            match &outcome {
                Ok(_) => row.verdict = Verdict::Pass,
                Err(why) => {
                    row.verdict = Verdict::Fail;
                    row.reason = format!("the carries were not recovered after the restore: {why}");
                }
            }
            if let Err(why) = store::at(&files, |s| s.record(&row)) {
                log::error!("[econ-proof] the restore's row was not stored: {why}");
            }
        }
        outcome
    })
    .await
    .map_err(|e| format!("the recovery did not finish: {e}"))?
}

fn position_of(a: &AdmittedEconomicPosition) -> u64 {
    match a {
        AdmittedEconomicPosition::SingleRoot { economic_position, .. }
        | AdmittedEconomicPosition::ResolvedSofi { economic_position, .. }
        | AdmittedEconomicPosition::UnresolvedSofi { economic_position, .. } => *economic_position,
    }
}

/// The root a position of the replayed register installed: a single-root position's, or the root a resolved SoFi
/// position selected. An unresolved position selected none.
fn root_of(a: &AdmittedEconomicPosition) -> Result<D32, String> {
    match a {
        AdmittedEconomicPosition::SingleRoot { economic_root, .. } => Ok(*economic_root),
        AdmittedEconomicPosition::ResolvedSofi { selected_root, .. } => Ok(*selected_root),
        AdmittedEconomicPosition::UnresolvedSofi { economic_position, .. } => {
            Err(format!("position {economic_position} is a SoFi position that selected no root"))
        }
    }
}

/// The carries under this device's locator at `position` that verify as carries owing nothing of its register at that
/// position with the root the replay admitted there, in index order. Cheap checks only: the proof is verified once,
/// for the head (`recover`), and the fold authenticates every other entry.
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

/// The conditional carries under this device's locator at the resolved SoFi position `position` that state a
/// conditional carry owing nothing of its register at that position with the root the replay admitted there (the root
/// the resolution selected), each with its exact record. Cheap checks only, as [`published_at`].
fn conditional_published_at(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    genesis: &D32,
    device: &D32,
    position: u64,
    root: &D32,
) -> Result<Vec<(Node, Vec<u8>)>, String> {
    let found = runtime
        .block_on(transport::conditional_candidates(set, &transport::locator(genesis, device, position)))
        .map_err(|e| format!("reading this device's locator at position {position}: {e}"))?;
    let owes_nothing = |owed: &D32| owed.iter().all(|b| *b == 0);
    Ok(found
        .records
        .into_iter()
        .map(|((node, _, record), _)| (node, record))
        .filter(|(node, _)| {
            engine::statement(node)
                .is_some_and(|s| s.kind == EconomicKind::SofiCarry && owes_nothing(&s.owed) && s.root == *root)
        })
        .collect())
}

/// The statement of the carry published at `a`'s position whose root is the one the replay admitted there: a
/// single-root position's carry, or a resolved SoFi position's conditional carry.
fn published_statement(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    genesis: &D32,
    device: &D32,
    a: &AdmittedEconomicPosition,
) -> Result<Option<econ_aggregation::EconomicStatement>, String> {
    let p = position_of(a);
    let root = root_of(a)?;
    Ok(match a {
        AdmittedEconomicPosition::ResolvedSofi { .. } => {
            conditional_published_at(set, runtime, genesis, device, p, &root)?.first().and_then(|(n, _)| engine::statement(n))
        }
        _ => published_at(set, runtime, genesis, device, p, &root)?.first().and_then(engine::statement),
    })
}

/// The entry digest of the single-root claim the register holds at `position` of this device whose envelope digest
/// is `claim_ref` (what the restore's replay admitted there).
fn claim_entry_at(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    genesis: &D32,
    device: &D32,
    position: u64,
    claim_ref: &D32,
) -> Result<D32, String> {
    let held = runtime
        .block_on(crate::sdk::economic_registers::register_key_values(set, genesis, device, position))
        .map_err(|e| format!("this device's register at position {position}: {e}"))?;
    let key = dsm::economic::register::economic_root_register_key(genesis, device, position);
    held.iter()
        .filter_map(|bytes| dsm::route_chain::RouteEntry::decode(bytes))
        .filter_map(|entry| dsm::economic::register::root_claim_naming(&entry.value, &key))
        .find_map(|claim| match claim {
            dsm::economic::claim_envelope::RegisteredEconomicClaim::SingleRoot(claim) => {
                let envelope = claim.envelope_bytes();
                (dsm::economic::claim_envelope::economic_root_claim_envelope_digest(envelope) == *claim_ref)
                    .then(|| dsm::storage_cell::entry_digest(envelope))
            }
            dsm::economic::claim_envelope::RegisteredEconomicClaim::ConditionalSofi(_) => None,
        })
        .ok_or(format!("the register holds no claim at position {position} with the reference the replay admitted"))
}

/// Recovers and keeps the head carry and the next witness (see the module's comment).
pub fn recover(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    files: &store::Files,
    genesis: D32,
    device: D32,
    admitted: &[AdmittedEconomicPosition],
) -> Result<Option<Recovered>, String> {
    let Some(head) = admitted.last() else {
        return Ok(None);
    };
    for (i, a) in admitted.iter().enumerate() {
        let expected = u64::try_from(i + 1).map_err(|e| format!("a position past every position: {e}"))?;
        if position_of(a) != expected {
            return Err(format!("the replay admitted position {} where {expected} was due", position_of(a)));
        }
    }
    // Every earlier position's entry, from its published carry (a resolved SoFi position's, its conditional carry);
    // each entry is kept, as every carry the device makes keeps it.
    let next_position = position_of(head).checked_add(1).ok_or("a position past every position")?;
    let mut witness = history::first();
    for a in &admitted[..admitted.len() - 1] {
        let p = position_of(a);
        let s = published_statement(set, runtime, &genesis, &device, a)?.ok_or(format!(
            "no carry of position {p} with the root the register holds there is published under this device's \
             locator: the history witness for position {} needs every position's entry, and position {p}'s is not \
             on the storage nodes",
            next_position
        ))?;
        let entry = history::entry_of(&s);
        store::at(files, |st| st.put_entry(p, &history::entry_bytes(&entry)))?;
        witness = history::next(&witness, &entry)?;
    }
    let (q, root, claim_ref) = match head {
        AdmittedEconomicPosition::SingleRoot { economic_position, economic_root, claim_ref } => {
            (*economic_position, *economic_root, *claim_ref)
        }
        AdmittedEconomicPosition::ResolvedSofi { economic_position, selected_root, .. } => {
            return recover_conditional_head(set, runtime, files, (genesis, device), *economic_position, selected_root, &witness)
        }
        AdmittedEconomicPosition::UnresolvedSofi { economic_position, .. } => {
            return Err(format!("the head position {economic_position} is a SoFi position that has not resolved"))
        }
    };

    // The head carry, verified with the economic engine and bound to the register's head; the witness kept only if it
    // folds to the history root that carry states.
    let native = NativeOwn {
        set_id: set.id(),
        genesis,
        device,
        position: q,
        root,
        claim_entry: claim_entry_at(set, runtime, &genesis, &device, q, &claim_ref)?,
    };
    let mut reasons = Vec::new();
    for node in published_at(set, runtime, &genesis, &device, q, &root)? {
        let s = match bind::check_own_carry(&node, &native) {
            Ok(s) => s,
            Err(why) => {
                reasons.push(why);
                continue;
            }
        };
        let next = history::next(&witness, &history::entry_of(&s))?;
        let n = q.checked_add(1).ok_or("a position past every position")?;
        if econ_vault_step::history::fold(econ_vault_step::history::empty(0), n, &next) != s.history {
            reasons.push(format!(
                "the history rebuilt from the published carries of positions 1 to {} does not fold to the head \
                 carry's",
                q - 1
            ));
            continue;
        }
        let bytes = engine::encode_node(&node)?;
        store::at(files, |st| {
            st.put_entry(q, &history::entry_bytes(&history::entry_of(&s)))?;
            st.put_carry(q, "recovered", &bytes, &history::to_bytes(&next))
        })?;
        log::info!("[econ-proof] recovered the carry at position {q} and the history witness for {n} after the restore");
        return Ok(Some(Recovered { head: q }));
    }
    Err(if reasons.is_empty() {
        format!("no carry of the head position {q} with the register's root is published under this device's locator")
    } else {
        format!("no published carry of the head position {q} is this device's: {}", reasons.join("; "))
    })
}

/// The head is a resolved SoFi position: its conditional carry published under this device's locator, verified as
/// Core verifies it (`verified_conditional_carry`: the pinned third program, a conditional carry owing nothing of this
/// register at the head), with the root the resolution selected, its history folding with the entries before it; kept
/// as the conditional parent the next step is proven over. None published: the recovery fails naming the position,
/// and nothing is proven in its place.
fn recover_conditional_head(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    files: &store::Files,
    (genesis, device): (D32, D32),
    q: u64,
    root: &D32,
    witness: &[D32],
) -> Result<Option<Recovered>, String> {
    let mut reasons = Vec::new();
    for (node, record) in conditional_published_at(set, runtime, &genesis, &device, q, root)? {
        if let Err(refused) = dsm::economic::payer_carry::verified_conditional_carry(&record, &genesis, &device, q) {
            reasons.push(format!("refused as Core refuses it: {refused:?}"));
            continue;
        }
        let s = engine::statement(&node).ok_or("a verified conditional carry states nothing")?;
        if s.network != set.id() {
            reasons.push("a conditional carry of another register set".into());
            continue;
        }
        let entry = history::entry_of(&s);
        let next = history::next(witness, &entry)?;
        let n = q.checked_add(1).ok_or("a position past every position")?;
        if econ_vault_step::history::fold(econ_vault_step::history::empty(0), n, &next) != s.history {
            reasons.push(format!("the history rebuilt from the published carries of positions 1 to {} does not fold to the head's", q - 1));
            continue;
        }
        let bytes = engine::encode_node(&node)?;
        store::at(files, |st| {
            st.put_entry(q, &history::entry_bytes(&entry))?;
            st.put_carry(q, super::job::KIND_CONDITIONAL, &bytes, &history::to_bytes(&next))
        })?;
        log::info!("[econ-proof] recovered the conditional carry at position {q} and the history witness for {n} after the restore");
        return Ok(Some(Recovered { head: q }));
    }
    Err(if reasons.is_empty() {
        format!("no conditional carry of the resolved head position {q} with the root it selected is published under this device's locator")
    } else {
        format!("no published conditional carry of the head position {q} is this device's: {}", reasons.join("; "))
    })
}
