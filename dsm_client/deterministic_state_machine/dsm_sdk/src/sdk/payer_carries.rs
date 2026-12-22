// SPDX-License-Identifier: MIT OR Apache-2.0

//! A payer's carries as a receiver reads them before it accepts the payer's step (DSM Amendment A47): the carry
//! records appended under the locator of the payer's genesis, device and debit position, each read by the address
//! the index names and checked against it. Which of them, if any, binds the step is Core's to decide
//! (`dsm::economic::peer_lineage`, `dsm::economic::payer_carry`): nothing here judges a record, and no record found
//! here is accepted for being found.
//!
//! Anyone may append under a locator, so at most [`CANDIDATES_AT_MOST`] candidates are read: a flood of appends costs
//! that many object reads and no more. A payer publishes its carry here as soon as it is proven.

use dsm::crypto::domain::TaggedHashDomain;
use dsm::types::error::DsmError;

use crate::sdk::storage_node_sdk::{IndexRead, SetClient};
use crate::sdk::storage_set::StorageSet;

/// The carry record's object namespace.
pub const NS_BUNDLE: TaggedHashDomain<'static> =
    TaggedHashDomain::from_static(b"DSM/economic-proof/carry-record/v2");
/// The index namespace the carry record's address is appended under.
pub const NS_LOCATOR: TaggedHashDomain<'static> =
    TaggedHashDomain::from_static(b"DSM/economic-proof/carry-locator/v2");

/// Candidates read under one locator, at most.
pub const CANDIDATES_AT_MOST: usize = 8;

/// The locator of the payer's carry of its debit at `position`.
pub fn locator(genesis: &[u8; 32], device: &[u8; 32], position: u64) -> [u8; 32] {
    locator_in(NS_LOCATOR, genesis, device, position)
}

/// The locator of `(genesis, device, position)` in the index namespace `ns`.
pub fn locator_in(
    ns: TaggedHashDomain<'static>,
    genesis: &[u8; 32],
    device: &[u8; 32],
    position: u64,
) -> [u8; 32] {
    let mut h = dsm::crypto::blake3::dsm_domain_hasher(ns);
    h.update(genesis);
    h.update(device);
    h.update(&position.to_be_bytes());
    *h.finalize().as_bytes()
}

/// What one read of a locator found: the candidates' bytes, at most [`CANDIDATES_AT_MOST`], in index order; how many
/// were read; and why each candidate whose bytes no member served was passed over.
pub struct Read {
    pub candidates: Vec<Vec<u8>>,
    pub read: usize,
    pub passed_over: Vec<String>,
}

/// The candidates under `locator` in the index namespace `index`.
pub async fn read_under(
    set: &StorageSet,
    index: TaggedHashDomain<'static>,
    locator: &[u8; 32],
) -> Result<Read, DsmError> {
    let client = SetClient::new(set)?;
    let reads = client
        .read_index_after(index.source_bytes(), locator, &[], CANDIDATES_AT_MOST)
        .await;
    for (member, read) in set.members().iter().zip(&reads) {
        if let Some(read) = read {
            note_read_to(locator, &member.endpoint, read);
        }
    }
    let merged: Vec<Option<dsm::sofi::storage::MemberIndex>> = reads
        .iter()
        .map(|read| read.as_ref().map(IndexRead::member_index))
        .collect();
    let addrs = match dsm::sofi::storage::merge_index_reads(&merged) {
        dsm::sofi::storage::IndexCandidates::Candidates { addrs, .. } => addrs,
        dsm::sofi::storage::IndexCandidates::Unavailable => {
            return Err(DsmError::storage(
                "no member answered the locator's index",
                None::<std::io::Error>,
            ))
        }
    };
    // An address is its bytes: the first member's that re-hash to it are the
    // candidate, and no other member is asked for them. The candidates are
    // read at once.
    let mut candidates = Vec::new();
    let mut passed_over = Vec::new();
    let read = futures::future::join_all(
        addrs
            .iter()
            .take(CANDIDATES_AT_MOST)
            .map(|addr| client.fetch_verified(addr)),
    )
    .await;
    for bytes in read {
        match bytes {
            Some(bytes) => candidates.push(bytes),
            None => passed_over.push("no member served its bytes".into()),
        }
    }
    Ok(Read {
        candidates,
        read: addrs.len().min(CANDIDATES_AT_MOST),
        passed_over,
    })
}

/// Where this process last read each locator to, by locator and member: the
/// append after the last one it saw. A wait on the locator starts there
/// ([`held_carries`]), so an append already read and not accepted wakes
/// nothing again.
static READ_TO: std::sync::Mutex<std::collections::BTreeMap<([u8; 32], String), u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn read_to() -> std::sync::MutexGuard<'static, std::collections::BTreeMap<([u8; 32], String), u64>>
{
    match READ_TO.lock() {
        Ok(ends) => ends,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Only what waits on a locator reads this, and only a locator with an append
/// is kept: a wait on one never seen to hold any starts at its first append.
fn note_read_to(locator: &[u8; 32], endpoint: &str, read: &IndexRead) {
    let Some(last) = read.entries.iter().map(|(seq, _)| *seq).max() else {
        return;
    };
    // Sequences start at 1; a member naming one below that has shown nothing.
    let last = last.max(0).unsigned_abs();
    read_to().insert((*locator, endpoint.to_string()), last.saturating_add(1));
}

/// The first append on `endpoint` under `locator` this process has not read.
pub(crate) fn unread_from(locator: &[u8; 32], endpoint: &str) -> u64 {
    match read_to().get(&(*locator, endpoint.to_string())) {
        Some(from) => *from,
        None => 1,
    }
}

/// The carries a wait said were published for transfers this device holds, not
/// looked at yet.
static ANNOUNCED: std::sync::Mutex<std::collections::BTreeSet<Vec<u8>>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn announced() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<Vec<u8>>> {
    match ANNOUNCED.lock() {
        Ok(named) => named,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// A wait answered that these carries' indexes hold something new.
pub(crate) fn note_announced(locators: &[Vec<u8>]) {
    announced().extend(locators.iter().cloned());
}

/// How many carries were announced since this was last asked. An announcement
/// says only which work to do first: the carry itself is read and held to the
/// transfer as it is without one.
pub(crate) fn take_announced() -> usize {
    std::mem::take(&mut *announced()).len()
}

/// The locators of the payers' carries this device holds bound transfers for:
/// what its waits name beside its inboxes, so a carry is read as it is
/// published. What was read of any other locator is forgotten.
pub(crate) fn held_carries() -> Result<std::collections::BTreeSet<[u8; 32]>, String> {
    let mut held = std::collections::BTreeSet::new();
    for (sender, position) in crate::storage::client_db::recipient_staging::bound_debits()
        .map_err(|e| format!("the held transfers are unreadable: {e}"))?
    {
        let Some(contact) = crate::storage::client_db::get_contact_by_device_id(&sender)
            .map_err(|e| format!("the payer's contact is unreadable: {e}"))?
        else {
            continue;
        };
        let genesis = <[u8; 32]>::try_from(contact.genesis_hash.as_slice())
            .map_err(|e| format!("the payer's genesis is not 32 bytes: {e}"))?;
        held.insert(locator(&genesis, &sender, position));
    }
    read_to().retain(|(locator, _), _| held.contains(locator));
    Ok(held)
}

/// The carry records published for the payer's debit at `position`, unjudged.
pub async fn payer_carries(
    set: &StorageSet,
    genesis: &[u8; 32],
    device: &[u8; 32],
    position: u64,
) -> Result<Vec<Vec<u8>>, DsmError> {
    #[cfg(test)]
    carry_reads::note(genesis, device, position);
    Ok(
        read_under(set, NS_LOCATOR, &locator(genesis, device, position))
            .await?
            .candidates,
    )
}

/// The carries Core accepted, kept for the step they covered so the payee's own credit proof extends the very carry
/// Core accepted (`econ_proof`) and never verifies those bytes again. In memory only: a carry kept here decides
/// nothing; acceptance is Core's, from the carry it was given.
static ACCEPTED: std::sync::Mutex<Vec<dsm::economic::payer_carry::AcceptedCarry>> =
    std::sync::Mutex::new(Vec::new());

/// Carries kept at most: the payments a payee has yet to prove its credit for.
const ACCEPTED_KEPT: usize = 64;

/// Keep the carries a check accepted.
pub fn keep_accepted(accepted: &[dsm::economic::payer_carry::AcceptedCarry]) {
    if accepted.is_empty() {
        return;
    }
    let mut kept = match ACCEPTED.lock() {
        Ok(kept) => kept,
        Err(poisoned) => poisoned.into_inner(),
    };
    for carry in accepted {
        kept.retain(|k| {
            (k.genesis, k.device, k.position) != (carry.genesis, carry.device, carry.position)
        });
        kept.push(carry.clone());
    }
    let over = kept.len().saturating_sub(ACCEPTED_KEPT);
    kept.drain(..over);
}

/// Forget every carry kept here, as a process that kept none: what acceptance decides must not depend on it.
#[cfg(test)]
pub(crate) fn forget_accepted() {
    match ACCEPTED.lock() {
        Ok(mut kept) => kept.clear(),
        Err(poisoned) => poisoned.into_inner().clear(),
    }
}

/// The carry record Core accepted for the payer's step at `position`, if this process accepted one.
pub fn accepted(genesis: &[u8; 32], device: &[u8; 32], position: u64) -> Option<Vec<u8>> {
    accepted_carry(genesis, device, position).map(|k| k.record)
}

/// The carry Core accepted the payer's step at `position` through, as Core kept it (what the verified carry states
/// and the claim bytes it was bound to), if this process accepted one. In memory only: nothing is read.
pub fn accepted_carry(
    genesis: &[u8; 32],
    device: &[u8; 32],
    position: u64,
) -> Option<dsm::economic::payer_carry::AcceptedCarry> {
    let kept = match ACCEPTED.lock() {
        Ok(kept) => kept,
        Err(poisoned) => poisoned.into_inner(),
    };
    kept.iter()
        .rev()
        .find(|k| (&k.genesis, &k.device, k.position) == (genesis, device, position))
        .cloned()
}

/// Every payer carry this process read, by the payer's genesis, device and debit position: the one object of a payer's
/// a receiver reads before it reads anything else of the payer. Observation for tests.
#[cfg(test)]
pub(crate) mod carry_reads {
    use std::sync::Mutex;

    type Coordinates = ([u8; 32], [u8; 32], u64);

    static READ: Mutex<Vec<Coordinates>> = Mutex::new(Vec::new());

    fn read() -> std::sync::MutexGuard<'static, Vec<Coordinates>> {
        match READ.lock() {
            Ok(read) => read,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub(crate) fn note(genesis: &[u8; 32], device: &[u8; 32], position: u64) {
        read().push((*genesis, *device, position));
    }

    /// The carry reads since the last take, in order, and forget them.
    pub(crate) fn take() -> Vec<Coordinates> {
        std::mem::take(&mut *read())
    }
}
