// SPDX-License-Identifier: MIT OR Apache-2.0

//! Immutable objects and indexes over a committed storage set (storage spec
//! §5, §7), and the storage facts Core derives from them.
//!
//! Every function takes the set the caller resolved from committed state,
//! never "the configured nodes". An object is put for the set: one member
//! takes it and copies it to its set-mates, and this device puts it itself
//! wherever a member does not answer that it holds it (storage spec §5 rule 7).
//! What a member answered is never counted toward anything here. Reads return what the
//! members hold, and Core decides what it establishes: `Stored(o)` from
//! three members returning the exact bytes (§5 rule 6), an index's candidate
//! order from every member's appends (§7). Raced cells are written and read
//! along their routes (`sdk::route_seats`).

use dsm::crypto::domain::TaggedHashDomain;
use dsm::sofi::storage::{Candidate, Discovered, IndexCandidates, Resolved, StoredFact};
use dsm::types::error::DsmError;

use crate::sdk::final_reads::PassedOver;
use crate::sdk::storage_node_sdk::{IndexRead, SetClient};
use crate::sdk::storage_set::StorageSet;

/// Put an immutable object for `set` (§5 rule 7). Returns its address and
/// how many members took it, as their answers say.
pub(crate) async fn put_immutable(
    set: &StorageSet,
    namespace: TaggedHashDomain<'_>,
    payload: &[u8],
) -> Result<([u8; 32], u32), DsmError> {
    let took = SetClient::new(set)?.put_immutable(namespace, payload).await;
    Ok((
        dsm::storage_object::immutable_addr(namespace, payload),
        took,
    ))
}

/// The bytes of the object whose identity is `inner` under `namespace`, from
/// the first member whose bytes re-hash to its address. A member can fail to
/// serve an object, never substitute one. `None` when no member holds it.
pub(crate) async fn fetch_immutable(
    set: &StorageSet,
    namespace: TaggedHashDomain<'_>,
    inner: &[u8; 32],
) -> Result<Option<Vec<u8>>, DsmError> {
    let addr = dsm::storage_object::immutable_addr_from_inner(namespace, inner);
    // An object is its bytes: once a member served bytes that re-hash to the
    // address, they are kept and never fetched again. One reader at a time
    // looks, asks and keeps, so readers that ask together ask the members once.
    let _turn =
        crate::sdk::final_reads::read_turn(crate::sdk::final_reads::ObjectStore::Served, &addr)
            .await;
    if let Some(kept) = crate::sdk::final_reads::object(&addr) {
        return Ok(Some(kept));
    }
    let fetched = SetClient::new(set)?.fetch_verified(&addr).await;
    if let Some(bytes) = &fetched {
        crate::sdk::final_reads::keep_object(namespace, &addr, bytes);
    }
    Ok(fetched)
}

/// `Stored(o)` for the object whose identity is `inner` under `namespace`
/// (§5 rule 6), derived by Core from every member's raw answer.
pub async fn read_stored_object(
    set: &StorageSet,
    namespace: TaggedHashDomain<'_>,
    inner: &[u8; 32],
) -> Result<StoredFact, DsmError> {
    let addr = dsm::storage_object::immutable_addr_from_inner(namespace, inner);
    let reads = SetClient::new(set)?.get_immutable(&addr).await;
    Ok(dsm::sofi::storage::stored(&addr, &reads))
}

/// The exact bytes at `addr` once `Stored` holds for them, `None` otherwise.
/// For a caller that holds the address rather than the identity (a vault
/// state commits its policies by address). Always read from the members: a
/// publisher reads its object back with it.
pub(crate) async fn read_stored_bytes(
    set: &StorageSet,
    addr: &[u8; 32],
) -> Result<Option<Vec<u8>>, DsmError> {
    let reads = SetClient::new(set)?.get_immutable(addr).await;
    Ok(match dsm::sofi::storage::stored(addr, &reads) {
        StoredFact::Stored(bytes) => Some(bytes),
        StoredFact::Unavailable => None,
    })
}

/// A writer's read-back of an object it put for `set`, for the publishers
/// outside a trade (authored objects, artifact republish, token terms): the
/// bytes `Stored` holds for at its address, read from the members. When they
/// are not exactly `payload`, the writer puts it at every member itself,
/// relying on no member's copying, and reads again (§5 rule 7, §21). A trade publishes without it (SoFi Amendment
/// S42).
pub(crate) async fn read_back_or_repair(
    set: &StorageSet,
    namespace: TaggedHashDomain<'_>,
    payload: &[u8],
) -> Result<Option<Vec<u8>>, DsmError> {
    let addr = dsm::storage_object::immutable_addr(namespace, payload);
    let first = read_stored_bytes(set, &addr).await?;
    if first.as_deref() == Some(payload) {
        return Ok(first);
    }
    let took = SetClient::new(set)?.put_immutable(namespace, payload).await;
    log::debug!(
        "immutable put: short of Stored, repaired at {took}/{} members",
        set.len()
    );
    read_stored_bytes(set, &addr).await
}

/// [`read_stored_bytes`] for a reader: the bytes at `addr` once this process
/// read them `Stored`, which never changes what they are (§5: an address is
/// its bytes, and there is no overwrite path), and read from the members
/// otherwise. Bytes not `Stored` are not kept, and are read again when asked
/// for.
pub(crate) async fn read_stored_bytes_kept(
    set: &StorageSet,
    addr: &[u8; 32],
) -> Result<Option<Vec<u8>>, DsmError> {
    let _turn =
        crate::sdk::final_reads::read_turn(crate::sdk::final_reads::ObjectStore::Stored, addr)
            .await;
    if let Some(kept) = crate::sdk::final_reads::stored_object(addr) {
        return Ok(Some(kept));
    }
    let read = read_stored_bytes(set, addr).await?;
    if let Some(bytes) = &read {
        crate::sdk::final_reads::keep_stored_object(addr, bytes);
    }
    Ok(read)
}

/// Candidates whose bytes are asked for at once.
const CANDIDATE_READS_AT_ONCE: usize = 8;

/// Append `addr` under `locator` at every member of `set` (§7). Returns how
/// many members took it.
pub async fn append_to_index(
    set: &StorageSet,
    namespace: &[u8],
    locator: &[u8; 32],
    addr: &[u8; 32],
) -> Result<u32, DsmError> {
    Ok(SetClient::new(set)?
        .append_index(namespace, locator, addr)
        .await)
}

/// One scan's read of a locator: the candidates and what the read covers,
/// with each member's entries as it answered, by member id, and what earlier
/// scans had read past.
struct LocatorRead {
    key: crate::sdk::final_reads::LocatorKey,
    candidates: IndexCandidates,
    members: Vec<(Vec<u8>, Option<IndexRead>)>,
    passed: PassedOver,
}

/// The candidates under `locator` (§7): the addresses earlier scans
/// recognized under it, then every member's appends past what earlier scans
/// read, merged by Core round by round so no member's answer starves
/// another's; with what the read covers, and `Unavailable` when no member
/// answered. Each member is read past the run of its entries this process
/// already decided ([`remember_passed_over`]), and for at most `budget`
/// addresses; Core's scan applies the budget again over the candidates.
async fn read_locator(
    set: &StorageSet,
    namespace: &[u8],
    locator: &[u8; 32],
    budget: usize,
) -> Result<LocatorRead, DsmError> {
    let client = SetClient::new(set)?;
    let key = (set.id(), namespace.to_vec(), *locator);
    let passed = match crate::sdk::final_reads::passed_over(&key) {
        Some(passed) => passed,
        None => PassedOver {
            cursors: Vec::new(),
            kept: Vec::new(),
        },
    };
    let reads = client
        .read_index_after(namespace, locator, &passed.cursors, budget)
        .await;
    let merged: Vec<Option<dsm::sofi::storage::MemberIndex>> = reads
        .iter()
        .map(|read| read.as_ref().map(IndexRead::member_index))
        .collect();
    // What earlier scans recognized is examined again first: it was met
    // before anything read now, and passing it over saved no examination.
    let candidates = match dsm::sofi::storage::merge_index_reads(&merged) {
        IndexCandidates::Candidates { addrs, coverage } => {
            let mut all = passed.kept.clone();
            all.extend(addrs.into_iter().filter(|addr| !passed.kept.contains(addr)));
            IndexCandidates::Candidates {
                addrs: all,
                coverage,
            }
        }
        IndexCandidates::Unavailable => IndexCandidates::Unavailable,
    };
    let members = client
        .members()
        .iter()
        .map(|member| member.member_id().as_bytes().to_vec())
        .zip(reads)
        .collect();
    Ok(LocatorRead {
        key,
        candidates,
        members,
        passed,
    })
}

/// What the members' answers establish of at most `budget + 1` candidates,
/// in candidate order ([`dsm::sofi::storage::judge`]): the budget bounds the
/// work a flood of appends can cost.
async fn judged_candidates(
    set: &StorageSet,
    candidates: &[[u8; 32]],
    budget: usize,
) -> Result<Vec<Candidate>, DsmError> {
    let client = &SetClient::new(set)?;
    let asked = &candidates[..candidates.len().min(budget + 1)];
    let mut judged = Vec::with_capacity(asked.len());
    // Each candidate is its own object: a few are asked for at once, and
    // their answers are taken in candidate order. An object this process
    // read `Stored` is its bytes for good, and is not asked for again; one
    // the members show `Stored` now is kept so.
    for some in asked.chunks(CANDIDATE_READS_AT_ONCE) {
        let reads = futures::future::join_all(some.iter().map(|addr| async move {
            match crate::sdk::final_reads::stored_object(addr) {
                Some(bytes) => dsm::sofi::storage::Candidate::Stored(bytes),
                None => {
                    let judged = dsm::sofi::storage::judge(addr, &client.get_immutable(addr).await);
                    if let dsm::sofi::storage::Candidate::Stored(bytes) = &judged {
                        crate::sdk::final_reads::keep_stored_object(addr, bytes);
                    }
                    judged
                }
            }
        }))
        .await;
        judged.extend(reads);
    }
    Ok(judged)
}

/// Move each member's cursor under the locator through the run of its
/// entries, from where its read started, whose bytes this scan read: Stored,
/// or seen at fewer than three members, recognized under the locator or not.
/// The recognized addresses are kept, and every later scan examines them
/// again before anything it reads; the rest were decided nothing, from bytes
/// the address binds. A later
/// scan reads each member on from its cursor, so a flood of appends — junk
/// at a predictable locator, written before or after the objects it hides —
/// costs this process the reads of it once, never every scan (SA-87, SA-89,
/// SA-132). The run stops at the first entry the scan did not decide,
/// examined or not, so nothing undecided is ever skipped; a kept address
/// this scan decided nothing is dropped, and one it did not decide stays.
fn remember_passed_over<T>(
    read: &LocatorRead,
    candidates: &[[u8; 32]],
    judged: &[Candidate],
    locator: &[u8; 32],
    recognize: &impl Fn(&[u8]) -> Option<([u8; 32], T)>,
) {
    let decided: std::collections::HashMap<&[u8; 32], &Candidate> =
        candidates.iter().zip(judged).collect();
    let settled = |addr: &[u8; 32]| {
        decided.get(addr).is_some_and(|candidate| {
            matches!(candidate, Candidate::Stored(..) | Candidate::Seen(..))
        })
    };
    let recognized = |addr: &[u8; 32]| {
        decided.get(addr).is_some_and(|candidate| {
            matches!(
                candidate,
                Candidate::Stored(bytes) | Candidate::Seen(bytes)
                    if recognize(bytes).is_some_and(|(identity, _)| identity == *locator)
            )
        })
    };
    let mut kept: Vec<[u8; 32]> = read
        .passed
        .kept
        .iter()
        .filter(|addr| recognized(addr) || !settled(addr))
        .copied()
        .collect();
    let mut cursors: Vec<(Vec<u8>, i64)> = Vec::new();
    for (member, answer) in &read.members {
        let started = read
            .passed
            .cursors
            .iter()
            .find(|(id, _)| id == member)
            .map(|(_, seq)| *seq);
        let run: Vec<&(i64, [u8; 32])> = match answer.as_ref() {
            Some(answer) => answer
                .entries
                .iter()
                .take_while(|(_, addr)| settled(addr))
                .collect(),
            None => Vec::new(),
        };
        for (_, addr) in &run {
            if recognized(addr) && !kept.contains(addr) {
                kept.push(*addr);
            }
        }
        if let Some(seq) = run.last().map(|(seq, _)| *seq).or(started) {
            cursors.push((member.clone(), seq));
        }
    }
    let passed = PassedOver { cursors, kept };
    if passed != read.passed {
        crate::sdk::final_reads::keep_passed_over(read.key.clone(), passed);
    }
}

/// The one object under `locator` whose bytes are `Stored` and whose
/// identity, recomputed by Core from the bytes with `recognize`, is
/// `locator`. Every other candidate is nothing; a scan that would examine
/// more than `budget` candidates is `Unavailable`, never `Invalid`, and so is
/// one whose read does not cover the locator.
pub async fn resolve_locator<T>(
    set: &StorageSet,
    index_namespace: &[u8],
    locator: &[u8; 32],
    budget: usize,
    recognize: impl Fn(&[u8]) -> Option<([u8; 32], T)>,
) -> Result<Resolved<T>, DsmError> {
    // The object under an identity locator is the first candidate, in
    // examination order, whose `Stored` bytes recognize to the locator.
    // What earlier scans kept is examined first, and anything appended
    // since comes after it: when the kept candidates already hold that
    // object, a read of the index could only add candidates behind it, so
    // the index is not read again.
    let at = (set.id(), index_namespace.to_vec(), *locator);
    if let Some(passed) = crate::sdk::final_reads::passed_over(&at) {
        if !passed.kept.is_empty() {
            let judged = judged_candidates(set, &passed.kept, budget).await?;
            if let Resolved::Kept(object) = dsm::sofi::storage::keep_verifying(
                locator,
                &judged,
                dsm::sofi::storage::Coverage::Partial,
                budget,
                &recognize,
            ) {
                return Ok(Resolved::Kept(object));
            }
        }
    }
    let read = read_locator(set, index_namespace, locator, budget).await?;
    let IndexCandidates::Candidates { addrs, coverage } = &read.candidates else {
        return Ok(Resolved::Unavailable);
    };
    let judged = judged_candidates(set, addrs, budget).await?;
    let resolved =
        dsm::sofi::storage::keep_verifying(locator, &judged, *coverage, budget, &recognize);
    remember_passed_over(&read, addrs, &judged, locator, &recognize);
    Ok(resolved)
}

/// Every candidate under `locator` whose `Stored` bytes recognize to
/// `locator`, in candidate order, and whether that is all of them. It
/// establishes what is published under the locator and decides nothing about
/// which applies.
pub async fn resolve_locator_all<T>(
    set: &StorageSet,
    index_namespace: &[u8],
    locator: &[u8; 32],
    budget: usize,
    recognize: impl Fn(&[u8]) -> Option<([u8; 32], T)>,
) -> Result<Discovered<T>, DsmError> {
    let read = read_locator(set, index_namespace, locator, budget).await?;
    let IndexCandidates::Candidates { addrs, coverage } = &read.candidates else {
        return Ok(Discovered::Partial(Vec::new()));
    };
    let judged = judged_candidates(set, addrs, budget).await?;
    let found =
        dsm::sofi::storage::keep_all_verifying(locator, &judged, *coverage, budget, &recognize);
    remember_passed_over(&read, addrs, &judged, locator, &recognize);
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::economic_fixtures::NETWORK;
    use crate::sdk::storage_set::canonical_set;
    use crate::test_support::one_device::Fleet;
    use dsm::sofi::storage::ObjectRead;

    const NAMESPACE: TaggedHashDomain<'static> =
        dsm::common::domain_tags::TAG_DSM_ECONOMIC_ADMISSION_MANIFEST;

    /// How many times the members were asked for the object at `addr`
    /// since they last forgot.
    fn asked_for(fleet: &Fleet, addr: &[u8; 32]) -> usize {
        let read = format!(
            "GET /api/v2/immutable/{}",
            crate::util::text_id::encode_base32_crockford(addr)
        );
        fleet
            .nodes()
            .nodes
            .iter()
            .map(|node| node.requests().iter().filter(|r| **r == read).count())
            .sum()
    }

    fn forget_requests(fleet: &Fleet) {
        for node in &fleet.nodes().nodes {
            node.forget_requests();
        }
    }

    /// An object a reader read `Stored` is its bytes for good: asked for
    /// again it asks no member, and answers the same bytes. Bytes that are
    /// not `Stored` are not kept, and a publisher's read-back always asks
    /// the members.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn an_object_read_stored_is_not_read_again_by_a_reader() {
        let fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        let payload = b"an object a reader reads twice".to_vec();
        let (addr, took) = put_immutable(&set, NAMESPACE, &payload)
            .await
            .expect("the put");
        assert!(took >= 3, "the members took the object");

        let absent = dsm::storage_object::immutable_addr(NAMESPACE, b"never put");
        for _ in 0..2 {
            assert_eq!(
                read_stored_bytes_kept(&set, &absent).await.expect("read"),
                None
            );
        }

        forget_requests(&fleet);
        let first = read_stored_bytes_kept(&set, &addr).await.expect("read");
        assert_eq!(first, Some(payload.clone()));
        assert!(
            asked_for(&fleet, &addr) >= 3,
            "the first read asks the members"
        );

        forget_requests(&fleet);
        let again = read_stored_bytes_kept(&set, &addr).await.expect("read");
        assert_eq!(again, first, "the same bytes");
        assert_eq!(asked_for(&fleet, &addr), 0, "a kept object asks no member");

        let read_back = read_stored_bytes(&set, &addr).await.expect("read");
        assert_eq!(read_back, first);
        assert!(
            asked_for(&fleet, &addr) >= 3,
            "a publisher's read-back asks the members"
        );
    }

    /// The put answers are what `Stored` needs (SoFi Amendment S42; owner,
    /// 2026-12-07: "Restore parallel immutable object publication and test
    /// whether the acknowledgments satisfy the required storage
    /// guarantees."). Every member is put at once. Three members taking it is
    /// three members holding it: a reader that reads it cold finds it
    /// `Stored`. Two taking it is short, and the reader finds it unavailable.
    /// A member whose acknowledgement is untrue counts toward the writer's
    /// three, and the reader then finds the object unavailable: the cost is
    /// availability, and no reader accepts bytes that are not `Stored`. A
    /// read-back would not change that: a member can drop an object after
    /// any read-back. A member whose own store drops a write unseen does not
    /// answer that it took it: it reads its row back before it answers.
    /// MUTATION CONTROL: counting a member that refused (`put_at` adding
    /// every answer) turns the first assertion red, 5 where 3 took it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn three_acknowledgements_are_three_members_holding_the_object() {
        let fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        let ids: Vec<String> = fleet
            .nodes()
            .nodes
            .iter()
            .map(|node| node.member_id.clone())
            .collect();
        assert_eq!(ids.len(), 5, "the pinned set has five members");

        // Two members' stores fail: three take it, and three hold it.
        fleet.nodes().refuse_object_writes(&ids[..2]).await;
        let three = b"an object three members take".to_vec();
        let (addr, took) = put_immutable(&set, NAMESPACE, &three)
            .await
            .expect("the put");
        assert_eq!(took, 3, "three members took it, as their answers say");
        assert_eq!(
            read_stored_bytes(&set, &addr).await.expect("read"),
            Some(three),
            "a cold reader finds it Stored"
        );

        // Three fail: two take it, and it is not Stored for anyone.
        fleet.nodes().refuse_object_writes(&ids[..3]).await;
        let two = b"an object two members take".to_vec();
        let (addr, took) = put_immutable(&set, NAMESPACE, &two).await.expect("the put");
        assert_eq!(took, 2, "two members took it");
        assert_eq!(read_stored_bytes(&set, &addr).await.expect("read"), None);
        fleet.nodes().accept_object_writes(&ids).await;

        // A member whose store drops a write unseen answers that it did not
        // take it: the member reads its own row back before it answers.
        // Two members whose answers are untrue are two that took the object
        // and lost it afterwards. With one refusing, four answers say taken,
        // two members hold it, and no reader finds it Stored.
        fleet.nodes().refuse_object_writes(&ids[2..3]).await;
        let lied = b"an object two members claim untruly".to_vec();
        let (addr, took) = put_immutable(&set, NAMESPACE, &lied)
            .await
            .expect("the put");
        assert_eq!(took, 4, "four members answered that they took it");
        fleet.nodes().lose_object(&ids[..2], &lied).await;
        assert_eq!(
            read_stored_bytes(&set, &addr).await.expect("read"),
            None,
            "the reader accepts nothing short of Stored"
        );
        fleet.nodes().accept_object_writes(&ids).await;
    }

    /// Readers that ask for one object together ask the members once between
    /// them: each waits its turn at the address, and all but the first find
    /// the object kept. Eight readers of an object read `Stored` ask as one
    /// reader does; eight readers of an object one member's bytes establish
    /// ask each member at most once. Looking, asking and keeping without a
    /// turn, every reader looked before any had kept and every one asked: one
    /// resolution asked a node twice for an object (main's run of 2026-11-12,
    /// `one_resolution_asks_each_node_for_a_final_cell_or_an_object_once`).
    /// MUTATION CONTROL: a turn that waits on no other reader (`read_turn`
    /// locking a gate of its own) turns this red at its first count, 40
    /// requests where one reader makes 5.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn readers_asking_together_ask_the_members_once() {
        let fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        let members = fleet.nodes().nodes.len();
        let readers = 8;

        let stored = b"an object eight readers read Stored together".to_vec();
        let (stored_addr, took) = put_immutable(&set, NAMESPACE, &stored)
            .await
            .expect("the put");
        assert!(took >= 3, "the members took the object");
        forget_requests(&fleet);
        let reads = futures::future::join_all(
            (0..readers).map(|_reader| read_stored_bytes_kept(&set, &stored_addr)),
        )
        .await;
        for read in reads {
            assert_eq!(read.expect("read"), Some(stored.clone()));
        }
        assert_eq!(
            asked_for(&fleet, &stored_addr),
            members,
            "eight readers asked as one does: every member once"
        );

        let served = b"an object eight readers fetch together".to_vec();
        let inner = dsm::storage_object::immutable_inner(NAMESPACE, &served);
        let (served_addr, took) = put_immutable(&set, NAMESPACE, &served)
            .await
            .expect("the put");
        assert!(took >= 3, "the members took the object");
        forget_requests(&fleet);
        let fetched = futures::future::join_all(
            (0..readers).map(|_reader| fetch_immutable(&set, NAMESPACE, &inner)),
        )
        .await;
        for read in fetched {
            assert_eq!(read.expect("read"), Some(served.clone()));
        }
        let asked = asked_for(&fleet, &served_addr);
        assert!(
            (1..=members).contains(&asked),
            "eight readers asked the members {asked} times for one object"
        );
    }

    /// The tests' recognizer of what is under `locator`: bytes that begin
    /// `object:` are an object named by it; anything else is no object.
    fn objects_named(locator: [u8; 32]) -> impl Fn(&[u8]) -> Option<([u8; 32], Vec<u8>)> {
        move |bytes| {
            bytes
                .starts_with(b"object:")
                .then(|| (locator, bytes.to_vec()))
        }
    }

    /// Put `bytes` at the members of `set` numbered `members` alone, and
    /// append their address under `locator` at each: a member takes the
    /// append of what it holds (storage spec §7).
    async fn held_by(
        set: &StorageSet,
        members: &[usize],
        index: &[u8],
        locator: &[u8; 32],
        bytes: &[u8],
    ) {
        let client = SetClient::new(set).expect("the set's members");
        let addr = dsm::storage_object::immutable_addr(NAMESPACE, bytes);
        for n in members {
            let member = &client.members()[*n];
            member
                .put_immutable(NAMESPACE, bytes)
                .await
                .expect("the member keeps what it is given");
            member
                .append_index(index, locator, &addr)
                .await
                .expect("the member appends what it holds");
        }
    }

    /// SA-85. Junk one member holds, appended there, is decided by its bytes:
    /// they re-hash to the address and are no object under the locator, so
    /// the candidate is nothing, and the scan beside it is complete with the
    /// object that was published. Read as undecided, one such append made
    /// every scan of the locator partial for good. An address no member
    /// holds is appended at none (storage spec §7).
    /// MUTATION CONTROL: reading bytes seen at fewer than three members as
    /// not established turns this red. On the storage node's own code, on
    /// Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn junk_one_member_holds_leaves_the_scan_complete() {
        let _fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        let index = b"DSM/test/junk-append";
        let locator = [0x4D; 32];
        let nowhere = dsm::storage_object::immutable_addr(NAMESPACE, b"stored nowhere");
        assert_eq!(
            append_to_index(&set, index, &locator, &nowhere)
                .await
                .expect("the append is answered"),
            0,
            "no member appends an address it holds no object at"
        );
        held_by(&set, &[0], index, &locator, b"junk one member holds").await;
        let payload = b"object: under the locator".to_vec();
        let (addr, ..) = put_immutable(&set, NAMESPACE, &payload)
            .await
            .expect("the put");
        append_to_index(&set, index, &locator, &addr)
            .await
            .expect("the append");
        let found = resolve_locator_all(&set, index, &locator, 64, objects_named(locator))
            .await
            .expect("the scan");
        assert_eq!(found, Discovered::Complete(vec![payload]));
    }

    /// SA-85, the other side (storage §4, MR-STOR-0021). An object two
    /// members hold is not `Stored`, so a scan that meets it is never
    /// complete without it, and the one object is not established; held by a
    /// third, it is. A member listing an address that no member holds leaves
    /// the scan partial: an answer that members hold nothing is no verdict.
    /// MUTATION CONTROL: passing over seen bytes that recognize turns this
    /// red. On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn an_object_fewer_than_three_members_hold_is_not_established() {
        let fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        let index = b"DSM/test/object-at-two";
        let locator = [0x4A; 32];
        let payload = b"object: held by two".to_vec();
        held_by(&set, &[0, 1], index, &locator, &payload).await;
        assert_eq!(
            resolve_locator_all(&set, index, &locator, 64, objects_named(locator))
                .await
                .expect("the scan"),
            Discovered::Partial(Vec::new())
        );
        assert_eq!(
            resolve_locator(&set, index, &locator, 64, objects_named(locator))
                .await
                .expect("the scan"),
            Resolved::Unavailable
        );
        let client = SetClient::new(&set).expect("the set's members");
        client.members()[2]
            .put_immutable(NAMESPACE, &payload)
            .await
            .expect("a third member keeps it");
        assert_eq!(
            resolve_locator_all(&set, index, &locator, 64, objects_named(locator))
                .await
                .expect("the scan"),
            Discovered::Complete(vec![payload])
        );

        let listed = [0x4B; 32];
        let member = fleet.nodes().nodes[0].member_id.clone();
        fleet
            .nodes()
            .list_unheld(&member, index, &listed, &[0x98; 32])
            .await;
        assert_eq!(
            resolve_locator_all(&set, index, &listed, 64, objects_named(listed))
                .await
                .expect("the scan"),
            Discovered::Partial(Vec::new()),
            "a candidate no member returns bytes for may be the object"
        );
    }

    /// SA-87, SA-89, SA-132. A flood of junk past a scan's budget, written
    /// ahead of the object it hides at a predictable locator, is read once
    /// by a process, never by every scan: the first scan reads the budget's
    /// worth of it and says it may not be all; the next reads on from past
    /// what the first decided nothing, and finds the object, complete. A
    /// fresh process pays for the flood once again.
    /// MUTATION CONTROL: keeping no cursor after a scan leaves every scan
    /// behind the flood and turns this red. On the storage node's own code,
    /// on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_flood_past_the_budget_is_read_past_by_the_next_scan() {
        const BUDGET: usize = 8;
        let _fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        let index = b"DSM/test/junk-flood";
        let locator = [0x4E; 32];
        for n in 0..(BUDGET + 4) as u8 {
            let (junk, ..) = put_immutable(&set, NAMESPACE, &[0x6A, n])
                .await
                .expect("a junk put");
            append_to_index(&set, index, &locator, &junk)
                .await
                .expect("a junk append");
        }
        let payload = b"object: behind the flood".to_vec();
        let (addr, ..) = put_immutable(&set, NAMESPACE, &payload)
            .await
            .expect("the put");
        append_to_index(&set, index, &locator, &addr)
            .await
            .expect("the append");
        let scan = || resolve_locator_all(&set, index, &locator, BUDGET, objects_named(locator));
        assert_eq!(
            scan().await.expect("the first scan"),
            Discovered::Partial(Vec::new()),
            "the budget ran out in the flood"
        );
        assert_eq!(
            scan().await.expect("the second scan"),
            Discovered::Complete(vec![payload]),
            "the next scan reads on past the flood"
        );
        crate::sdk::final_reads::forget_everything();
        assert_eq!(
            scan().await.expect("a fresh process's scan"),
            Discovered::Partial(Vec::new())
        );
    }

    /// SA-87, SA-89, SA-132, the flood written after the object. A scan
    /// that must examine every candidate cannot stop at the object: the
    /// first scan finds it and says it may not be all; the next examines it
    /// again, reads on past the flood, and is complete with it. Stopped at
    /// the object it recognized, every scan read the same flood again and
    /// none was ever complete.
    /// MUTATION CONTROL: ending a member's run at an address the scan
    /// recognized, or keeping no recognized address, turns this red. On the
    /// storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_flood_after_the_object_is_read_past_by_the_next_scan() {
        const BUDGET: usize = 8;
        let _fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        let index = b"DSM/test/junk-flood-after";
        let locator = [0x4F; 32];
        let payload = b"object: ahead of the flood".to_vec();
        let (addr, ..) = put_immutable(&set, NAMESPACE, &payload)
            .await
            .expect("the put");
        append_to_index(&set, index, &locator, &addr)
            .await
            .expect("the append");
        for n in 0..(BUDGET + 4) as u8 {
            let (junk, ..) = put_immutable(&set, NAMESPACE, &[0x6B, n])
                .await
                .expect("a junk put");
            append_to_index(&set, index, &locator, &junk)
                .await
                .expect("a junk append");
        }
        let scan = || resolve_locator_all(&set, index, &locator, BUDGET, objects_named(locator));
        assert_eq!(
            scan().await.expect("the first scan"),
            Discovered::Partial(vec![payload.clone()]),
            "the budget ran out in the flood behind the object"
        );
        assert_eq!(
            scan().await.expect("the second scan"),
            Discovered::Complete(vec![payload.clone()]),
            "the next scan examines the object again and reads on past the flood"
        );
        assert_eq!(
            resolve_locator(&set, index, &locator, BUDGET, objects_named(locator))
                .await
                .expect("the one object"),
            Resolved::Kept(payload)
        );
    }

    /// A locator's candidates are fetched a few at once and kept in the
    /// order they were appended: twenty objects under one locator, more than
    /// are asked for at once, come back in append order, every one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn candidates_fetched_at_once_keep_their_append_order() {
        let _fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        let index = b"DSM/test/candidate-order";
        let locator = [0x4C; 32];
        let mut appended = Vec::new();
        for n in 0..20u8 {
            let payload = vec![n; 1 + usize::from(n)];
            let (addr, ..) = put_immutable(&set, NAMESPACE, &payload)
                .await
                .expect("the put");
            append_to_index(&set, index, &locator, &addr)
                .await
                .expect("the append");
            appended.push(payload);
        }
        let found = resolve_locator_all(&set, index, &locator, 64, |bytes| {
            Some((locator, bytes.to_vec()))
        })
        .await
        .expect("the scan");
        match found {
            Discovered::Complete(objects) => assert_eq!(objects, appended),
            Discovered::Partial(objects) => {
                panic!("every candidate is Stored, yet the scan is partial: {objects:?}")
            }
        }
    }

    /// The positions, in member order, of the members that return bytes for
    /// the object at `addr`.
    async fn holders(set: &StorageSet, addr: &[u8; 32]) -> Vec<usize> {
        SetClient::new(set)
            .expect("the set's members")
            .get_immutable(addr)
            .await
            .iter()
            .enumerate()
            .filter(|(_, read)| matches!(read, ObjectRead::Bytes { .. }))
            .map(|(at, _)| at)
            .collect()
    }

    /// Storage spec §5 rule 7: the members distribute an object among
    /// themselves. A put for the set reaches every member, and the object is
    /// `Stored`. A put at one member alone, marked so, stays at that member.
    /// On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn the_members_copy_an_object_put_for_the_set_to_each_other() {
        let _fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        let payload = b"object: put for the set".to_vec();
        let (addr, took) = put_immutable(&set, NAMESPACE, &payload)
            .await
            .expect("the put");
        assert_eq!(took as usize, set.len(), "every member took it");
        assert_eq!(
            holders(&set, &addr).await,
            (0..set.len()).collect::<Vec<_>>()
        );
        assert_eq!(
            read_stored_bytes(&set, &addr).await.expect("the read-back"),
            Some(payload)
        );

        let alone = b"object: at one member alone".to_vec();
        SetClient::new(&set).expect("the set's members").members()[3]
            .put_immutable(NAMESPACE, &alone)
            .await
            .expect("the member keeps it");
        let at = dsm::storage_object::immutable_addr(NAMESPACE, &alone);
        assert_eq!(holders(&set, &at).await, vec![3]);
    }

    /// SoFi Amendment S43: the writer puts at every member once, each put
    /// marked as a copy. A set-mate that refuses its one put is not asked
    /// again, and no member copies to it: the put counts the four members
    /// that took the object, and they are exactly the members that hold it.
    /// A cold read finds it. On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_copy_a_set_mate_did_not_take_is_counted_out_and_not_put_again() {
        let fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        let payload = b"object: one copy refused".to_vec();
        let addr = dsm::storage_object::immutable_addr(NAMESPACE, &payload);
        let missed = (usize::from(addr[0]) + 1) % set.len();
        let member = set.members()[missed].member_id.clone();
        fleet.nodes().refuse_next_object_write(&member).await;
        let (_, took) = put_immutable(&set, NAMESPACE, &payload)
            .await
            .expect("the put");
        fleet.nodes().accept_object_writes(&[member]).await;
        assert_eq!(took as usize, set.len() - 1, "four members took it");
        assert_eq!(
            holders(&set, &addr).await,
            (0..set.len()).filter(|i| *i != missed).collect::<Vec<_>>(),
            "the members that took it hold it, and only they"
        );
        crate::sdk::final_reads::forget_everything();
        assert_eq!(
            read_stored_bytes(&set, &addr).await.expect("the read"),
            Some(payload)
        );
    }

    /// A member that refuses every write leaves the object `Stored` at the
    /// rest, whether it is a set-mate of the member the address asks first or
    /// that member itself, which then passes the put to the next. On the
    /// storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_member_that_refuses_the_object_leaves_it_stored_at_the_rest() {
        let fleet = Fleet::start();
        crate::sdk::final_reads::forget_everything();
        let set = canonical_set(NETWORK).expect("the pinned set");
        // A set-mate of the member asked first refuses; then the member
        // asked first refuses.
        for (case, beside_first) in [(1u8, 2usize), (2, 0)] {
            let payload = vec![0x5E, case];
            let addr = dsm::storage_object::immutable_addr(NAMESPACE, &payload);
            let refusing = (usize::from(addr[0]) + beside_first) % set.len();
            let member = set.members()[refusing].member_id.clone();
            fleet
                .nodes()
                .refuse_object_writes(std::slice::from_ref(&member))
                .await;
            let (addr, took) = put_immutable(&set, NAMESPACE, &payload)
                .await
                .expect("the put");
            let held = holders(&set, &addr).await;
            assert_eq!(took as usize, set.len() - 1, "four took it");
            assert!(
                !held.contains(&refusing),
                "the refusing member holds nothing"
            );
            assert_eq!(held.len(), set.len() - 1);
            assert_eq!(
                read_stored_bytes(&set, &addr).await.expect("the read-back"),
                Some(payload)
            );
            fleet.nodes().accept_object_writes(&[member]).await;
        }
    }
}
