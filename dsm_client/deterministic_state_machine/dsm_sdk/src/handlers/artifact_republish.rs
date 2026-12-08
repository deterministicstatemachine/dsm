// SPDX-License-Identifier: MIT OR Apache-2.0

//! The sweep for frozen publication artifacts.
//!
//! Every artifact a canonical advance froze (`frozen_publication_artifact`)
//! is owed to the storage set it was frozen FOR until that set holds it as
//! `Stored` (storage spec §5 rule 6). This sweep — run at cold boot, on every
//! `storage.sync` pass, and by an admission before it registers — puts the
//! exact frozen bytes to every member of that set at once, and takes three
//! members' answers that they took them as `Stored` (SoFi Amendment S44). It
//! resolves the row's frozen `storage_set_id` through the local catalog and,
//! if that fails, leaves the row pending: it never substitutes another set.
//! It never signs, never rebuilds from a later head, and knows nothing about
//! what an artifact means (`purpose` is opaque).

use crate::sdk::storage_set::{StorageSet, StorageSetCatalog};
use crate::storage::client_db::frozen_publication_artifact as fpa;

/// Bounded work per pass so a large backlog cannot starve the rest of a sync.
pub(crate) const ARTIFACT_REPUBLISH_ROWS_PER_POLL: u32 = 8;

/// Put up to [`ARTIFACT_REPUBLISH_ROWS_PER_POLL`] unpublished artifacts at
/// every member. Returns how many were established `Stored` in this pass.
/// A row that is not yet `Stored` records why on the row and never aborts the
/// pass.
pub(crate) async fn republish_unpublished_artifacts() -> Result<u32, String> {
    let rows = fpa::list_unpublished_artifacts(ARTIFACT_REPUBLISH_ROWS_PER_POLL)
        .map_err(|e| format!("list unpublished artifacts: {e}"))?;
    let stored = republish_rows(rows).await?;
    Ok(stored + publish_lineage_debt().await?)
}

/// Shared-lineage objects owed per pass (SoFi Amendment S23). A reader that
/// walked a long history owes a hint per generation whose own hint it did
/// not find; they are put at once, apart from the admission evidence the
/// main pass bounds.
pub(crate) const LINEAGE_OBJECTS_PER_POLL: u32 = 64;

/// Put the shared-lineage objects this device owes at every member, then
/// make the epoch-index appends owed for those `Stored`. Returns how many
/// objects were established `Stored` and appends made. A row not yet done
/// records why and stays owed.
pub(crate) async fn publish_lineage_debt() -> Result<u32, String> {
    use crate::storage::client_db::lineage_publication as owed;
    let rows = fpa::list_unpublished_with_purpose(owed::PURPOSE, LINEAGE_OBJECTS_PER_POLL)
        .map_err(|e| format!("list owed lineage objects: {e}"))?;
    let stored = republish_rows(rows).await?;
    let due = owed::appends_due(LINEAGE_OBJECTS_PER_POLL)
        .map_err(|e| format!("list owed lineage appends: {e}"))?;
    if due.is_empty() {
        return Ok(stored);
    }
    let catalog = StorageSetCatalog::from_env_config()
        .map_err(|e| format!("storage-set catalog unavailable: {e}"))?;
    let catalog = &catalog;
    let made = futures::future::join_all(due.iter().map(|append| async move {
        let Some(set) = catalog.resolve(&append.storage_set_id) else {
            return Err(
                "the owed storage set is not resolvable through the local catalog".to_string(),
            );
        };
        let Some((_, addr)) = fpa::parse_immutable_object_key(&append.object_key) else {
            return Err(format!("{} is not an object address", append.object_key));
        };
        crate::sdk::storage_io::append_to_index(
            set,
            dsm::common::domain_tags::TAG_DSM_SHARED_LINEAGE_EPOCH_LOCATOR.source_bytes(),
            &append.locator,
            &addr,
        )
        .await
        .map_err(|e| e.to_string())
    }))
    .await;
    let mut appended = 0u32;
    for (append, made) in due.iter().zip(made) {
        match made {
            Ok(members) if members > 0 => {
                owed::appended(append).map_err(|e| e.to_string())?;
                appended += 1;
            }
            Ok(..) => {
                owed::not_appended(append, "no member appended it").map_err(|e| e.to_string())?
            }
            Err(why) => owed::not_appended(append, &why).map_err(|e| e.to_string())?,
        }
    }
    Ok(stored + appended)
}

/// Put every unpublished artifact frozen in the same advance as the one at
/// `object_key` (an admission's manifest: its evidence) at every member.
/// The sweep takes the oldest rows first, so an admission behind a backlog
/// would wait passes for its own evidence; this publishes that evidence by
/// key, whatever is older. Returns how many were established `Stored`.
pub(crate) async fn republish_frozen_with(object_key: &str) -> Result<u32, String> {
    let rows = fpa::list_unpublished_frozen_with(object_key)
        .map_err(|e| format!("list the artifacts frozen with {object_key}: {e}"))?;
    republish_rows(rows).await
}

/// Continue this device's route-chain writes at the seats that did not
/// answer (storage spec §9 rule 8): how many writes are now linked at every
/// seat. Independent of the republish pass; neither is a condition of the
/// other.
pub(crate) async fn continue_route_writes() -> Result<u32, String> {
    let catalog =
        StorageSetCatalog::from_env_config().map_err(|e| format!("no storage-set catalog: {e}"))?;
    crate::sdk::route_seats::continue_recorded_writes(&catalog)
        .await
        .map_err(|e| format!("route-chain writes not continued: {e}"))
}

/// Put `payload` at every member of `set` at once: whether three members
/// answered that they took it, which the producer takes as `Stored` (SoFi
/// Amendment S42, extended to every frozen artifact by S44). Nothing is read
/// back: every reader decides `Stored` from the members' bytes (storage spec
/// §5 rule 6), so a member whose answer is untrue costs availability only. A
/// row short of three stays owed, and the next pass puts it again.
async fn put_and_confirm(
    set: &StorageSet,
    namespace: dsm::crypto::domain::TaggedHashDomain<'_>,
    addr: &[u8; 32],
    payload: &[u8],
) -> Result<bool, String> {
    let (put_addr, took) = crate::sdk::storage_io::put_immutable(set, namespace, payload)
        .await
        .map_err(|e| e.to_string())?;
    if put_addr != *addr {
        return Err("the payload is not the object at its address".into());
    }
    log::debug!(
        "[artifact republish] {took}/{} members took the object",
        set.len()
    );
    Ok(took as usize >= dsm::sofi::wire::STORAGE_FINALITY_COUNT)
}

/// Whether `Stored` holds for exactly `payload` at `addr`, read from the
/// members first: an object its author already published is `Stored` there,
/// and is read once and not put again. One short of `Stored` is put at every
/// member and read again ([`crate::sdk::storage_io::read_back_or_repair`]).
async fn read_or_put(
    set: &StorageSet,
    namespace: dsm::crypto::domain::TaggedHashDomain<'_>,
    addr: &[u8; 32],
    payload: &[u8],
) -> Result<bool, String> {
    if dsm::storage_object::immutable_addr(namespace, payload) != *addr {
        return Err("the payload is not the object at its address".into());
    }
    let stored = crate::sdk::storage_io::read_back_or_repair(set, namespace, payload)
        .await
        .map_err(|e| e.to_string())?;
    Ok(stored.as_deref() == Some(payload))
}

/// What putting one row came to.
enum Published {
    /// The row's set is not resolvable through the local catalog.
    NoSet,
    /// The row's key is not an object address.
    NotAnAddress,
    /// Put at every member: whether three of them took it.
    Put(Result<bool, String>),
}

/// The pass proper, over an already-selected batch.
async fn republish_rows(rows: Vec<fpa::FrozenArtifact>) -> Result<u32, String> {
    if rows.is_empty() {
        return Ok(0);
    }
    let catalog = StorageSetCatalog::from_env_config()
        .map_err(|e| format!("storage-set catalog unavailable: {e}"))?;
    let mut stored = 0u32;
    // Each row is an object of its own: every row's put runs at once, and
    // each row's state is recorded in row order after.
    let catalog = &catalog;
    let published = futures::future::join_all(rows.iter().map(|row| async move {
        // THE SET IS THE ROW'S, NOT OURS. An id the catalog cannot re-derive
        // means this device does not know how to reach that set; the bytes
        // stay owed, and are sent nowhere else.
        let Some(set) = catalog.resolve(&row.storage_set_id) else {
            return Published::NoSet;
        };
        let Some((namespace, addr)) = fpa::parse_immutable_object_key(&row.object_key) else {
            return Published::NotAnAddress;
        };
        Published::Put(put_and_confirm(set, namespace, &addr, &row.payload).await)
    }))
    .await;
    for (row, published) in rows.iter().zip(published) {
        let confirmed = match published {
            Published::NoSet => {
                fpa::upsert_artifact_publication_state(
                    &row.object_key,
                    fpa::ArtifactState::PublicationPending,
                    "the frozen storage set is not resolvable through the local catalog",
                )
                .map_err(|e| e.to_string())?;
                continue;
            }
            Published::NotAnAddress => {
                return Err(format!(
                    "frozen artifact {} has a key that is not an object address",
                    row.object_key
                ))
            }
            Published::Put(confirmed) => confirmed,
        };
        match confirmed {
            Ok(true) => {
                fpa::upsert_artifact_publication_state(
                    &row.object_key,
                    fpa::ArtifactState::Stored,
                    "",
                )
                .map_err(|e| e.to_string())?;
                stored += 1;
                log::info!(
                    "[artifact republish] {} ({}) Stored",
                    row.object_key,
                    row.purpose
                );
            }
            Ok(false) => {
                fpa::upsert_artifact_publication_state(
                    &row.object_key,
                    fpa::ArtifactState::PublicationPending,
                    "Stored not established yet: fewer than three members return the bytes",
                )
                .map_err(|e| e.to_string())?;
            }
            Err(e) => {
                fpa::upsert_artifact_publication_state(
                    &row.object_key,
                    fpa::ArtifactState::PublicationPending,
                    &e,
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(stored)
}

/// Cold-boot / warm-swap entry: run one pass in the background. Errors are
/// logged; the `storage.sync` pass retries.
pub(crate) fn spawn_frozen_artifact_republish(origin: &'static str) {
    crate::runtime::get_runtime().spawn(async move {
        match republish_unpublished_artifacts().await {
            Ok(0) => {}
            Ok(n) => log::info!("[SDK] frozen artifact republish ({origin}): {n} Stored"),
            Err(e) => log::warn!("[SDK] frozen artifact republish ({origin}): {e}"),
        }
        match continue_route_writes().await {
            Ok(0) => {}
            Ok(n) => log::info!("[SDK] route-chain continuation ({origin}): {n} linked"),
            Err(e) => log::warn!("[SDK] route-chain continuation ({origin}): {e}"),
        }
    });
}

/// Have an already-VERIFIED foreign evidence closure `Stored` on `set`: for
/// each exact `(namespace, inner addr, exact bytes)` the recording fetch
/// boundary captured, read the bytes back from the members, and put them to
/// every member and read again when they are short of `Stored`. Objects already recorded `Stored` are skipped;
/// each object established `Stored` is recorded. The foreign bytes are not
/// frozen locally — the frozen backlog is this device's own admission
/// evidence.
///
/// `Err` names the first object not yet `Stored`: the caller treats it as
/// incomplete (retried on the next poll), never as an attack.
pub(crate) async fn ensure_closure_stored(
    set: &StorageSet,
    closure: &[(
        dsm::crypto::domain::TaggedHashDomain<'static>,
        [u8; 32],
        Vec<u8>,
    )],
) -> Result<(), String> {
    // Each object is one of its own, put and read back by itself: the ones not
    // yet known `Stored` go at once (three a transfer, ~0.35 s each on the rig
    // phones one after another, 2026-11-21), and each is recorded, and the
    // first not `Stored` named, in the closure's order.
    let mut owed = Vec::new();
    for (namespace, inner, bytes) in closure {
        let ns = core::str::from_utf8(namespace.source_bytes())
            .map_err(|e| format!("immutable namespace: {e}"))?;
        if crate::storage::client_db::economic_lineage::is_addr_stored(ns, inner)
            .map_err(|e| format!("Stored memo read: {e}"))?
        {
            continue;
        }
        owed.push((ns, namespace, inner, bytes));
    }
    let confirmed =
        futures::future::join_all(owed.iter().map(|(_, namespace, inner, bytes)| async move {
            let addr = dsm::storage_object::immutable_addr_from_inner(**namespace, inner);
            read_or_put(set, **namespace, &addr, bytes).await
        }))
        .await;
    for ((ns, _, inner, _), confirmed) in owed.iter().zip(confirmed) {
        if !confirmed? {
            return Err(format!(
                "evidence closure object {ns}::{} is not Stored yet — retry later",
                crate::util::text_id::encode_base32_crockford(*inner)
            ));
        }
        crate::storage::client_db::economic_lineage::record_addr_stored(ns, inner)
            .map_err(|e| format!("Stored memo write: {e}"))?;
    }
    Ok(())
}
