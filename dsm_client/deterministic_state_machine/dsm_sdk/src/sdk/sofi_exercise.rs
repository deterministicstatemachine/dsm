// SPDX-License-Identifier: Apache-2.0

//! Section 17.5 and stage 8 of §31, rebuild step R11: the exercise, written
//! to every successor key of a route and read back as the ladder reads it.
//!
//! After `F` registers, any party MAY write the exercise (P2): the object
//! carries `F`, which only the trader could sign, and everything else in it
//! is bound to `F` by hashed preimages, so a relayer adds nothing and can
//! forge nothing. Each leg's cell is `K^(a_j)` of vault `v_j` at parent
//! `R_j` ([`AttemptCell`]), routed by the vault's storage seed over the
//! network's pinned set and written along that route, leader first (storage
//! spec §9); the member stores bytes and decides nothing. What counts at a
//! key is Core's (`sofi::exercise::exercise_names_key`): the first exercise
//! at the leader whose `F` names `(v, a)` and whose `P` names `(v, R_n)`.

use dsm::sofi::exercise::{AttemptCell, RecognizedExercise};
use dsm::sofi::wire::SofiExercise;
use dsm::types::error::DsmError;

use crate::sdk::route_seats::{write_recorded, AtLeader};
use crate::sdk::storage_set::StorageSet;

type D32 = [u8; 32];

fn err(what: &str, e: impl core::fmt::Display) -> DsmError {
    DsmError::verification(format!("{what}: {e}"))
}

/// One leg's cell write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegWrite {
    pub vault_id: D32,
    pub parent_root: D32,
    pub attempt: u64,
    pub key: D32,
    /// What the write got at the key's leader: its link, the key taken by
    /// another exercise first there, or no answer.
    pub leader: AtLeader,
}

/// `K^(attempt)` of `vault_id` at `parent_root`, routed over `set`: the
/// network's pinned set, as `storage_set::canonical_set` resolved and
/// checked it.
pub(crate) fn attempt_cell(
    set: &StorageSet,
    vault_id: &D32,
    parent_root: &D32,
    attempt: u64,
) -> Result<AttemptCell, DsmError> {
    let members = crate::sdk::storage_set::as_ccb_members(set)?;
    AttemptCell::new(vault_id, parent_root, attempt, &members, &set.id())
        .map_err(|e| err("attempt cell", format!("{e:?}")))
}

/// Point each of the operation's vaults' header cells at the operation
/// `bytes` are, a swap, a close or a release: the address a reader finds a
/// vault's newest state and proof at, and checks by the proof the operation
/// carries. DSM settles the operation once, at its own keys; the header only
/// points at it, so the pointer is put at the header cell's leader alone and
/// nothing is read back. The leader keeps only an operation whose proof
/// extends its last entry (SoFi Amendment S41), so an older operation never
/// displaces a newer one there, whoever writes it, and the pointer is put
/// without reading the leader first (SoFi Amendment S42). Only a put the
/// leader did not take is followed by a read of its last entry: one already
/// pointing at this generation of the vault or a newer one makes the
/// pointer moot. The vaults whose header leader did not answer. The trader
/// writes each owed pointer on its own ([`publish_owed_headers`]); this is
/// every vault of one operation at once.
#[cfg(test)]
pub(crate) async fn write_headers(
    set: &StorageSet,
    recognized: &RecognizedExercise,
    bytes: &[u8],
) -> Result<Vec<D32>, DsmError> {
    // Each vault's header is its own cell on its own route: all at once.
    let pointed = futures::future::try_join_all(
        recognized
            .records()
            .iter()
            .map(|record| write_header(set, recognized, &record.header().vault_id, bytes)),
    )
    .await?;
    Ok(recognized
        .records()
        .iter()
        .zip(pointed)
        .filter(|(_, header)| *header == Header::Owed)
        .map(|(record, _)| record.header().vault_id)
        .collect())
}

/// Where one vault's header stands after its pointer was put.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    /// It points at the operation, or at a newer generation of the vault.
    Points,
    /// Its leader did not answer, or holds an older generation: still owed.
    Owed,
}

/// [`write_headers`] for one of the operation's vaults, `vault_id`.
async fn write_header(
    set: &StorageSet,
    recognized: &RecognizedExercise,
    vault_id: &D32,
    bytes: &[u8],
) -> Result<Header, DsmError> {
    let Some(record) = recognized
        .records()
        .iter()
        .find(|record| record.header().vault_id == *vault_id)
    else {
        return Err(err("header", "the operation names no record of this vault"));
    };
    let generation = record.header().generation;
    let members = crate::sdk::storage_set::as_ccb_members(set)?;
    let seats = crate::sdk::route_seats::NodeSeats::new(set)?;
    let cell =
        dsm::sofi::exercise::HeaderCell::new(vault_id, record.chain_start(), &members, &set.id())
            .map_err(|e| err("header cell", format!("{e:?}")))?;
    if crate::sdk::route_seats::put_at_leader(set, cell.routed(), bytes).await? == AtLeader::Link {
        return Ok(Header::Points);
    }
    // Not taken: refused as no extension of the leader's last entry, or
    // not answered. Its last entry says which.
    let Some(newest) =
        crate::sdk::route_seats::leader_entries(&seats, cell.routed(), 1, &|entry: &[u8]| {
            cell.operation(entry)
        })
        .await
    else {
        return Ok(Header::Owed);
    };
    let pointed = newest
        .iter()
        .flat_map(|operation| operation.records())
        .filter(|held| held.header().vault_id == *vault_id)
        .map(|held| held.header().generation)
        .max();
    Ok(match pointed {
        Some(pointed) if pointed >= generation => Header::Points,
        _ => Header::Owed,
    })
}

/// Publish the header pointers this trader owes, each retried on its own:
/// the operations they point at are settled and recorded already, so only
/// the publication is asked again. A pointer the header's leader took, or
/// one a newer generation there makes moot, is no longer owed. Each owed
/// pointer is its own vault's header, written once; the vaults are written
/// at once, and one vault's generations in order, since its leader keeps
/// only an entry that extends its last.
pub(crate) async fn publish_owed_headers(set: &StorageSet) -> Result<(), DsmError> {
    let owed = crate::storage::client_db::sofi_vault_head::owed_headers()
        .map_err(|e| err("owed headers", e))?;
    let mut by_vault: std::collections::BTreeMap<D32, Vec<(u64, Vec<u8>)>> =
        std::collections::BTreeMap::new();
    for (vault_id, generation, operation) in owed {
        by_vault
            .entry(vault_id)
            .or_default()
            .push((generation, operation));
    }
    futures::future::try_join_all(
        by_vault
            .into_iter()
            .map(|(vault_id, generations)| async move {
                for (generation, operation) in generations {
                    let Some(recognized) = dsm::sofi::exercise::recognize_exercise(&operation)
                    else {
                        return Err(err(
                            "owed header",
                            "an owed operation that does not recognize",
                        ));
                    };
                    if write_header(set, &recognized, &vault_id, &operation).await? == Header::Owed
                    {
                        log::info!(
                    "[sofi header] vault generation {generation}: the header leader did not \
                     answer; still owed"
                );
                        continue;
                    }
                    crate::storage::client_db::sofi_vault_head::header_paid(&vault_id, generation)
                        .map_err(|e| err("owed headers", e))?;
                }
                Ok::<_, DsmError>(())
            }),
    )
    .await?;
    Ok(())
}

/// The leg writes `legs` of the operation `bytes` are, with its vaults'
/// header cells pointed at it once every leg's key holds it at its leader:
/// what a relay carrying another trader's exercise does, the trader having
/// stopped before it published. The header is discovery only (SoFi
/// Amendment S41): the pointers are owed here like the trader's own and
/// published by [`publish_owed_headers`], so a header leader that does not
/// answer leaves them owed, changes nothing of the legs, and never makes
/// the relay carry the settlement again.
pub(crate) async fn with_headers(
    set: &StorageSet,
    recognized: &RecognizedExercise,
    bytes: &[u8],
    legs: Vec<LegWrite>,
) -> Result<Vec<LegWrite>, DsmError> {
    if legs.iter().all(|leg| leg.leader == AtLeader::Link) {
        for record in recognized.records() {
            crate::storage::client_db::sofi_vault_head::owe_header(
                &record.header().vault_id,
                record.header().generation,
                bytes,
            )
            .map_err(|e| err("owed header", e))?;
        }
        publish_owed_headers(set).await?;
    }
    Ok(legs)
}

/// Write `exercise` to every successor key its `F` names — `K^(a_j)` of
/// `v_j` at the parent `R_j` its `P` names — along each cell's route,
/// continuing an earlier write of the same bytes. The trader points its
/// vaults' header cells at it once it has settled ([`write_headers`]). The
/// bytes are the same at every seat. Each leg's key is its own vault's cell on its own route, so
/// the legs are written at once, and reported in the order `F` names them.
pub async fn write_exercise(
    set: &StorageSet,
    exercise: &SofiExercise,
    recognized: &RecognizedExercise,
) -> Result<Vec<LegWrite>, DsmError> {
    let bytes = exercise.encode();
    let bytes = &bytes;
    // The same bytes go to every key and every seat, and again to each
    // header's leader: they leave this device once, and each write names
    // them (`crate::sdk::value_parts`).
    crate::sdk::route_seats::NodeSeats::new(set)?
        .put_value_parts(bytes)
        .await;
    let legs = futures::future::try_join_all(recognized.fulfillment().body.attempts().iter().map(
        |attempt| async move {
            let leg = recognized
                .precommit()
                .legs()
                .iter()
                .find(|l| l.vault_id == attempt.vault_id)
                .ok_or_else(|| err("exercise", "an attempt names a vault P has no leg for"))?;
            let cell = attempt_cell(set, &leg.vault_id, &leg.parent_root, attempt.attempt)?;
            let write = write_recorded(set, cell.routed(), &cell.keeps(), bytes).await?;
            Ok::<_, DsmError>(LegWrite {
                vault_id: leg.vault_id,
                parent_root: leg.parent_root,
                attempt: attempt.attempt,
                key: *cell.routed().key(),
                leader: write.leader(),
            })
        },
    ))
    .await?;
    Ok(legs)
}
