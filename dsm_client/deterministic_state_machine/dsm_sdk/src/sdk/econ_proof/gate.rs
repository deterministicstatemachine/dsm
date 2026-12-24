// SPDX-License-Identifier: MIT OR Apache-2.0

//! The publication rule a restore stands on: this device submits no claim at `q + 1` before its carry at `q`, the
//! history witness for `q + 1` and its sealed head rows at `q` are published and read back from the set.
//!
//! Core makes a claim at `q + 1` final only at the cell routed from the root at `q`, and only naming the claim at `q`
//! (DSM Amendments A14, A48): so whenever a head `h` is final, the claim at `h − 1` is final too, and by this rule its
//! carry, its witness and its rows were published before the claim at `h` was submitted. A device lost after its head
//! is final but before the head's own records went out is therefore restored one step from its parent's
//! ([`crate::sdk::head_rows`]), never from further back.
//!
//! Read back means what every reader of these records takes: the locator's index read across the set, and each
//! candidate's bytes from a member whose bytes re-hash to its address (`payer_carries::read_under`, storage spec §10);
//! the records are published by the rule every record of the prover is (a member took the object and the index
//! entry). No new threshold and no new trust: the gate only orders this device's own publications before its next
//! claim. Finality is Core's, and unchanged.

use crate::sdk::core_sdk::CoreSDK;
use crate::sdk::storage_set::StorageSet;

use super::{bind, engine, job, store, transport};

/// Before this device submits its claim at `position`: its carry at `position − 1`, the history witness for
/// `position`, and its head rows at `position − 1`, each published and read back. The job proving the parent's carry
/// is waited on when it is queued or running, and made once when none ran ([`super::resume_at`]). A record not read
/// back is published once from the store, then read back again. `Err` with the reason when any is still not read
/// back: the claim is held, and its admission resumes later. Nothing is asked of a register's first position, nor of
/// a parent no carry covers (an offline boundary).
pub(crate) async fn parent_published(
    core: &CoreSDK,
    set: &StorageSet,
    position: u64,
) -> Result<(), String> {
    let q = position.checked_sub(1).ok_or("a claim at position 0")?;
    if q == 0 {
        return Ok(());
    }
    let head = core.device_head().ok_or("no device head")?;
    let (genesis, device) = (head.genesis_digest(), head.devid());
    // A test device standing for a wallet built without the prover, which has no gate.
    #[cfg(test)]
    if let Some(why) = job::withheld(&device) {
        log::info!("[econ-proof] gate position={position}: {why}");
        return Ok(());
    }
    let files = store::Files::of_this_device()?;
    wait(&files, q).await?;
    if store::at(&files, |s| s.carry_of(q))?.is_none() {
        if super::successor_step_at(q)?.is_none() {
            log::info!("[econ-proof] gate position={position}: the parent {q} is an offline boundary, which no carry covers");
            return Ok(());
        }
        super::resume_at(core, q);
        wait(&files, q).await?;
    }
    let Some((_, node)) = store::at(&files, |s| s.carry_of(q))? else {
        let row = match store::at(&files, |s| s.last_row(q))? {
            Some((role, verdict, reason)) => format!("its row: {role} {verdict} {reason}"),
            None => "no job came to a verdict on it".into(),
        };
        return Err(format!(
            "no carry at position {q} ({row}): the claim at {position} waits for it"
        ));
    };
    let next = position;
    let records = [
        store::Owed {
            position: q,
            what: store::OWED_CARRY.to_string(),
            locator: transport::locator(&genesis, &device, q),
            record: super::job::published_record(
                set,
                &genesis,
                &device,
                q,
                bind::encode_carry(&engine::decode_node(&node)?)?,
            )
            .await?,
        },
        store::Owed {
            position: q,
            what: store::OWED_WITNESS.to_string(),
            locator: transport::witness_locator(&genesis, &device, q),
            record: store::at(&files, |s| s.history_for(next))?
                .ok_or(format!("no history witness kept for position {next}"))?,
        },
        rows_record(&files, &genesis, &device, q)?,
    ];
    let keys =
        crate::sdk::wallet_backup_flow::keys().map_err(|e| format!("the wallet's keys: {e}"))?;
    let reader = Reader {
        set,
        keys: &keys,
        genesis,
        device,
    };
    let mut missing = Vec::new();
    for owed in &records {
        if let Some(why) = reader.not_read_back(owed).await? {
            log::info!("[econ-proof] gate position={position}: {why}; publishing it");
            missing.push(owed.clone());
        }
    }
    if missing.is_empty() {
        log::info!("[econ-proof] gate position={position}: the parent's carry, witness and rows are read back");
        return Ok(());
    }
    let still = job::publish_once(set, &files, &missing).await;
    if !still.is_empty() {
        return Err(format!(
            "the claim at {position} waits for its parent's records: {}",
            still.join("; ")
        ));
    }
    for owed in &missing {
        if let Some(why) = reader.not_read_back(owed).await? {
            return Err(format!(
                "the claim at {position} waits for its parent's records: {why}"
            ));
        }
    }
    log::info!(
        "[econ-proof] gate position={position}: the parent's records published and read back"
    );
    Ok(())
}

/// Waits off the runtime until the job of `position` is neither queued nor running.
async fn wait(files: &store::Files, position: u64) -> Result<(), String> {
    let files = files.clone();
    tokio::task::spawn_blocking(move || job::wait_unqueued(&files, position))
        .await
        .map_err(|e| format!("waiting on the job at {position}: {e}"))
}

/// The head rows at `q` as the store owes them, or sealed now from this device's head, which is still `q`.
fn rows_record(
    files: &store::Files,
    genesis: &engine::D32,
    device: &engine::D32,
    q: u64,
) -> Result<store::Owed, String> {
    if let Some(owed) = store::at(files, |s| s.owed())?
        .into_iter()
        .find(|owed| owed.position == q && owed.what == store::OWED_ROWS)
    {
        return Ok(owed);
    }
    let sealed = crate::sdk::head_rows::seal_head(q)?;
    Ok(store::Owed {
        position: q,
        what: store::OWED_ROWS.to_string(),
        locator: crate::sdk::head_rows::locator(genesis, device, q),
        record: crate::sdk::head_rows::encode_sealed(&sealed).map_err(|e| e.to_string())?,
    })
}

/// Reads this device's records back from the set.
struct Reader<'a> {
    set: &'a StorageSet,
    keys: &'a dsm::wallet_backup::BackupKeys,
    genesis: engine::D32,
    device: engine::D32,
}

impl Reader<'_> {
    /// Why `owed` is not read back from the set, `None` when it is: a carry or witness whose exact bytes a member
    /// serves under its locator; rows of which a manifest under their locator opens under this wallet's key with
    /// every part it names served. `Err` when no member answered the locator's index.
    async fn not_read_back(&self, owed: &store::Owed) -> Result<Option<String>, String> {
        let index = match owed.what.as_str() {
            store::OWED_CARRY => crate::sdk::payer_carries::NS_LOCATOR,
            store::OWED_WITNESS => transport::NS_WITNESS_LOCATOR,
            store::OWED_ROWS => {
                let found = crate::sdk::head_rows::read(
                    self.set,
                    self.keys,
                    &self.genesis,
                    &self.device,
                    owed.position,
                    Ok,
                )
                .await?;
                return Ok(match found.accepted {
                    Some(_) => None,
                    None => Some(format!(
                        "the rows at position {} are not read back ({} read): {}",
                        owed.position,
                        found.read,
                        found.reasons.join("; ")
                    )),
                });
            }
            other => {
                return Err(format!(
                    "a record of kind {other} is not one the gate reads"
                ))
            }
        };
        let found = crate::sdk::payer_carries::read_under(self.set, index, &owed.locator)
            .await
            .map_err(|e| {
                format!(
                    "reading back the {} at position {}: {e}",
                    owed.what, owed.position
                )
            })?;
        Ok(
            match found.candidates.iter().find(|bytes| **bytes == owed.record) {
                Some(_) => None,
                None => Some(format!(
                    "the {} at position {} is not read back ({} read)",
                    owed.what, owed.position, found.read
                )),
            },
        )
    }
}
