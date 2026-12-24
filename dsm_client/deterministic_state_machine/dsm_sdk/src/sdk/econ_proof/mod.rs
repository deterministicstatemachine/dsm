// SPDX-License-Identifier: MIT OR Apache-2.0

//! The prover side of proof-carrying acceptance (DSM Amendment A47; feature `econ-proof`). Core accepts a payer's
//! step only through the payer's carry (`dsm::economic::peer_lineage`, `dsm::economic::payer_carry`), read before
//! acceptance (`crate::sdk::payer_carries`); this module makes and publishes this device's own carries. Bilateral
//! authentication and finality are unchanged. Without this feature a wallet's payments are accepted by no receiver:
//! at the switch-over the prover is in every wallet build.
//!
//! - Once Core validates a position of this device ([`validated`], called from `finish_admission` before the claim is
//!   registered), its device's prover thread proves its carry ([`job`]): a debit's from its parent carry, published
//!   for the payee ([`transport`]), a burn's and a token creation's the same way from their parent carry; a credit's
//!   from the payer's carry Core accepted the debit through, kept when Core
//!   accepted it (`crate::sdk::payer_carries::accepted`), else read under the payer's locator and bound to the debit
//!   Core accepted ([`bind`]). Nothing is kept or published until Core admits the position ([`admitted`]) with the
//!   claim and root proven. Each device checks its own carry against its native post-state.
//! - A carry that does not prove or bind is a FAIL row, never a fallback ([`store`]). What the storage nodes did not give
//!   yet (a payer's record, a reserve cell) is no verdict: the job is let go and made again at the next sync, or before
//!   the next claim ([`gate`]).
//! - What each proof cost, what was read on each path and at which positions ([`meter`]), goes to the rows; times come
//!   from the log's own stamps on the host (`scripts/econ_bench.py`), as no clock is read here.
//! - A faucet claim's carry rests on RC_g, the reserve-lineage carry of its release: built from the newest reserve
//!   carry published under its generation's locator, authenticated by Core's reads of two reserve cells, extended
//!   forward only, published for the next claimant once its release reads final ([`job`], [`transport`]).
//! - A faucet claim at any position is carried from its parent carry (none at the register's first position) and RC_g.
//! - A resolved SoFi position (a swap of any number of legs, a close, a release) that Realized is carried by its trade's
//!   own proof, which Core made with the vaults' steps over this device's parent carry ([`trader`], SoFi Amendment S48)
//!   and its admission recorded; one that is Void, in its one proof over its parent carry, from the claim `C_q` its
//!   admission recorded ([`resolved`]). A position the carry does
//!   not cover (an offline boundary) is an `uncovered` row; every later carry of the register fails on it, naming it.
//! - Every carry this device keeps (debit, burn, token creation, credit, faucet claim) is published under its own
//!   locator, and published
//!   again until a member takes it ([`job`]): a payee accepts a debit through it, a payer checks its payee's release
//!   through a credit's, and after a restore the device recovers its head carry and its next history witness from
//!   them ([`recover`]).

pub mod bind;
pub mod engine;
pub mod gate;
pub mod history;
pub mod job;
pub mod memory;
pub mod meter;
pub mod recover;
pub mod store;
pub mod trader;
pub mod transport;

#[cfg(test)]
mod tests;

/// Core validated `position` for this device (a successor step), before its claim is registered and read final: the
/// job proving its carry is made now, from the claim it will register (`claim`), the root it installs and the root
/// before it, so the proving overlaps the admission's own network round trips. The carry is kept and published only
/// once [`admitted`] says the position was admitted with that claim and root. A position worked on already, or queued,
/// is not queued again.
pub(crate) fn validated(
    core: &crate::sdk::core_sdk::CoreSDK,
    network: &[u8],
    set: &crate::sdk::storage_set::StorageSet,
    position: u64,
    claim: &[u8],
    root: engine::D32,
    root_prev: engine::D32,
) {
    log::info!("[econ-proof] mark validated position={position}");
    let Some(files) = files_or_log(position) else {
        return;
    };
    if let Some(why) = no_job_because(&files, position) {
        log::info!("[econ-proof] position {position}: {why}");
        return;
    }
    let own = job::own_frozen(position, claim.to_vec(), root, root_prev);
    make_job(core, files, network.to_vec(), set.clone(), position, own);
}

/// Core admitted `position` for this device: the job proving its carry may keep and publish it. A job is made now if
/// none was made at validation in this process (an admission resumed after a restart); a position already worked on
/// is not worked on twice.
pub(crate) fn admitted(core: &crate::sdk::core_sdk::CoreSDK, position: u64) {
    meter::own_head(position);
    log::info!("[econ-proof] mark admitted position={position}");
    let Some(files) = files_or_log(position) else {
        return;
    };
    owe_rows(&files, position);
    job::signal_admitted(&files, position, job::single_root(position));
    if job::is_queued(&files, position) {
        return;
    }
    if let Some(why) = no_job_because(&files, position) {
        log::info!("[econ-proof] position {position}: {why}");
        job::forget_admitted(&files, position);
        return;
    }
    let network = match crate::sdk::economic_admission_flow::committed_network_id() {
        Ok(network) => network,
        Err(e) => {
            log::error!("[econ-proof] the network, after admitting {position} ({e}): no carry is proven for it");
            job::forget_admitted(&files, position);
            return;
        }
    };
    let set = match crate::sdk::storage_set::canonical_set(&network) {
        Ok(set) => set,
        Err(e) => {
            log::error!("[econ-proof] the register set, after admitting {position} ({e}): no carry is proven for it");
            job::forget_admitted(&files, position);
            return;
        }
    };
    make_job(
        core,
        files,
        network,
        set,
        position,
        job::own_admitted(position),
    );
}

/// Core resolved and admitted the SoFi position `position` of this device (`advance_resolved`, then
/// `admit_resolved_sofi_position`, which records its claim `C_q` with the admission): the job proving its carry is
/// made now, from what the store kept of the admission ([`job::own_resolved`]), as [`admitted`] makes a single-root
/// position's. A position worked on already, or queued, is not worked on twice.
pub(crate) fn resolved(core: &crate::sdk::core_sdk::CoreSDK, position: u64) {
    meter::own_head(position);
    log::info!("[econ-proof] mark resolved position={position}");
    let Some(files) = files_or_log(position) else {
        return;
    };
    owe_rows(&files, position);
    if let Some(why) = no_job_because(&files, position) {
        log::info!("[econ-proof] position {position}: {why}");
        return;
    }
    let resolved = match job::own_resolved(position) {
        Ok(resolved) => resolved,
        Err(why) => {
            log::error!(
                "[econ-proof] the resolved position {position} ({why}): no carry is proven for it"
            );
            return;
        }
    };
    let network = match crate::sdk::economic_admission_flow::committed_network_id() {
        Ok(network) => network,
        Err(e) => {
            log::error!("[econ-proof] the network, after resolving {position} ({e}): no carry is proven for it");
            return;
        }
    };
    let set = match crate::sdk::storage_set::canonical_set(&network) {
        Ok(set) => set,
        Err(e) => {
            log::error!("[econ-proof] the register set, after resolving {position} ({e}): no carry is proven for it");
            return;
        }
    };
    make_job_of(
        core,
        files,
        network,
        set,
        position,
        Err("a resolved SoFi position".into()),
        Some(resolved),
    );
}

/// The head rows at `position`, which this device just admitted, sealed and owed to the storage nodes in its store:
/// its carry's job publishes them with the carry, and no claim at `position + 1` is submitted before they are read
/// back ([`gate`]). Sealed now, in the device's own context, while `position` is its head.
fn owe_rows(files: &store::Files, position: u64) {
    let owed = crate::sdk::head_rows::seal_head(position)
        .and_then(|sealed| crate::sdk::head_rows::encode_sealed(&sealed).map_err(|e| e.to_string()))
        .and_then(|record| {
            let (genesis, device) = own_ids()?;
            let at = crate::sdk::head_rows::locator(&genesis, &device, position);
            store::at(files, |s| s.owe(position, store::OWED_ROWS, &at, &record))
        });
    match owed {
        Ok(()) => log::info!("[econ-proof] the head rows at position {position} are owed"),
        Err(why) => log::error!("[econ-proof] the head rows at position {position} were not sealed ({why}): the next claim seals them"),
    }
}

/// This device's `(genesis, device id)`, from the app's state.
fn own_ids() -> Result<(engine::D32, engine::D32), String> {
    let id = |bytes: Option<Vec<u8>>, what: &str| -> Result<engine::D32, String> {
        let bytes = bytes.ok_or(format!("no {what} yet"))?;
        engine::D32::try_from(bytes.as_slice()).map_err(|e| format!("the {what}: {e}"))
    };
    Ok((
        id(
            crate::sdk::app_state::AppState::get_genesis_hash(),
            "genesis",
        )?,
        id(
            crate::sdk::app_state::AppState::get_device_id(),
            "device id",
        )?,
    ))
}

/// The one job for `position`, this device's head, made from its store when none ran for it in this store (a process
/// that stopped between the admission and the job, or before the job ended): as [`admitted`] or [`resolved`] make it.
/// A position whose job ran already has its verdict, and none is made again.
pub(crate) fn resume_at(core: &crate::sdk::core_sdk::CoreSDK, position: u64) {
    let Some(files) = files_or_log(position) else {
        return;
    };
    if let Some(why) = no_job_because(&files, position) {
        log::info!("[econ-proof] position {position}: {why}");
        return;
    }
    match crate::storage::client_db::economic_lineage::get_admitted_at(position) {
        Ok(Some(dsm::economic::lineage::AdmittedEconomicPosition::SingleRoot { .. })) => {
            admitted(core, position)
        }
        Ok(Some(dsm::economic::lineage::AdmittedEconomicPosition::ResolvedSofi { .. })) => {
            resolved(core, position)
        }
        Ok(Some(dsm::economic::lineage::AdmittedEconomicPosition::UnresolvedSofi { .. })) => {
            log::info!(
                "[econ-proof] position {position} is not resolved yet: no carry is proven for it"
            )
        }
        Ok(None) => log::info!("[econ-proof] this device admitted nothing at {position}"),
        Err(e) => log::error!(
            "[econ-proof] the admitted position {position} ({e}): no carry is proven for it"
        ),
    }
}

/// At start, and on each sync: the admitted head's job, when no job came to a verdict on it ([`resume_at`]): none ran,
/// one was let go, or the process ended before one finished. A position with a verdict is never worked on again. With
/// the carry held, the prover is started and publishes what the store still owes ([`job::publish_owed`]).
pub(crate) fn resume_head(core: &crate::sdk::core_sdk::CoreSDK) {
    let head = match crate::storage::client_db::economic_lineage::get_admitted() {
        Ok(Some(head)) => head.economic_position(),
        Ok(None) => return,
        Err(e) => {
            log::error!("[econ-proof] the admitted head ({e}): no job is resumed");
            return;
        }
    };
    if head == 0 {
        return;
    }
    let Some(files) = files_or_log(head) else {
        return;
    };
    match store::at(&files, |s| s.carry_of(head)) {
        Ok(Some(_)) => {
            // Kept, and the process ended before its records were published: they go out with the job made again.
            if no_job_because(&files, head).is_none() {
                return resume_at(core, head);
            }
            if let Err(why) = publish_owed(&files) {
                log::error!("[econ-proof] the prover was not started: {why}");
            }
        }
        Ok(None) => match successor_step_at(head) {
            Ok(Some(())) => resume_at(core, head),
            Ok(None) => log::info!(
                "[econ-proof] the head {head} is an offline boundary, which no carry covers"
            ),
            Err(why) => log::error!("[econ-proof] the head {head}: {why}"),
        },
        Err(why) => log::error!("[econ-proof] the store, at the head {head}: {why}"),
    }
}

/// The prover of `files` started, and what the store owes published on it ([`job::publish_owed`]).
fn publish_owed(files: &store::Files) -> Result<(), String> {
    let network = crate::sdk::economic_admission_flow::committed_network_id()
        .map_err(|e| format!("the network: {e}"))?;
    let set = crate::sdk::storage_set::canonical_set(&network)
        .map_err(|e| format!("the register set: {e}"))?;
    let runtime =
        tokio::runtime::Handle::try_current().map_err(|e| format!("outside the runtime: {e}"))?;
    job::publish_owed(files, set, runtime)
}

/// Whether `position` of this device is a step a carry is proven of (a successor step, or a resolved SoFi position):
/// `Some` when it is, `None` for an offline boundary, which no carry covers.
pub(crate) fn successor_step_at(position: u64) -> Result<Option<()>, String> {
    use crate::storage::client_db::economic_lineage;
    match economic_lineage::get_admitted_at(position)
        .map_err(|e| format!("the admitted position {position}: {e}"))?
    {
        Some(dsm::economic::lineage::AdmittedEconomicPosition::SingleRoot { .. }) => {}
        Some(_) => return Ok(Some(())),
        None => return Err(format!("this device admitted nothing at {position}")),
    }
    let (_, claim) = economic_lineage::get_frozen_root_claim(position)
        .map_err(|e| format!("the frozen claim at {position}: {e}"))?
        .ok_or(format!("no frozen claim at {position}"))?;
    job::successor_claim(position, &claim)
}

/// This device's store, or why there is none (logged).
fn files_or_log(position: u64) -> Option<store::Files> {
    match store::Files::of_this_device() {
        Ok(files) => Some(files),
        Err(why) => {
            log::error!(
                "[econ-proof] the store, at position {position}: {why}; no carry is proven for it"
            );
            None
        }
    }
}

/// Why no job is made for `position` of the device whose store is `files`: one is queued, or one ran (its verdict),
/// or the store cannot be read (nothing is proven twice over it). None when a job is to be made.
fn no_job_because(files: &store::Files, position: u64) -> Option<String> {
    if job::is_queued(files, position) {
        return Some("queued already".into());
    }
    match store::at(files, |s| s.job_verdict(position)) {
        Ok(Some(verdict)) => Some(format!("worked on already ({verdict})")),
        Ok(None) => None,
        Err(why) => Some(format!(
            "the store cannot be read ({why}); no carry is proven for it"
        )),
    }
}

/// Makes and queues the job for `position`, capturing what it reads of this device now.
fn make_job(
    core: &crate::sdk::core_sdk::CoreSDK,
    files: store::Files,
    network: Vec<u8>,
    set: crate::sdk::storage_set::StorageSet,
    position: u64,
    own: Result<job::Own, String>,
) {
    make_job_of(core, files, network, set, position, own, None)
}

/// [`make_job`], for a resolved SoFi position too (`resolved`, captured when Core admitted it).
fn make_job_of(
    core: &crate::sdk::core_sdk::CoreSDK,
    files: store::Files,
    network: Vec<u8>,
    set: crate::sdk::storage_set::StorageSet,
    position: u64,
    own: Result<job::Own, String>,
    resolved: Option<job::ResolvedOwn>,
) {
    let Some(head) = core.device_head() else {
        log::error!(
            "[econ-proof] no device head at position {position}: no carry is proven for it"
        );
        return;
    };
    #[cfg(test)]
    if let Some(why) = job::withheld(&head.devid()) {
        log::info!("[econ-proof] position {position}: {why}");
        return;
    }
    let runtime = match tokio::runtime::Handle::try_current() {
        Ok(runtime) => runtime,
        Err(e) => {
            log::error!("[econ-proof] position {position} outside the runtime ({e}): no carry is proven for it");
            return;
        }
    };
    let payer = job::payer_held(&own);
    let job = job::Job {
        position,
        genesis: head.genesis_digest(),
        device: head.devid(),
        runtime,
        store: files,
        network,
        set,
        own,
        payer,
        resolved,
        epoch: job::epoch(),
        admission: job::Admission::Awaited,
    };
    if let Err(why) = job::enqueue(job) {
        log::error!("[econ-proof] position {position} was not queued: {why}");
    }
}

/// A point in a payment the host measures from the log's stamps: the payer's tap on Send.
pub(crate) fn mark(event: &str) {
    log::info!("[econ-proof] mark {event}");
}
