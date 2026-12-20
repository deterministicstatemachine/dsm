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
//! - A missing, late, invalid or unbound carry is a FAIL row, never a fallback ([`store`]).
//! - What each proof cost, what was read on each path and at which positions ([`meter`]), goes to the rows; times come
//!   from the log's own stamps on the host (`scripts/econ_bench.py`), as no clock is read here.
//! - A faucet claim's carry rests on RC_g, the reserve-lineage carry of its release: built from the newest reserve
//!   carry published under its generation's locator, authenticated by Core's reads of two reserve cells, extended
//!   forward only, published for the next claimant once its release reads final ([`job`], [`transport`]).
//! - A faucet claim at any position is carried from its parent carry (none at the register's first position) and RC_g.
//! - A SoFi position this device resolved Realized is carried by the third program from the objects its resolution
//!   held ([`resolved`], [`sofi_enc`]), kept as `conditional` and published under locator(G, D, q); a payment after
//!   it is proven over that carry as its parent.
//! - A position the narrowed carry does not cover (a SoFi position resolved Void or with an attempt above 0, another
//!   SoFi step, an offline boundary) is an `uncovered` row; every later carry of the register fails on it, naming it.
//! - Every carry this device keeps (debit, burn, token creation, credit, faucet claim) is published under its own
//!   locator, and published
//!   again until a member takes it ([`job`]): a payee accepts a debit through it, a payer checks its payee's release
//!   through a credit's, and after a restore the device recovers its head carry and its next history witness from
//!   them ([`recover`]).

pub mod bind;
pub mod conditional;
pub mod engine;
pub mod history;
pub mod job;
pub mod memory;
pub mod meter;
pub mod recover;
pub mod resolved;
pub mod sofi_enc;
pub mod store;
pub mod transport;

#[cfg(test)]
mod conditional_tests;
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
    make_job(core, files, network, set, position, job::own_admitted(position));
}

/// Core admitted `q`, a SoFi position of this device it resolved (`admit_resolved_sofi_position`): the job proving
/// its conditional carry is made now from `made`, what was captured of the position's own objects at the admission
/// ([`resolved::capture`]), and runs on the device's prover thread after every earlier position's, as a payment's carry
/// does; its record is published under locator(G, D, q) and owed until a member takes it. A Void resolution or an
/// attempt above zero is made a row naming why its carry is not proven.
pub(crate) fn resolved_sofi(core: &crate::sdk::core_sdk::CoreSDK, set: &crate::sdk::storage_set::StorageSet, q: u64, made: resolved::Made) {
    meter::own_head(q);
    log::info!("[econ-proof] mark admitted position={q} (resolved SoFi)");
    let Some(files) = files_or_log(q) else {
        return;
    };
    if let Some(why) = no_job_because(&files, q) {
        log::info!("[econ-proof] position {q}: {why}");
        return;
    }
    let network = match crate::sdk::economic_admission_flow::committed_network_id() {
        Ok(network) => network,
        Err(e) => {
            log::error!("[econ-proof] the network, after admitting {q} ({e}): no carry is proven for it");
            return;
        }
    };
    let Some(head) = core.device_head() else {
        log::error!("[econ-proof] no device head at position {q}: no carry is proven for it");
        return;
    };
    #[cfg(test)]
    if let Some(why) = job::withheld(&head.devid()) {
        log::info!("[econ-proof] position {q}: {why}");
        return;
    }
    let runtime = match tokio::runtime::Handle::try_current() {
        Ok(runtime) => runtime,
        Err(e) => {
            log::error!("[econ-proof] position {q} outside the runtime ({e}): no carry is proven for it");
            return;
        }
    };
    let job = job::Job {
        position: q,
        genesis: head.genesis_digest(),
        device: head.devid(),
        runtime,
        store: files,
        network,
        set: set.clone(),
        own: Err(format!("position {q} is a resolved SoFi position: its objects are the capture")),
        payer: None,
        resolved: Some(made),
        epoch: job::epoch(),
    };
    if let Err(why) = job::enqueue(job) {
        log::error!("[econ-proof] position {q} was not queued: {why}");
    }
}

/// This device's store, or why there is none (logged).
fn files_or_log(position: u64) -> Option<store::Files> {
    match store::Files::of_this_device() {
        Ok(files) => Some(files),
        Err(why) => {
            log::error!("[econ-proof] the store, at position {position}: {why}; no carry is proven for it");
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
        Err(why) => Some(format!("the store cannot be read ({why}); no carry is proven for it")),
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
    let Some(head) = core.device_head() else {
        log::error!("[econ-proof] no device head at position {position}: no carry is proven for it");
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
        resolved: None,
        epoch: job::epoch(),
    };
    if let Err(why) = job::enqueue(job) {
        log::error!("[econ-proof] position {position} was not queued: {why}");
    }
}

/// A point in a payment the host measures from the log's stamps: the payer's tap on Send.
pub(crate) fn mark(event: &str) {
    log::info!("[econ-proof] mark {event}");
}
