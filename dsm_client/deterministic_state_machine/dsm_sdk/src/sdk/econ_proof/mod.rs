// SPDX-License-Identifier: MIT OR Apache-2.0

//! The prover side of proof-carrying acceptance (DSM Amendment A47; feature `econ-proof`). Core accepts a payer's
//! step only through the payer's carry (`dsm::economic::peer_lineage`, `dsm::economic::payer_carry`), read before
//! acceptance (`crate::sdk::payer_carries`); this module makes and publishes this device's own carries. Bilateral
//! authentication and finality are unchanged. Without this feature a wallet's payments are accepted by no receiver:
//! at the switch-over the prover is in every wallet build.
//!
//! - After Core admits a position of this device ([`admitted`], called from `finish_admission`), the prover thread
//!   proves its carry ([`job`]): a debit's from its parent carry, then published for the payee ([`transport`]); a
//!   credit's from the payer's carry Core accepted the debit through, kept when Core accepted it
//!   (`crate::sdk::payer_carries::accepted`), else read under the payer's locator and bound to the debit Core
//!   accepted ([`bind`]). Each device checks its own carry against its native post-state.
//! - A missing, late, invalid or unbound carry is a FAIL row, never a fallback ([`store`]).
//! - What each proof cost, what was read on each path and at which positions ([`meter`]), goes to the rows; times come
//!   from the log's own stamps on the host (`scripts/econ_bench.py`), as no clock is read here.
//! - A faucet claim's carry rests on RC_g, the reserve-lineage carry of its release: built from the newest reserve
//!   carry published under its generation's locator, authenticated by Core's reads of two reserve cells, extended
//!   forward only, published for the next claimant once its release reads final ([`job`], [`transport`]).
//! - A position the narrowed carry does not cover is an `uncovered` row; every later carry of the register fails on
//!   it, naming it.

pub mod bind;
pub mod engine;
pub mod history;
pub mod job;
pub mod memory;
pub mod meter;
pub mod store;
pub mod transport;

#[cfg(test)]
mod tests;

/// Core admitted `position` for this device: its carry is proven on the prover thread, after the fact. A position
/// already worked on (a resumed admission finishing again) is not worked on twice.
pub(crate) fn admitted(core: &crate::sdk::core_sdk::CoreSDK, position: u64) {
    meter::own_head(position);
    log::info!("[econ-proof] mark admitted position={position}");
    let Some(head) = core.device_head() else {
        log::error!("[econ-proof] no device head after admitting {position}: no carry is proven for it");
        return;
    };
    let runtime = match tokio::runtime::Handle::try_current() {
        Ok(runtime) => runtime,
        Err(e) => {
            log::error!("[econ-proof] admitted {position} outside the runtime ({e}): no carry is proven for it");
            return;
        }
    };
    let worked = store::with(|s| s.job_verdict(position));
    match worked {
        Ok(Some(verdict)) => {
            log::info!("[econ-proof] position {position} was worked on already ({verdict})");
            return;
        }
        Ok(None) => {}
        Err(why) => {
            log::error!("[econ-proof] the store, before position {position}: {why}; no carry is proven for it");
            return;
        }
    }
    let job = job::Job { position, genesis: head.genesis_digest(), device: head.devid(), runtime };
    if let Err(why) = job::enqueue(job) {
        log::error!("[econ-proof] position {position} was not queued: {why}");
    }
}

/// A point in a payment the host measures from the log's stamps: the payer's tap on Send.
pub(crate) fn mark(event: &str) {
    log::info!("[econ-proof] mark {event}");
}
