// SPDX-License-Identifier: MIT OR Apache-2.0

//! The econ-proof prover: one thread per device, one job per position, in order. A job is made as soon as its inputs
//! exist: when Core has validated the position, before its claim is registered and read final (see [`super::validated`]),
//! so the proving overlaps the admission's own network round trips. Its carry is kept and published only once the
//! position is admitted, and only if what was admitted is what was proven ([`wait_admitted`]).
//!
//! - A debit (a transfer this device paid, of any token, or a burn): prove its carry from the parent carry, check it
//!   against the native post-state, keep it, publish the bundle under the payer's locator.
//! - A token creation: prove its carry from the parent carry and the token's anchored policy (the bytes this device
//!   adopted when it created the token, captured when the job is made, else read by their commit from the storage
//!   nodes, which the proof re-hashes to the commit), check it against the native post-state, keep it, publish it
//!   under this device's locator.
//! - A credit (a peer's debit this device received): the payer's carry Core accepted the debit through (DSM Amendment
//!   A47, held when the job was made), else read under its locator and bound to the debit Core accepted; prove this
//!   device's own carry from it, check it against the native post-state, keep it, publish it under this device's
//!   locator (the payer checks the release of its payment through it).
//! - A faucet claim: build RC_g, the reserve-lineage carry of the claim's release, from the newest reserve carry
//!   published under its generation's locator (authenticated by Core's reads of two reserve cells), catching up only
//!   forward through releases Core reads final, or from R_0 when no carry is published below it within
//!   [`RESERVE_CATCH_UP_AT_MOST`] generations of it; publish each RC built once its release reads final; then prove the
//!   claim's carry at any position from RC_g and the parent carry (none at the register's first position), check it
//!   against the native post-state, keep it, publish it under this device's locator.
//! - Every record a job publishes that no member takes is owed, kept in the store, and published again on the device's
//!   prover thread under the SDK's retry schedule until it is taken ([`Retry`]): delivery only, never acceptance.
//! - Any other position (no debit, a credit source the carry does not cover: a SoFi step, an offline boundary): an
//!   `uncovered` row naming what it is. The narrowed carry does not cover it, and every later carry of the register
//!   rests on it.
//!
//! Everything a job reads of the device (its frozen objects, the roots, the state Core kept of a payer, the carry Core
//! accepted) is captured in the device's own context when the job is made, and each device has its own store
//! ([`store::Files`]): the prover never reads whichever device is entered later in a process that holds several.
//! A job whose position does not prove records a FAIL with its reason, and every later carry of the register fails with
//! it (each rests on its parent): nothing is proven in place of what is missing. A job that could not read something yet
//! records nothing and is made again ([`Outcome::LetGo`]): evidence that cannot be obtained yet is not a verdict.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Condvar, Mutex};

use dsm::common::domain_tags as tags;
use dsm::economic::credit::{CreditSource, CreditSourceNativeReserveRelease};
use dsm::economic::lineage::AdmittedEconomicPosition;
use dsm::economic::native_reserve::{NativeReserveState, SuccessorRead, VerifiedRelease};
use dsm::economic::provenance::PeerLineageFailure;
use econ_aggregation::endpoint::{accept_reserve_head, reserve_cells_to_read, ReserveCell, ReserveHead};

use super::bind::{self, NativeDebit, NativeOwn};
use super::engine::{self, Node, RawCredit, RawStep, Recorder, D32};
use super::store::{self, Check, MetricsRow, Verdict};
use super::{history, meter, transport};

/// The payee reads the payer's locator this many times at most, `FETCH_SPACING` apart (ten minutes, counted from the
/// start of the payee's own job), before it records the payer's carry missing: long enough for the payer's whole
/// debit carry on the phones, so a slow carry is measured rather than counted missing.
const FETCH_ATTEMPTS: u64 = 300;
const FETCH_SPACING: std::time::Duration = std::time::Duration::from_secs(2);
/// A reserve cell read that is not decided yet (held at the leader, or unavailable) is read again this many times at
/// most, `FETCH_SPACING` apart.
const RESERVE_READ_ATTEMPTS: u64 = 60;
/// How many generations below a claim's the claimant looks for a published reserve carry to extend. With none there, the
/// job is let go until one is published: no catch-up reconstructs the reserve's history from further back.
pub const RESERVE_CATCH_UP_AT_MOST: u64 = 8;
/// A proven job waits at most this many times `FETCH_SPACING` for its position to be admitted. Past it, the job is
/// let go with no verdict: an admission held for resume makes its job again when it finishes ([`super::admitted`]).
const ADMISSION_WAITS: u64 = 60;

/// One position of this device, and what its carry is proven from, captured when the job was made.
pub struct Job {
    pub position: u64,
    pub genesis: D32,
    pub device: D32,
    pub runtime: tokio::runtime::Handle,
    /// This device's store.
    pub store: store::Files,
    pub network: Vec<u8>,
    pub set: crate::sdk::storage_set::StorageSet,
    /// The position's objects as this device froze them, or why they could not be read.
    pub own: Result<Own, String>,
    /// For a credit of a peer's debit: what Core kept of the payer when it accepted the debit.
    pub payer: Option<Result<PayerHeld, String>>,
    /// For a resolved SoFi position: what its one proof reads, captured when Core admitted it.
    pub resolved: Option<ResolvedOwn>,
    pub epoch: u64,
    /// How the position's admission is known to the job.
    pub admission: Admission,
}

/// How a job knows its position was admitted with the claim and root it proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// This device is admitting it: the job keeps and publishes nothing until Core admits it ([`signal_admitted`]),
    /// and reads what others publish as often as the schedule allows.
    Awaited,
    /// A restore: Core's one-hop check established the claim and root final at the position before the job was made,
    /// and the carry is bound to exactly them. Nothing is waited on, and each record is read once.
    Established,
}

/// How many times a job reads a record it waits on: `scheduled` while its admission is awaited, once in a restore.
fn reads_at_most(job: &Job, scheduled: u64) -> u64 {
    #[cfg(test)]
    if let Some(most) = *held(&READS_AT_MOST) {
        return scheduled.min(most);
    }
    match job.admission {
        Admission::Awaited => scheduled,
        Admission::Established => 1,
    }
}

/// A resolved SoFi position of this device as Core admitted it: its carry or what it is proven from, and the root and
/// claim entry Core admitted there.
pub struct ResolvedOwn {
    pub proof: ResolvedProof,
    pub root: D32,
    pub claim_entry: D32,
}

/// A resolved SoFi position's carry, by the outcome Core selected.
pub enum ResolvedProof {
    /// The carry record of its trade's own proof, which also proves the vaults' steps (SoFi Amendment S48).
    Realized(Vec<u8>),
    /// What its carry is proven from.
    Void(engine::RawVoid),
}

/// A resolved SoFi position from what this device's store kept when Core admitted it: the root and the claim entry
/// admitted at `position`, and `C_q` recorded with that admission (F under its one signature, and P, as `K_root(q)`
/// holds it). The outcome is the one Core selected. Realized, when the admitted root is P's realize root: the carry
/// recorded with the admission, its trade's own proof. Void (P's void root, the parent's): the parent's exact claim
/// envelope when the parent is a single-root position.
pub fn own_resolved(position: u64) -> Result<ResolvedOwn, String> {
    use crate::storage::client_db::economic_lineage;
    let (root, claim_entry) = match economic_lineage::get_admitted_at(position)
        .map_err(|e| format!("the admitted position {position}: {e}"))?
    {
        Some(AdmittedEconomicPosition::ResolvedSofi {
            selected_root,
            claim_entry,
            ..
        }) => (selected_root, claim_entry),
        Some(_) => {
            return Err(format!(
                "position {position} is not a resolved SoFi position"
            ))
        }
        None => return Err(format!("this device admitted nothing at {position}")),
    };
    let held = economic_lineage::get_resolved_claim(position)
        .map_err(|e| format!("the resolved claim at {position}: {e}"))?
        .ok_or(format!("no resolved claim recorded at {position}"))?;
    if dsm::storage_cell::entry_digest(&held) != claim_entry {
        return Err(format!(
            "the resolved claim at {position} is not the one admitted there"
        ));
    }
    let decoded = dsm::sofi::wire::AuthorizedSofiResolutionClaim::decode(&held)
        .map_err(|e| format!("C_q at {position}: {e:?}"))?;
    let precommit = dsm::sofi::wire::TraderPrecommitBody::decode(decoded.precommit())
        .map_err(|e| format!("P at {position}: {e:?}"))?;
    if *precommit.realize_root() == root {
        let carry = economic_lineage::get_resolved_carry(position)
            .map_err(|e| format!("the trade's carry at {position}: {e}"))?
            .ok_or(format!("no trade's carry recorded at {position}"))?;
        return Ok(ResolvedOwn {
            proof: ResolvedProof::Realized(carry),
            root,
            claim_entry,
        });
    }
    let parent = position.checked_sub(1).ok_or("a resolved position at 0")?;
    let parent_envelope = match economic_lineage::get_admitted_at(parent)
        .map_err(|e| format!("the admitted position {parent}: {e}"))?
    {
        Some(AdmittedEconomicPosition::SingleRoot { .. }) => Some(
            economic_lineage::get_frozen_root_claim(parent)
                .map_err(|e| format!("the parent's frozen claim: {e}"))?
                .ok_or(format!("no frozen claim at the parent position {parent}"))?
                .1,
        ),
        Some(AdmittedEconomicPosition::ResolvedSofi { .. }) => None,
        Some(AdmittedEconomicPosition::UnresolvedSofi { .. }) => {
            return Err(format!("the parent position {parent} is unresolved"))
        }
        None => {
            return Err(format!(
                "this device admitted nothing at the parent position {parent}"
            ))
        }
    };
    Ok(ResolvedOwn {
        proof: ResolvedProof::Void(engine::RawVoid {
            held,
            parent_envelope,
        }),
        root,
        claim_entry,
    })
}

/// What Core kept of a payer whose debit this device accepted: the payer's root and accepted claim at the debit, and
/// the carry record it accepted the debit through, if this process accepted it.
pub struct PayerHeld {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub root: D32,
    pub claim_ref: D32,
    pub carry: Option<Vec<u8>>,
}

/// Each device's queue, by its store's database file.
static QUEUES: Mutex<BTreeMap<PathBuf, mpsc::Sender<Work>>> = Mutex::new(BTreeMap::new());
/// Every position queued or being worked on, by store: a resumed admission that finishes again is not queued twice.
static QUEUED: Mutex<BTreeSet<(PathBuf, u64)>> = Mutex::new(BTreeSet::new());
/// Admitted positions, with the root and claim each was admitted with, for the job waiting on it.
static ADMITTED: Mutex<BTreeMap<(PathBuf, u64), Result<(D32, D32), String>>> =
    Mutex::new(BTreeMap::new());
static ADMITTED_NOTICE: Condvar = Condvar::new();
/// Notified each time a job ends, for whoever waits on a position to be no longer queued ([`wait_unqueued`]).
static FINISHED_NOTICE: Condvar = Condvar::new();
/// Jobs queued and not waiting on their admission, of the current epoch.
static RUNNABLE: Mutex<u64> = Mutex::new(0);
/// Jobs of an earlier epoch are let go unworked (a test process pointing at a new fleet).
static EPOCH: AtomicU64 = AtomicU64::new(0);
/// Records each store owes the storage nodes, by its database file.
static OWED: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());
/// Publishes a test fails, from the next one on, as an unreachable fleet would.
#[cfg(test)]
static FAILING_PUBLISHES: Mutex<u64> = Mutex::new(0);
/// How many times a test's jobs read what they wait on, where it is fewer than the schedule allows.
#[cfg(test)]
static READS_AT_MOST: Mutex<Option<u64>> = Mutex::new(None);

fn held<T>(m: &'static Mutex<T>) -> std::sync::MutexGuard<'static, T> {
    match m.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The current epoch, which a job is made in.
pub fn epoch() -> u64 {
    EPOCH.load(Ordering::SeqCst)
}

fn current(job: &Job) -> bool {
    job.epoch == epoch()
}

/// One more job of `of` is runnable. A job of an earlier epoch counts for nothing: the epoch is read under the lock
/// the count is kept under, and a new epoch starts its own count.
fn runnable_more(of: u64) {
    let mut runnable = held(&RUNNABLE);
    if of == epoch() {
        *runnable += 1;
    }
}

/// One job of `of` fewer is runnable, as [`runnable_more`] counts them.
fn runnable_less(of: u64) {
    let mut runnable = held(&RUNNABLE);
    if of == epoch() {
        *runnable -= 1;
    }
}

/// Whether `position` of the device whose store is `files` is queued or being worked on.
pub fn is_queued(files: &store::Files, position: u64) -> bool {
    held(&QUEUED).contains(&(files.db.clone(), position))
}

/// `position` of the device whose store is `files` was admitted with `admitted` (its root and claim reference), or
/// could not be read: the job proving it may keep and publish its carry.
pub fn signal_admitted(files: &store::Files, position: u64, admitted: Result<(D32, D32), String>) {
    held(&ADMITTED).insert((files.db.clone(), position), admitted);
    ADMITTED_NOTICE.notify_all();
}

/// Forget an admission no job waits on.
pub fn forget_admitted(files: &store::Files, position: u64) {
    held(&ADMITTED).remove(&(files.db.clone(), position));
}

/// Starts the prover thread of the device whose store is `files`, unless it runs, and has it publish what the store
/// owes: records a job kept and no member took before the process that made them ended. The thread compiles the economic
/// program before its first job, so the device's first payment does not wait for that.
pub fn publish_owed(
    files: &store::Files,
    set: crate::sdk::storage_set::StorageSet,
    runtime: tokio::runtime::Handle,
) -> Result<(), String> {
    let send = prover_of(&mut held(&QUEUES), &files.db)?;
    let Some(retry) = Retry::if_owed(files, &set, &runtime, epoch()) else {
        return Ok(());
    };
    send.send(Work::Owed(retry))
        .map_err(|e| format!("the econ-prover thread is gone: {e}"))
}

/// The way in to the prover thread of the store at `db`, which is started the first time.
fn prover_of(
    queues: &mut BTreeMap<PathBuf, mpsc::Sender<Work>>,
    db: &std::path::Path,
) -> Result<mpsc::Sender<Work>, String> {
    if let Some(send) = queues.get(db) {
        return Ok(send.clone());
    }
    let (send, receive) = mpsc::channel::<Work>();
    std::thread::Builder::new()
        .name("econ-prover".into())
        .spawn(move || run_queue(receive))
        .map_err(|e| format!("the econ-prover thread: {e}"))?;
    queues.insert(db.to_path_buf(), send.clone());
    Ok(send)
}

/// Hands `job` to its device's prover thread, starting the thread the first time.
pub fn enqueue(job: Job) -> Result<(), String> {
    let key = (job.store.db.clone(), job.position);
    if !held(&QUEUED).insert(key.clone()) {
        log::info!("[econ-proof] position {} is queued already", job.position);
        return Ok(());
    }
    let mut queues = held(&QUEUES);
    let send = prover_of(&mut queues, &job.store.db)?;
    let of = job.epoch;
    runnable_more(of);
    let db = job.store.db.clone();
    if let Err(e) = send.send(Work::Job(Box::new(job))) {
        runnable_less(of);
        held(&QUEUED).remove(&key);
        queues.remove(&db);
        return Err(format!("the econ-prover thread is gone: {e}"));
    }
    Ok(())
}

/// The job ended: it is no longer queued, nor runnable.
fn finished(job: &Job) {
    held(&QUEUED).remove(&(job.store.db.clone(), job.position));
    runnable_less(job.epoch);
    FINISHED_NOTICE.notify_all();
}

/// Waits until `position` of the device whose store is `files` is neither queued nor being worked on. Every job ends:
/// each wait inside one is bounded ([`ADMISSION_WAITS`], [`FETCH_ATTEMPTS`], [`RESERVE_READ_ATTEMPTS`]).
pub fn wait_unqueued(files: &store::Files, position: u64) {
    let key = (files.db.clone(), position);
    let mut queued = held(&QUEUED);
    while queued.contains(&key) {
        queued = match FINISHED_NOTICE.wait(queued) {
            Ok(queued) => queued,
            Err(poisoned) => poisoned.into_inner(),
        };
    }
}

/// Every job of the current epoch is done or waiting on its admission, and every record a job kept is taken by the
/// storage nodes. The test devices wait on this after each step that admits a position, as a person waits for the
/// payment to show: so the next device finds the carries published.
#[cfg(test)]
pub async fn settled() {
    while *held(&RUNNABLE) > 0 || owed_anywhere() > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Records owed to the storage nodes, over every store.
#[cfg(test)]
pub fn owed_anywhere() -> usize {
    held(&OWED).values().sum()
}

/// The next `count` publishes fail, as an unreachable fleet would; each is retried until it is taken.
#[cfg(test)]
pub fn fail_publishes(count: u64) {
    *held(&FAILING_PUBLISHES) = count;
}

/// From now on each job reads what it waits on at most `most` times, until the SDK points at a new fleet: a test of
/// storage nobody can reach does not wait out the schedule.
#[cfg(test)]
pub fn read_no_more_than(most: u64) {
    *held(&READS_AT_MOST) = Some(most);
}

/// The store of `files` owes `count` records, as a job or a retry of the epoch `of` found it. What an earlier epoch
/// finds owed is not counted: its records are published by nobody any more ([`Retry::again`] ends with the epoch), so
/// a count of them would never go down.
fn note_owed(of: u64, files: &store::Files, count: usize) {
    let mut owed = held(&OWED);
    if of != epoch() {
        return;
    }
    if count == 0 {
        owed.remove(&files.db);
    } else {
        owed.insert(files.db.clone(), count);
    }
}

/// Test devices that make no carries, as wallets built without the prover.
#[cfg(test)]
static WITHHELD: Mutex<BTreeSet<D32>> = Mutex::new(BTreeSet::new());

/// From now on the test device `device` makes no carries, as a wallet built without the prover, until the SDK
/// points at a new fleet.
#[cfg(test)]
pub fn withhold(device: D32) {
    held(&WITHHELD).insert(device);
}

/// Whether the test device `device` makes no carries.
#[cfg(test)]
pub fn withheld(device: &D32) -> Option<&'static str> {
    held(&WITHHELD)
        .contains(device)
        .then_some("this test device makes no carries")
}

/// A test process points the SDK at a new fleet: every job of the old one is let go (a job proving finishes its proof
/// and its row goes to its own store, whose generation is gone).
#[cfg(test)]
pub fn abandon_all() {
    {
        let mut runnable = held(&RUNNABLE);
        EPOCH.fetch_add(1, Ordering::SeqCst);
        *runnable = 0;
    }
    held(&QUEUES).clear();
    held(&QUEUED).clear();
    held(&ADMITTED).clear();
    held(&WITHHELD).clear();
    held(&OWED).clear();
    *held(&FAILING_PUBLISHES) = 0;
    *held(&READS_AT_MOST) = None;
    ADMITTED_NOTICE.notify_all();
    FINISHED_NOTICE.notify_all();
}

/// What a prover thread is handed.
enum Work {
    Job(Box<Job>),
    /// Records the store owes from before this process, to publish now.
    Owed(Retry),
}

fn run_queue(receive: mpsc::Receiver<Work>) {
    let ready = engine::init();
    match &ready {
        Ok(()) => log::info!("[econ-proof] engine pinned (leanvm-e1); economic program compiled"),
        Err(why) => log::error!("[econ-proof] the engine is not the pinned one: {why}"),
    }
    let mut native_since = meter::snapshot();
    // Where records are owed, and how many retries in a row found members that took none of them.
    let mut owed_at: Option<Retry> = None;
    loop {
        let work = match owed_at.take() {
            Some(retry) => match receive.recv_timeout(retry.delay()) {
                Ok(work) => {
                    owed_at = Some(retry);
                    work
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    owed_at = retry.again();
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            },
            None => match receive.recv() {
                Ok(work) => work,
                Err(mpsc::RecvError) => break,
            },
        };
        let job = match work {
            Work::Job(job) => *job,
            // Asked for at a sync, which reached the storage nodes: published at once, whatever wait was running.
            Work::Owed(retry) => {
                owed_at = match owed_at.take() {
                    Some(running) => running.again(),
                    None => retry.again(),
                };
                continue;
            }
        };
        let position = job.position;
        if !current(&job) {
            log::info!("[econ-proof] position {position} belongs to an earlier fleet: let go");
            continue;
        }
        // The page pauses its endless decorative animations while a proof runs, so the prover has the CPU.
        let busy = crate::sdk::proving::Busy::start();
        // Freed pages go back to the system as the proofs free them, not at the allocator's next periodic release.
        if let Err(why) = super::memory::release_at_once() {
            log::info!("[econ-proof] position {position} proves with the app's decay time: {why}");
        }
        let outcome = run(&job, &ready, &native_since);
        if let Err(why) = super::memory::release_as_the_app_does() {
            log::error!("[econ-proof] after position {position} the decay time was not returned to the app's: {why}");
        }
        drop(busy);
        // The job's freed heap goes back to the system now, not at the next proof.
        if let Err(why) = super::memory::release_free() {
            log::info!(
                "[econ-proof] after position {position} the free pages were not released: {why}"
            );
        }
        native_since = meter::snapshot();
        match outcome {
            Outcome::Row(row) => {
                let recorded = store::at(&job.store, |s| s.record(&row));
                match recorded {
                    Ok(seq) => log::info!(
                        "[econ-proof] job-end seq={seq} role={} position={position} verdict={} reason={}",
                        row.role,
                        row.verdict.as_str(),
                        row.reason
                    ),
                    Err(why) => log::error!(
                        "[econ-proof] job-end role={} position={position} verdict={} reason={} (the row was not stored: {why})",
                        row.role,
                        row.verdict.as_str(),
                        row.reason
                    ),
                }
            }
            Outcome::LetGo(why) => log::info!("[econ-proof] job-let-go position={position}: {why}"),
        }
        if owed_at.is_none() {
            owed_at = Retry::if_owed(&job.store, &job.set, &job.runtime, job.epoch);
        }
        finished(&job);
    }
}

/// Records a device's store owes the storage nodes, published again on its prover thread under the SDK's retry
/// schedule (`B0xRetryConfig`: a doubling wait, capped) until a member takes each and its index entry. Delivery only:
/// nothing is accepted or proven here, and no clock is read.
struct Retry {
    set: crate::sdk::storage_set::StorageSet,
    runtime: tokio::runtime::Handle,
    store: store::Files,
    epoch: u64,
    /// Retries in a row that left records owed.
    misses: u32,
}

impl Retry {
    /// The retry of what the store of `files` owes the members of `set`, if it owes anything, in the epoch `of`.
    fn if_owed(
        files: &store::Files,
        set: &crate::sdk::storage_set::StorageSet,
        runtime: &tokio::runtime::Handle,
        of: u64,
    ) -> Option<Retry> {
        match store::at(files, |s| s.owed()) {
            Ok(owed) if owed.is_empty() => None,
            Ok(owed) => {
                note_owed(of, files, owed.len());
                Some(Retry {
                    set: set.clone(),
                    runtime: runtime.clone(),
                    store: files.clone(),
                    epoch: of,
                    misses: 0,
                })
            }
            Err(why) => {
                log::error!("[econ-proof] what the store owes cannot be read ({why}): nothing is published again");
                None
            }
        }
    }

    /// The wait before the next retry.
    fn delay(&self) -> std::time::Duration {
        let schedule = crate::sdk::b0x_sdk::B0xRetryConfig::default();
        let cap = std::time::Duration::from_millis(schedule.max_delay_ms);
        let mut delay = std::time::Duration::from_millis(schedule.base_delay_ms);
        for _ in 0..self.misses {
            delay = std::cmp::min(delay.mul_f64(schedule.backoff_multiplier), cap);
        }
        delay
    }

    /// Publishes every owed record once more: the retry of what is still owed, or none when nothing is.
    fn again(mut self) -> Option<Retry> {
        if self.epoch != epoch() {
            return None;
        }
        let owed = match store::at(&self.store, |s| s.owed()) {
            Ok(owed) => owed,
            Err(why) => {
                log::error!("[econ-proof] what the store owes cannot be read ({why}): nothing is published again");
                return None;
            }
        };
        let still = publish_each(&self.set, &self.runtime, &self.store, &owed);
        note_owed(self.epoch, &self.store, still.len());
        if still.is_empty() {
            log::info!("[econ-proof] every owed record is taken");
            return None;
        }
        self.misses = self.misses.saturating_add(1);
        log::info!(
            "[econ-proof] {} records still owed after retry {}: {}",
            still.len(),
            self.misses,
            still.join("; ")
        );
        Some(self)
    }
}

/// One record put to the members and its address appended under its locator: taken when at least one member took
/// both.
async fn publish_record(
    set: &crate::sdk::storage_set::StorageSet,
    owed: &store::Owed,
) -> Result<(), String> {
    #[cfg(test)]
    {
        let mut failing = held(&FAILING_PUBLISHES);
        if *failing > 0 {
            *failing -= 1;
            return Err(format!(
                "the {} at position {} was not published (a test's unreachable fleet)",
                owed.what, owed.position
            ));
        }
    }
    let published = match owed.what.as_str() {
        store::OWED_CARRY => transport::publish(set, &owed.locator, &owed.record).await,
        store::OWED_OBJECTS => transport::publish_objects(set, &owed.locator, &owed.record).await,
        store::OWED_WITNESS => transport::publish_witness(set, &owed.locator, &owed.record).await,
        store::OWED_RESERVE => transport::publish_reserve(set, &owed.locator, &owed.record).await,
        store::OWED_ROWS => {
            let sealed = crate::sdk::head_rows::decode_sealed(&owed.record)
                .map_err(|e| format!("the owed rows at position {}: {e}", owed.position))?;
            return crate::sdk::head_rows::publish(set, &owed.locator, &sealed)
                .await
                .map_err(|e| format!("publishing the rows at position {}: {e}", owed.position));
        }
        other => {
            return Err(format!(
                "a record of unknown kind {other} at position {}",
                owed.position
            ))
        }
    }
    .map_err(|e| {
        format!(
            "publishing the {} at position {}: {e}",
            owed.what, owed.position
        )
    })?;
    log::info!(
        "[econ-proof] published position={} what={} bytes={} members_took_object={} members_took_index={}",
        owed.position,
        owed.what,
        owed.record.len(),
        published.took_object,
        published.took_index
    );
    if published.took_object == 0 || published.took_index == 0 {
        return Err(format!(
            "no member took the {} at position {} or its index entry",
            owed.what, owed.position
        ));
    }
    Ok(())
}

/// Publishes each of `records` at once; each a member took is owed no longer, each other is owed in `files`' store.
/// Why each still owed was not taken.
fn publish_each(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    files: &store::Files,
    records: &[store::Owed],
) -> Vec<String> {
    runtime.block_on(publish_once(set, files, records))
}

/// [`publish_each`], from async code: each of `records` published once, at once.
pub async fn publish_once(
    set: &crate::sdk::storage_set::StorageSet,
    files: &store::Files,
    records: &[store::Owed],
) -> Vec<String> {
    let results =
        futures::future::join_all(records.iter().map(|owed| publish_record(set, owed))).await;
    let mut still = Vec::new();
    for (owed, result) in records.iter().zip(results) {
        let kept = match result {
            Ok(()) => store::at(files, |s| s.paid(owed.position, &owed.what)),
            Err(why) => {
                still.push(why);
                store::at(files, |s| {
                    s.owe(owed.position, &owed.what, &owed.locator, &owed.record)
                })
            }
        };
        if let Err(why) = kept {
            still.push(format!(
                "the store did not record the {} at position {}: {why}",
                owed.what, owed.position
            ));
        }
    }
    still
}

/// Publishes what a job kept, each record under its locator. What no member took is owed: the device's prover thread
/// publishes it again until it is taken ([`Retry`]). Why each still owed was not taken, for the job's row.
fn publish_kept(job: &Job, records: Vec<store::Owed>) -> String {
    let still = publish_each(&job.set, &job.runtime, &job.store, &records);
    if still.is_empty() {
        String::new()
    } else {
        note_owed(job.epoch, &job.store, still.len());
        format!("kept; publishing again until taken: {}", still.join("; "))
    }
}

/// This device's carry record at the job's position, owed under its own locator until a member takes it (the debit's
/// for its payee, a credit's for its payer's check of the release, and each the device's own to recover after a
/// restore), and the history witness for the next position kept with it, owed under the witness locator: a restore
/// takes the head carry and that witness, folded to the carry's history, and reads no earlier position.
///
/// The carry goes out with what its step stands on: the claim one position before and, where that is a trade's, the
/// finalization made for the trade.
fn own_records(job: &Job, record: Vec<u8>) -> Result<Vec<store::Owed>, String> {
    let record = job.runtime.block_on(published_record(
        &job.set,
        &job.genesis,
        &job.device,
        job.position,
        record,
    ))?;
    let next = job
        .position
        .checked_add(1)
        .ok_or("a position past every position")?;
    let witness = store::at(&job.store, |s| s.history_for(next))?
        .ok_or(format!("no history witness kept for position {next}"))?;
    // The head's sealed rows, owed when Core admitted the position, go out with its carry.
    let rows = store::at(&job.store, |s| s.owed())?
        .into_iter()
        .filter(|owed| owed.position == job.position && owed.what == store::OWED_ROWS);
    Ok(rows
        .chain([
            store::Owed {
                position: job.position,
                what: store::OWED_CARRY.to_string(),
                locator: transport::locator(&job.genesis, &job.device, job.position),
                record,
            },
            store::Owed {
                position: job.position,
                what: store::OWED_WITNESS.to_string(),
                locator: transport::witness_locator(&job.genesis, &job.device, job.position),
                record: witness,
            },
        ])
        .collect())
}

/// `record`, this device's carry at `position` alone, as the device publishes it: with what its step stands on
/// ([`stands_on`]).
pub async fn published_record(
    set: &crate::sdk::storage_set::StorageSet,
    genesis: &D32,
    device: &D32,
    position: u64,
    record: Vec<u8>,
) -> Result<Vec<u8>, String> {
    Ok(
        match stands_on(set, genesis, device, position, &record).await? {
            Some(on) => on.included_in(&record),
            None => record,
        },
    )
}

/// What the step at `position` stands on, included with its carry `record`: this device's claim one position before and,
/// where the step stands on what a trade there paid, what shows that trade: the finalization this device kept of it at
/// each vault's cell, the step its proof states, and each vault's creation with its finalization, as this device
/// accepted the vault.
/// `None` at the register's first position.
pub(crate) async fn stands_on(
    set: &crate::sdk::storage_set::StorageSet,
    genesis: &D32,
    device: &D32,
    position: u64,
    record: &[u8],
) -> Result<Option<dsm::economic::payer_carry::StandsOn>, String> {
    let before = match position.checked_sub(1) {
        Some(before) if before > 0 => before,
        Some(_) | None => return Ok(None),
    };
    let stated =
        engine::statement(&bind::decode_carry(record)?.0).ok_or("the carry states nothing")?;
    let claim = parent_claim(set, genesis, device, before, stated.claim_prev).await?;
    let trade = dsm::sofi::exercise::trade_of_claim(&claim)
        .filter(|(precommit, _)| *precommit.realize_root() == stated.root_prev);
    let mut shown = None;
    if let Some((precommit, fulfillment)) = trade {
        let mut finalization = Vec::new();
        for leg in precommit.legs() {
            let attempt = fulfillment
                .attempts()
                .iter()
                .find(|a| a.vault_id == leg.vault_id)
                .ok_or("F names no attempt for a leg of P")?
                .attempt;
            let cell = crate::sdk::sofi_exercise::attempt_cell(
                set,
                &leg.vault_id,
                &leg.parent_root,
                attempt,
            )
            .map_err(|e| format!("the vault's cell: {e}"))?;
            let kept = crate::storage::client_db::completion_proofs::slots_at(cell.routed())
                .map_err(|e| format!("the trade's finalization: {e}"))?
                .ok_or(format!(
                    "this device kept no finalization of its trade at {before}"
                ))?;
            finalization.push(kept);
        }
        let own = store::at(&store::Files::of_this_device()?, |s| s.carry_at(before))?.ok_or(
            format!("this device kept no carry of its trade at {before}"),
        )?;
        let step = engine::statement(&engine::decode_node(&own)?)
            .map(|stated| econ_aggregation::resolved_step(&stated))
            .ok_or("the trade's carry states nothing")?;
        let creations = precommit
            .legs()
            .iter()
            .map(|leg| created_vault(set, &leg.vault_id))
            .collect::<Result<Vec<_>, String>>()?;
        shown = Some(dsm::economic::payer_carry::StandsOnTrade {
            finalization,
            creations: dsm::economic::payer_carry::in_proven_order(&step, creations).ok_or(
                format!("the trade at {before} was proven over other creations of its vaults"),
            )?,
            step,
        });
    }
    Ok(Some(dsm::economic::payer_carry::StandsOn {
        claim,
        trade: shown,
    }))
}

/// The creation of vault `vault_id` and the finalization made for it, as this device kept them when it accepted the
/// vault. A device that kept none (a restored one) accepts the vault first, as any trader does.
pub(crate) fn created_vault(
    set: &crate::sdk::storage_set::StorageSet,
    vault_id: &D32,
) -> Result<dsm::economic::payer_carry::CreatedVault, String> {
    let reads = crate::sdk::sofi_reads::VerifierContext::new(set, None, None)
        .map_err(|e| format!("SoFi reads: {e}"))?;
    let genesis = match reads
        .verifier()
        .vault_genesis(vault_id)
        .map_err(|e| format!("the vault's creation: {e:?}"))?
    {
        dsm::sofi::resolve::VaultGenesis::Accepted(genesis) => genesis,
        dsm::sofi::resolve::VaultGenesis::NotPublished => {
            return Err("the vault's genesis is not published".into())
        }
        dsm::sofi::resolve::VaultGenesis::OwnerUnresolved(why)
        | dsm::sofi::resolve::VaultGenesis::Refused(why) => {
            return Err(format!("the vault's creation: {why}"))
        }
    };
    let kept = crate::storage::client_db::sofi_vault_genesis::kept(vault_id)
        .map_err(|e| format!("the vault's creation: {e}"))?
        .ok_or("this device kept nothing of the vault's creation")?;
    Ok(dsm::economic::payer_carry::CreatedVault {
        creation: *genesis.creation(),
        finalization: kept.finalization,
    })
}

/// The exact bytes of this device's claim at `before`, the one its next carry names by the entry digest `named`: as this device kept it when it was admitted, or, for the head a restore installed, as its own register holds
/// it.
async fn parent_claim(
    set: &crate::sdk::storage_set::StorageSet,
    genesis: &D32,
    device: &D32,
    before: u64,
    named: D32,
) -> Result<Vec<u8>, String> {
    use crate::storage::client_db::economic_lineage;
    let names = |claim: &Vec<u8>| dsm::storage_cell::entry_digest(claim) == named;
    let frozen = economic_lineage::get_frozen_root_claim(before)
        .map_err(|e| format!("the frozen claim at {before}: {e}"))?
        .map(|(_, claim)| claim)
        .filter(names);
    if let Some(claim) = frozen {
        return Ok(claim);
    }
    let resolved = economic_lineage::get_resolved_claim(before)
        .map_err(|e| format!("the resolved claim at {before}: {e}"))?
        .filter(names);
    if let Some(claim) = resolved {
        return Ok(claim);
    }
    crate::sdk::economic_registers::register_key_values(set, genesis, device, before)
        .await
        .map_err(|e| format!("this device's claim at {before}: {e}"))?
        .iter()
        .filter_map(|bytes| dsm::route_chain::RouteEntry::decode(bytes))
        .map(|entry| entry.value)
        .find(names)
        .ok_or(format!(
            "no member holds the claim this device accepted at {before}"
        ))
}

/// What a job came to: a row for the position, or let go with no verdict (its position not admitted in time, a new
/// fleet, or a record the storage nodes did not give it), so that the position's job is made again: at its admission,
/// at the next sync ([`super::resume_head`]) or before the next claim ([`super::gate`]).
pub enum Outcome {
    Row(Box<MetricsRow>),
    LetGo(String),
}

/// Why a job stopped short: a FAIL with its reason, or let go. What could not be read yet is let go, never a FAIL: it
/// says nothing of the position, and a FAIL is final.
enum Stop {
    Fail(String),
    LetGo(String),
}

impl From<String> for Stop {
    fn from(why: String) -> Self {
        Stop::Fail(why)
    }
}

impl From<&str> for Stop {
    fn from(why: &str) -> Self {
        Stop::Fail(why.to_string())
    }
}

fn run(job: &Job, ready: &Result<(), String>, native_since: &meter::Snapshot) -> Outcome {
    let native = meter::snapshot().since(native_since);
    let scope = meter::proof_scope(job.position);
    let before = meter::snapshot();
    log::info!("[econ-proof] job-start position={}", job.position);
    let outcome = match ready {
        Ok(()) => prove(job),
        Err(why) => {
            let mut row = MetricsRow::new("unknown", job.position);
            row.reason = format!("the engine is not the pinned one: {why}");
            Outcome::Row(Box::new(row))
        }
    };
    drop(scope);
    match outcome {
        Outcome::Row(mut row) => {
            row.reads = meter::snapshot().since(&before);
            row.native = native;
            Outcome::Row(row)
        }
        let_go => let_go,
    }
}

/// The position's objects as this device froze them.
pub struct Own {
    claim: Vec<u8>,
    manifest: Vec<u8>,
    witness: Vec<u8>,
    witness_decoded: dsm::economic::witness::EconomicTransitionWitness,
    successor: Vec<u8>,
    authority: Vec<u8>,
    root: D32,
    root_prev: D32,
    /// For a token creation: the token's commit, and its anchored policy if this device holds it (it adopted it when it
    /// created the token).
    created: Option<(D32, Option<Vec<u8>>)>,
}

impl Own {
    /// The reference of the claim the position was proven with.
    fn claim_ref(&self) -> D32 {
        dsm::economic::claim_envelope::economic_root_claim_envelope_digest(&self.claim)
    }

    /// The position's step as the prover takes it: `genesis`/`device`'s, at `position` on `network`.
    pub(crate) fn raw_step(
        &self,
        network: &[u8],
        genesis: D32,
        device: D32,
        position: u64,
    ) -> RawStep {
        RawStep {
            network: network.to_vec(),
            genesis,
            device,
            position_prev: position.saturating_sub(1),
            root_prev: self.root_prev,
            claim: self.claim.clone(),
            manifest: self.manifest.clone(),
            witness: self.witness.clone(),
            successor: self.successor.clone(),
            authority: self.authority.clone(),
        }
    }

    /// The position's transition witness, as its manifest names it.
    pub fn witness(&self) -> &dsm::economic::witness::EconomicTransitionWitness {
        &self.witness_decoded
    }
}

fn artifact(
    namespace: dsm::crypto::domain::TaggedHashDomain<'static>,
    inner: &D32,
    what: &str,
) -> Result<Vec<u8>, String> {
    let key = crate::sdk::economic_registers::immutable_object_key_for_inner(namespace, inner);
    crate::storage::client_db::frozen_publication_artifact::get_artifact(&key)
        .map_err(|e| format!("{what}: {e}"))?
        .map(|a| a.payload)
        .ok_or(format!("{what} is not frozen on this device"))
}

/// Whether the claim this device froze at `position` (`claim`) registers a successor step, by the substrate its frozen
/// manifest names: `Some` for a successor step, `None` for an offline boundary.
pub fn successor_claim(position: u64, claim: &[u8]) -> Result<Option<()>, String> {
    let (decoded, _) = econ_vault_step::econ::claim(claim)
        .map_err(|e| format!("the claim at {position}: {e:?}"))?;
    let manifest = artifact(
        tags::TAG_DSM_ECONOMIC_ADMISSION_MANIFEST,
        &decoded.manifest_addr,
        "the manifest",
    )?;
    match dsm::economic::decode::decode_admission_manifest(&manifest)
        .map_err(|e| format!("the manifest at {position}: {e:?}"))?
        .substrate
    {
        dsm::economic::claim::AdmissionSubstrate::DsmSuccessor { .. } => Ok(Some(())),
        dsm::economic::claim::AdmissionSubstrate::OfflineBoundary { .. } => Ok(None),
    }
}

/// The root and claim reference this device admitted at `position`.
pub fn single_root(position: u64) -> Result<(D32, D32), String> {
    match crate::storage::client_db::economic_lineage::get_admitted_at(position)
        .map_err(|e| format!("the admitted position {position}: {e}"))?
    {
        Some(AdmittedEconomicPosition::SingleRoot {
            economic_root,
            claim_ref,
            ..
        }) => Ok((economic_root, claim_ref)),
        Some(_) => Err(format!(
            "position {position} is a conditional position, which the carry does not cover"
        )),
        None => Err(format!("this device admitted nothing at {position}")),
    }
}

/// The root this device's register holds at `position`: a single-root position's, or the root a resolved SoFi
/// position selected (the root a step after it extends). An unresolved SoFi position selected none.
pub fn root_at(position: u64) -> Result<D32, String> {
    match crate::storage::client_db::economic_lineage::get_admitted_at(position)
        .map_err(|e| format!("the admitted position {position}: {e}"))?
    {
        Some(AdmittedEconomicPosition::SingleRoot { economic_root, .. }) => Ok(economic_root),
        Some(AdmittedEconomicPosition::ResolvedSofi { selected_root, .. }) => Ok(selected_root),
        Some(AdmittedEconomicPosition::UnresolvedSofi { .. }) => Err(format!(
            "position {position} is a SoFi position that selected no root: nothing extends it"
        )),
        None => Err(format!("this device admitted nothing at {position}")),
    }
}

/// The position's objects from what this device admitted there: its frozen claim, the claim it admitted, the roots.
pub fn own_admitted(position: u64) -> Result<Own, String> {
    let (_, claim) = crate::storage::client_db::economic_lineage::get_frozen_root_claim(position)
        .map_err(|e| format!("the frozen claim at {position}: {e}"))?
        .ok_or(format!("no frozen claim at {position}"))?;
    let claim_ref = dsm::economic::claim_envelope::economic_root_claim_envelope_digest(&claim);
    let (root, admitted_ref) = single_root(position)?;
    if admitted_ref != claim_ref {
        return Err(format!(
            "the frozen claim at {position} is not the one admitted there"
        ));
    }
    let root_prev = match position.checked_sub(1) {
        Some(0) | None => econ_vault_step::econ::empty_root(),
        Some(prev) => root_at(prev)?,
    };
    own_frozen(position, claim, root, root_prev)
}

/// The position's objects from its frozen claim (`claim`, the exact bytes it registers), the root it installs and
/// the root before it: what Core validated, before the position is admitted.
pub fn own_frozen(position: u64, claim: Vec<u8>, root: D32, root_prev: D32) -> Result<Own, String> {
    own_from(position, claim, root, root_prev, artifact, |commit| {
        crate::storage::client_db::token_registry::load_policy_verified(commit)
            .map_err(|e| format!("the token policy store at {position}: {e}"))
    })
}

/// The position's objects from the claim Core accepted there (`claim`, the exact bytes the register holds), each
/// object read from the storage nodes by the address the claim and its manifest name, bytes that re-hash to it: what
/// a restore proves a head's carry from. A token creation's policy is read the same way, by its commit, when proven.
pub fn own_fetched(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    position: u64,
    claim: Vec<u8>,
    root: D32,
    root_prev: D32,
) -> Result<Own, String> {
    let fetch =
        |namespace: dsm::crypto::domain::TaggedHashDomain<'static>, inner: &D32, what: &str| {
            runtime
                .block_on(crate::sdk::storage_io::fetch_immutable(
                    set, namespace, inner,
                ))
                .map_err(|e| format!("{what}: {e}"))?
                .ok_or(format!("{what}: no member holds it"))
        };
    own_from(position, claim, root, root_prev, fetch, |_| Ok(None))
}

fn own_from(
    position: u64,
    claim: Vec<u8>,
    root: D32,
    root_prev: D32,
    artifact: impl Fn(
        dsm::crypto::domain::TaggedHashDomain<'static>,
        &D32,
        &str,
    ) -> Result<Vec<u8>, String>,
    policy_held: impl Fn(&D32) -> Result<Option<Vec<u8>>, String>,
) -> Result<Own, String> {
    let (decoded, _) = econ_vault_step::econ::claim(&claim)
        .map_err(|e| format!("the claim at {position}: {e:?}"))?;
    let manifest = artifact(
        tags::TAG_DSM_ECONOMIC_ADMISSION_MANIFEST,
        &decoded.manifest_addr,
        "the manifest",
    )?;
    let manifest_decoded = dsm::economic::decode::decode_admission_manifest(&manifest)
        .map_err(|e| format!("the manifest at {position}: {e:?}"))?;
    let witness = artifact(
        tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
        &manifest_decoded.transition_witness_addr,
        "the witness",
    )?;
    let witness_decoded = dsm::economic::decode::decode_transition_witness(&witness)
        .map_err(|e| format!("the witness at {position}: {e:?}"))?;
    let successor_addr = match manifest_decoded.substrate {
        dsm::economic::claim::AdmissionSubstrate::DsmSuccessor { evidence_addr } => evidence_addr,
        dsm::economic::claim::AdmissionSubstrate::OfflineBoundary { .. } => {
            return Err(format!(
                "position {position} is not a successor step, which the carry does not cover"
            ))
        }
    };
    let successor = artifact(
        tags::TAG_DSM_ECONOMIC_SUCCESSOR_EVIDENCE,
        &successor_addr,
        "the successor evidence",
    )?;
    let authority = artifact(
        tags::TAG_DSM_ECONOMIC_AUTHORITY_EVIDENCE,
        &manifest_decoded.authority_evidence_addr,
        "the authority evidence",
    )?;
    let created = match witness_decoded.credit_sources.as_slice() {
        [CreditSource::GenesisRelease(_)] => {
            let commit = econ_vault_step::econ::create_witness(&witness)
                .map_err(|e| format!("the creation's witness at {position}: {e:?}"))?
                .policy_commit;
            Some((commit, policy_held(&commit)?))
        }
        _ => None,
    };
    Ok(Own {
        claim,
        manifest,
        witness,
        witness_decoded,
        successor,
        authority,
        root,
        root_prev,
        created,
    })
}

/// For a credit of a peer's debit, the payer's carry Core accepted the debit through in this process; None for any
/// other position.
pub fn payer_held(own: &Result<Own, String>) -> Option<Result<PayerHeld, String>> {
    let Ok(own) = own else {
        return None;
    };
    let [CreditSource::ValidatedPeerDebit(src)] = own.witness_decoded.credit_sources.as_slice()
    else {
        return None;
    };
    let (genesis, device, position) =
        (src.peer_genesis, src.peer_devid, src.peer_economic_position);
    Some(
        crate::sdk::payer_carries::accepted_carry(&genesis, &device, position)
            .map(|accepted| PayerHeld {
                genesis,
                device,
                position,
                root: accepted.carried.root,
                claim_ref: dsm::sofi::derive::claim_ref(&accepted.claim),
                carry: Some(accepted.record),
            })
            .ok_or(format!("no carry of the payer at {position} was accepted")),
    )
}

/// Waits until the job's position is admitted, and checks it was admitted with the claim and root the job proved.
/// Let go when it is not admitted in time or the fleet changed: no verdict is recorded for it.
fn wait_admitted(job: &Job, own: &Own) -> Result<(), Stop> {
    if job.admission == Admission::Established {
        return Ok(());
    }
    let key = (job.store.db.clone(), job.position);
    let mut admitted = held(&ADMITTED);
    let mut parked = 0u64;
    loop {
        if let Some(found) = admitted.remove(&key) {
            if parked > 0 {
                runnable_more(job.epoch);
            }
            let (root, claim_ref) = found?;
            if (root, claim_ref) != (own.root, own.claim_ref()) {
                return Err(Stop::Fail(format!(
                    "position {} was admitted with another claim or root than the one proven",
                    job.position
                )));
            }
            return Ok(());
        }
        if !current(job) {
            return Err(Stop::LetGo("the SDK points at another fleet".into()));
        }
        if parked == ADMISSION_WAITS {
            runnable_more(job.epoch);
            return Err(Stop::LetGo(format!(
                "position {} not admitted after {ADMISSION_WAITS} waits: its admission makes the job again",
                job.position
            )));
        }
        if parked == 0 {
            log::info!("[econ-proof] admission-wait position={}", job.position);
            runnable_less(job.epoch);
        }
        parked += 1;
        admitted = match ADMITTED_NOTICE.wait_timeout(admitted, FETCH_SPACING) {
            Ok((admitted, _)) => admitted,
            Err(poisoned) => poisoned.into_inner().0,
        };
    }
}

/// Why a job without `what` of its parent position `prev` stopped: a FAIL when the parent's own job came to a verdict
/// (every later carry rests on it), and let go when it came to none, as its job is made again and this one after it.
fn without_parent(job: &Job, prev: u64, what: &str) -> Stop {
    let read = store::at(&job.store, |s| {
        Ok((s.job_verdict(prev)?, s.last_row(prev)?))
    });
    match read {
        Err(why) => Stop::Fail(why),
        Ok((None, _)) => Stop::LetGo(format!(
            "no {what} at the parent position {prev}, whose job came to no verdict yet"
        )),
        Ok((Some(_), row)) => {
            let row = match row {
                Some((role, verdict, reason)) => format!("its row: {role} {verdict} {reason}"),
                None => "no row".into(),
            };
            Stop::Fail(format!(
                "no {what} at the parent position {prev} ({row}): every later carry rests on it"
            ))
        }
    }
}

fn parent_carry(job: &Job) -> Result<Option<Node>, Stop> {
    let prev = job
        .position
        .checked_sub(1)
        .ok_or("position 0 has no step")?;
    if prev == 0 {
        return Ok(None);
    }
    let Some((_, bytes)) = store::at(&job.store, |s| s.carry_of(prev))? else {
        return Err(without_parent(job, prev, "carry"));
    };
    Ok(Some(engine::decode_node(&bytes)?))
}

fn history_for(job: &Job) -> Result<Vec<D32>, Stop> {
    if job.position == 1 {
        return Ok(history::first());
    }
    let Some(bytes) = store::at(&job.store, |s| s.history_for(job.position))? else {
        return Err(without_parent(job, job.position - 1, "history witness"));
    };
    Ok(history::from_bytes(&bytes)?)
}

/// Keeps this device's checked carry at the job's position and the history witness for the next.
fn keep(
    job: &Job,
    kind: &str,
    carry: &Node,
    witness: &[D32],
    s: &econ_aggregation::EconomicStatement,
) -> Result<u64, String> {
    let node = engine::encode_node(carry)?;
    let next = history::next(witness, &history::entry_of(s))?;
    store::at(&job.store, |st| {
        st.put_carry(job.position, kind, &node, &history::to_bytes(&next))
    })?;
    Ok(node.len() as u64)
}

fn prove(job: &Job) -> Outcome {
    let position = job.position;
    if let Some(r) = &job.resolved {
        return resolved(job, r);
    }
    let own = match &job.own {
        Ok(own) => own,
        Err(why) => {
            let mut row = MetricsRow::new("unknown", position);
            row.reason = why.clone();
            return Outcome::Row(Box::new(row));
        }
    };
    let sources = &own.witness_decoded.credit_sources;
    if sources.len() > 1 {
        return Outcome::Row(Box::new(uncovered(
            position,
            format!("a position with {} credit sources", sources.len()),
        )));
    }
    match sources.first().cloned() {
        None if dsm::economic::payer_carry::carries_sofi_operation(&own.successor) => {
            sofi(job, own)
        }
        None => match own_debit(job, own) {
            Ok(()) => debit(job, own),
            Err(why) => Outcome::Row(Box::new(uncovered(
                position,
                format!("no credit source and not a debit or a burn ({why})"),
            ))),
        },
        Some(CreditSource::ValidatedPeerDebit(src)) => credit(
            job,
            own,
            src.peer_genesis,
            src.peer_devid,
            src.peer_economic_position,
        ),
        Some(CreditSource::NativeReserveRelease(src)) => faucet(job, own, &src),
        Some(CreditSource::GenesisRelease(_)) => creation(job, own),
        Some(other) => Outcome::Row(Box::new(uncovered(
            position,
            format!("a credit source of class {:#06x}", other.class()),
        ))),
    }
}

/// Proves the job's carry now, on the calling thread, keeps and publishes it, and records its row: a restore's one
/// step ([`Admission::Established`]). Its verdict, or why it was let go.
pub fn prove_established(job: &Job) -> Result<(), String> {
    match prove(job) {
        Outcome::Row(row) => {
            store::at(&job.store, |s| s.record(&row))?;
            match row.verdict {
                Verdict::Pass => Ok(()),
                Verdict::Fail => Err(format!(
                    "the carry at position {}: {} {}",
                    job.position,
                    row.verdict.as_str(),
                    row.reason
                )),
            }
        }
        Outcome::LetGo(why) => Err(format!("the carry at position {}: {why}", job.position)),
    }
}

/// A row for a position the narrowed carry does not cover: what it is, and that every later carry rests on it.
fn uncovered(position: u64, what: String) -> MetricsRow {
    let mut row = MetricsRow::new("uncovered", position);
    row.reason = format!(
        "position {position}: {what}, which the narrowed carry does not cover; every later carry of this register rests on it"
    );
    row
}

/// Whether the position is a debit (a transfer of any token, or a burn) as Core produced it (its decoding, without its
/// signatures).
fn own_debit(job: &Job, own: &Own) -> Result<(), String> {
    let raw = raw_step(job, own);
    econ_vault_step::econ::debit_step_unsigned(&raw.inputs()?)
        .map(|_| ())
        .map_err(|e| format!("Core's debit: {e:?}"))
}

fn raw_step(job: &Job, own: &Own) -> RawStep {
    own.raw_step(&job.network, job.genesis, job.device, job.position)
}

fn native_own(job: &Job, own: &Own) -> NativeOwn {
    NativeOwn {
        set_id: job.set.id(),
        genesis: job.genesis,
        device: job.device,
        position: job.position,
        root: own.root,
        claim_entry: dsm::storage_cell::entry_digest(&own.claim),
    }
}

fn debit(job: &Job, own: &Own) -> Outcome {
    let position = job.position;
    let mut row = MetricsRow::new("payer", position);
    let mut rec = Recorder::new(format!("payer position={position}"));
    let outcome = (|| -> Result<(), Stop> {
        let parent = parent_carry(job)?.ok_or("a debit at the register's first position")?;
        let witness = history_for(job)?;
        let raw = raw_step(job, own);
        let objects = bind::encode_objects(&raw)?;
        let carry = engine::prove_payment(&raw, &parent, &witness, &mut rec)?;
        // Nothing of the position is kept or published before it is admitted, as it was proven.
        wait_admitted(job, own)?;
        let s = own_check(&carry, &native_own(job, own), "payer", &mut row)?;
        row.carry_bytes = keep(job, "debit", &carry, &witness, &s)?;
        let record = bind::encode_carry(&carry)?;
        row.bundle_bytes = (objects.len() + record.len()) as u64;
        // The carry and the debit's objects go out together: the payee accepts the debit through the carry and
        // proves its credit from both.
        let objects_at = transport::objects_locator(&job.genesis, &job.device, position);
        let objects = store::Owed {
            position,
            what: store::OWED_OBJECTS.to_string(),
            locator: objects_at,
            record: objects,
        };
        let mut records = own_records(job, record)?;
        records.push(objects);
        row.reason = publish_kept(job, records);
        Ok(())
    })();
    row.stages = rec.stages;
    settle(row, outcome)
}

fn credit(
    job: &Job,
    own: &Own,
    payer_genesis: D32,
    payer_device: D32,
    payer_position: u64,
) -> Outcome {
    let position = job.position;
    let mut row = MetricsRow::new("payee", position);
    row.peer_device = Some(payer_device);
    row.peer_position = Some(payer_position);
    let mut rec = Recorder::new(format!("payee position={position}"));
    let outcome = (|| -> Result<(), Stop> {
        // This device's own parent carry first: without it no credit carry can be made, whatever the payer published.
        let parent = parent_carry(job)?;
        let witness = history_for(job)?;
        let held = match &job.payer {
            Some(Ok(held)) => held,
            Some(Err(why)) => return Err(Stop::Fail(why.clone())),
            None => return Err("the state Core kept of the payer was not captured".into()),
        };
        if (held.genesis, held.device, held.position)
            != (payer_genesis, payer_device, payer_position)
        {
            return Err(
                "the payer state captured is of another debit than the credit's source".into(),
            );
        }
        let native = NativeDebit {
            network: job.network.clone(),
            set_id: job.set.id(),
            genesis: payer_genesis,
            device: payer_device,
            position: payer_position,
            root: held.root,
            claim_ref: held.claim_ref,
        };
        let objects_at = transport::objects_locator(&payer_genesis, &payer_device, payer_position);
        log::info!(
            "[econ-proof] fetch-start payee position={position} payer_position={payer_position}"
        );
        let (payer_debit, objects_len) = fetch_bound(
            job,
            &mut row,
            || {
                job.runtime
                    .block_on(transport::objects_candidates(&job.set, &objects_at))
            },
            |objects, row| {
                log::info!("[econ-proof] check-start payee position={position} payer-objects");
                let checked = bind::check_payer_objects(objects, &native);
                log::info!("[econ-proof] check-end payee position={position} payer-objects");
                if let Err(why) = &checked {
                    log::info!(
                        "[econ-proof] payee position={position} payer objects refused: {why}"
                    );
                    row.payer_carry_verified = Some(Check::Refused);
                }
                checked
            },
        )
        .map_err(Stop::LetGo)?;
        log::info!(
            "[econ-proof] fetch-end payee position={position} attempts={}",
            row.fetch_attempts
        );
        let raw = RawCredit {
            genesis: job.genesis,
            device: job.device,
            position_prev: position - 1,
            root_prev: own.root_prev,
            claim: own.claim.clone(),
            manifest: own.manifest.clone(),
            witness: own.witness.clone(),
            successor: own.successor.clone(),
            authority: own.authority.clone(),
        };
        let locator = transport::locator(&payer_genesis, &payer_device, payer_position);
        let mut carry_len = 0;
        let mut unread = None;
        let payer_carry = || {
            // The carry Core accepted the debit through (DSM Amendment A47): verified and bound there, so this
            // credit extends those very bytes and never verifies them again.
            if let Some(record) = &held.carry {
                let (carry, _) = bind::decode_carry(record)?;
                row.payer_carry_verified = Some(Check::Held);
                carry_len = record.len();
                log::info!(
                    "[econ-proof] payee position={position} extends the carry Core accepted"
                );
                return Ok(carry);
            }
            log::info!("[econ-proof] carry-wait-start payee position={position}");
            let (carry, len) = fetch_bound(
                job,
                &mut row,
                || {
                    job.runtime
                        .block_on(transport::candidates(&job.set, &locator))
                },
                |carry, row| {
                    log::info!("[econ-proof] check-start payee position={position} payer-carry");
                    let checked = bind::check_payer_carry(carry, &native, &payer_debit);
                    log::info!("[econ-proof] check-end payee position={position} payer-carry");
                    row.payer_carry_verified = Some(Check::of(&checked));
                    checked.map(|()| carry.clone())
                },
            )
            .inspect_err(|why| unread = Some(why.clone()))?;
            log::info!(
                "[econ-proof] carry-wait-end payee position={position} attempts={}",
                row.fetch_attempts
            );
            carry_len = len;
            Ok(carry)
        };
        let carry = engine::prove_credit(
            &raw,
            &payer_debit,
            payer_carry,
            parent.as_ref(),
            &witness,
            &mut rec,
        );
        let carry = match unread {
            Some(why) => return Err(Stop::LetGo(why)),
            None => carry?,
        };
        row.bundle_bytes = (objects_len + carry_len) as u64;
        // Nothing of the position is kept before it is admitted, as it was proven.
        wait_admitted(job, own)?;
        let s = own_check(&carry, &native_own(job, own), "payee", &mut row)?;
        row.carry_bytes = keep(job, "credit", &carry, &witness, &s)?;
        // Published under this device's own locator: the payer checks the release of its payment through it.
        let record = bind::encode_carry(&carry)?;
        row.reason = publish_kept(job, own_records(job, record)?);
        Ok(())
    })();
    row.stages = rec.stages;
    settle(row, outcome)
}

// ── A token creation ────────────────────────────────────────────────────────

fn creation(job: &Job, own: &Own) -> Outcome {
    let position = job.position;
    let mut row = MetricsRow::new("creator", position);
    let mut rec = Recorder::new(format!("creator position={position}"));
    let outcome = (|| -> Result<(), Stop> {
        let (commit, held) = own
            .created
            .as_ref()
            .ok_or("the creation's token was not captured")?;
        let parent = parent_carry(job)?;
        let witness = history_for(job)?;
        // The anchored policy: as this device adopted it, else read by its commit from the storage nodes. Either way
        // the creation's proof re-hashes it to the commit and parses it as Core does.
        let policy = match held {
            Some(bytes) => bytes.clone(),
            None => crate::sdk::economic_registers::anchored_policy_bytes(
                &job.set,
                commit,
                &job.runtime,
            )
            .map_err(|e| {
                let why = format!("the token's anchored policy: {e:?}");
                if matches!(e, PeerLineageFailure::Incomplete(_)) {
                    Stop::LetGo(why)
                } else {
                    Stop::Fail(why)
                }
            })?,
        };
        let raw = raw_step(job, own);
        let carry = engine::prove_create(&raw, &policy, parent.as_ref(), &witness, &mut rec)?;
        // Nothing of the position is kept before it is admitted, as it was proven.
        wait_admitted(job, own)?;
        let s = own_check(&carry, &native_own(job, own), "creator", &mut row)?;
        row.carry_bytes = keep(job, "creation", &carry, &witness, &s)?;
        let record = bind::encode_carry(&carry)?;
        row.reason = publish_kept(job, own_records(job, record)?);
        Ok(())
    })();
    row.stages = rec.stages;
    settle(row, outcome)
}

// ── A single-root SoFi step ─────────────────────────────────────────────────

/// A setup, a market vault creation or an escrow vault creation: proven from this device's parent carry, checked
/// against the native post-state once admitted, kept, and published under its locator, where a counterparty (a
/// trader reading the vault's genesis) accepts the step through it.
fn sofi(job: &Job, own: &Own) -> Outcome {
    let position = job.position;
    let mut row = MetricsRow::new("sofi", position);
    let mut rec = Recorder::new(format!("sofi position={position}"));
    let outcome = (|| -> Result<(), Stop> {
        let parent = parent_carry(job)?;
        let witness = history_for(job)?;
        let raw = raw_step(job, own);
        let carry = engine::prove_sofi(&raw, parent.as_ref(), &witness, &mut rec)?;
        // Nothing of the position is kept before it is admitted, as it was proven.
        wait_admitted(job, own)?;
        let s = own_check(&carry, &native_own(job, own), "sofi", &mut row)?;
        row.carry_bytes = keep(job, "sofi", &carry, &witness, &s)?;
        let record = bind::encode_carry(&carry)?;
        row.reason = publish_kept(job, own_records(job, record)?);
        Ok(())
    })();
    row.stages = rec.stages;
    settle(row, outcome)
}

// ── A resolved SoFi position ────────────────────────────────────────────────

/// A resolved SoFi position: proven from this device's parent carry in one proof, checked against the root and claim
/// entry Core admitted, kept, and published under its locator, where the next step of the register extends it.
fn resolved(job: &Job, r: &ResolvedOwn) -> Outcome {
    let position = job.position;
    let mut row = MetricsRow::new("resolved", position);
    let mut rec = Recorder::new(format!("resolved position={position}"));
    let outcome = (|| -> Result<(), Stop> {
        let witness = history_for(job)?;
        let carry = match &r.proof {
            ResolvedProof::Realized(record) => bind::decode_carry(record)?.0,
            ResolvedProof::Void(raw) => {
                let parent = parent_carry(job)?
                    .ok_or("a resolved SoFi position at the register's first position")?;
                engine::prove_void(raw, &parent, &witness, &mut rec)?
            }
        };
        if job.admission == Admission::Awaited {
            resolved_admitted(position, r)?;
        }
        let native = NativeOwn {
            set_id: job.set.id(),
            genesis: job.genesis,
            device: job.device,
            position,
            root: r.root,
            claim_entry: r.claim_entry,
        };
        let s = own_check(&carry, &native, "resolved", &mut row)?;
        row.carry_bytes = keep(job, "resolved", &carry, &witness, &s)?;
        let record = bind::encode_carry(&carry)?;
        row.reason = publish_kept(job, own_records(job, record)?);
        Ok(())
    })();
    row.stages = rec.stages;
    settle(row, outcome)
}

/// The position is admitted as the resolved position the job proved: the root and claim entry Core installed.
fn resolved_admitted(position: u64, r: &ResolvedOwn) -> Result<(), String> {
    match crate::storage::client_db::economic_lineage::get_admitted_at(position)
        .map_err(|e| format!("the admitted position {position}: {e}"))?
    {
        Some(AdmittedEconomicPosition::ResolvedSofi {
            selected_root,
            claim_entry,
            ..
        }) if (selected_root, claim_entry) == (r.root, r.claim_entry) => Ok(()),
        Some(_) => Err(format!(
            "position {position} was admitted with another claim or root than the one proven"
        )),
        None => Err(format!("this device admitted nothing at {position}")),
    }
}

// ── A faucet claim ──────────────────────────────────────────────────────────

fn faucet(job: &Job, own: &Own, src: &CreditSourceNativeReserveRelease) -> Outcome {
    let position = job.position;
    let mut row = MetricsRow::new("faucet", position);
    let mut rec = Recorder::new(format!("faucet position={position}"));
    let outcome = (|| -> Result<(), Stop> {
        // This device's own parent carry first (none at the register's first position): without it no claim's carry can
        // be made, whatever the reserve's lineage holds.
        let own_parent = parent_carry(job)?;
        let witness = history_for(job)?;
        let (network, set_id, set) = (&job.network, job.set.id(), &job.set);
        let g = src.generation;
        let top = g.checked_sub(1).ok_or("a release at generation 0")?;
        let r0 =
            crate::sdk::native_reserve::genesis_state(network).map_err(|e| format!("R_0: {e}"))?;
        if r0.storage_set_id() != &set_id {
            return Err("R_0 commits another register set than the wallet's".into());
        }
        // The newest published reserve carry below the claim's generation, authenticated as DSM's; R_0 if none is
        // published and R_0 is within reach.
        let base = reserve_base(job, set, &set_id, &r0, top, &mut row).map_err(Stop::LetGo)?;
        let (mut parent, mut siblings, mut step, from) = match base {
            None => (None, history::first(), *r0.predecessor(), 0),
            Some((node, c, siblings)) => (Some(node), siblings, c.step, c.generation),
        };
        log::info!("[econ-proof] reserve faucet position={position} generation={g} extends generation {from}");
        // Forward only: each next release as Core reads it final at its parent's successor cell.
        let mut release_g = Vec::new();
        let mut reserve_owed = Vec::new();
        for n in from.saturating_add(1)..=g {
            let state = r0
                .at_generation(n - 1, step)
                .map_err(|e| format!("R_{}: {e}", n - 1))?;
            let (release, child) = final_successor(job, set, &state, n - 1)?;
            let envelope = release.envelope_bytes;
            if n == g
                && dsm::economic::native_reserve::release_evidence_addr(&envelope)
                    != src.release_evidence_addr
            {
                return Err(format!(
                    "the release final at generation {g} is not the one this claim names"
                )
                .into());
            }
            let rc = engine::extend_reserve(parent.as_ref(), &envelope, &siblings, &mut rec)?;
            let c = engine::reserve_carry_of(&rc)?;
            if (c.generation, c.root, c.step) != (n, child.root(), *child.predecessor()) {
                return Err(
                    format!("RC_{n} is not the reserve state Core read at generation {n}").into(),
                );
            }
            let next = history::next(&siblings, &c.entry())?;
            let bundle = transport::encode_reserve_bundle(&transport::ReserveBundle {
                carry: rc.clone(),
                siblings: next.clone(),
            })?;
            // For the next claimant to extend. This claim's own proof rests on RC_n itself, not on who holds it, so a
            // bundle no member took is owed like any record a job kept, and the claim's carry is proven all the same.
            let owed = publish_kept(
                job,
                vec![store::Owed {
                    position: n,
                    what: store::OWED_RESERVE.to_string(),
                    locator: transport::reserve_locator(&set_id, n),
                    record: bundle,
                }],
            );
            if !owed.is_empty() {
                log::info!("[econ-proof] RC_{n}: {owed}");
                reserve_owed.push(owed);
            }
            parent = Some(rc);
            siblings = next;
            step = c.step;
            if n == g {
                release_g = envelope;
            }
        }
        let reserve = parent.ok_or("no reserve carry at the claim's generation")?;
        let raw = raw_step(job, own);
        let carry = engine::prove_faucet(
            &raw,
            &release_g,
            &reserve,
            own_parent.as_ref(),
            &witness,
            &mut rec,
        )?;
        // Nothing of the position is kept before it is admitted, as it was proven.
        wait_admitted(job, own)?;
        let s = own_check(&carry, &native_own(job, own), "faucet", &mut row)?;
        row.carry_bytes = keep(job, "faucet", &carry, &witness, &s)?;
        let record = bind::encode_carry(&carry)?;
        let owed = publish_kept(job, own_records(job, record)?);
        reserve_owed.extend((!owed.is_empty()).then_some(owed));
        row.reason = reserve_owed.join("; ");
        Ok(())
    })();
    row.stages = rec.stages;
    settle(row, outcome)
}

/// Core's reading of a reserve successor cell, as the reserve head check takes it: a release's child root and its
/// address (the child's predecessor step).
fn reserve_cell(read: &SuccessorRead) -> ReserveCell {
    match read {
        SuccessorRead::Final { child, .. } => ReserveCell::Final {
            child_root: child.root(),
            release_addr: *child.predecessor(),
        },
        SuccessorRead::LeaderHeld { child, .. } => ReserveCell::LeaderHeld {
            child_root: child.root(),
            release_addr: *child.predecessor(),
        },
        SuccessorRead::Open => ReserveCell::Open,
        SuccessorRead::Unavailable(_) => ReserveCell::Unavailable,
    }
}

fn read_cell(
    job: &Job,
    set: &crate::sdk::storage_set::StorageSet,
    state: &NativeReserveState,
) -> ReserveCell {
    match job
        .runtime
        .block_on(crate::sdk::native_reserve::read_successor(set, state))
    {
        Ok(read) => reserve_cell(&read),
        Err(e) => {
            log::info!(
                "[econ-proof] reserve cell of generation {} unread: {e}",
                state.generation()
            );
            ReserveCell::Unavailable
        }
    }
}

/// The release Core reads final at `state`'s successor cell, and the state it installs; read again while the cell is
/// held at the leader or unavailable, at most [`RESERVE_READ_ATTEMPTS`] times. Still undecided then, the job is let go.
fn final_successor(
    job: &Job,
    set: &crate::sdk::storage_set::StorageSet,
    state: &NativeReserveState,
    generation: u64,
) -> Result<(VerifiedRelease, NativeReserveState), Stop> {
    let mut last = String::new();
    let attempts = reads_at_most(job, RESERVE_READ_ATTEMPTS);
    for attempt in 1..=attempts {
        if !current(job) {
            return Err(Stop::LetGo("the SDK points at another fleet".into()));
        }
        match job
            .runtime
            .block_on(crate::sdk::native_reserve::read_successor(set, state))
        {
            Ok(SuccessorRead::Final { release, child }) => return Ok((*release, child)),
            Ok(SuccessorRead::Open) => {
                return Err(format!(
                    "R_{generation}'s successor cell is open: no release succeeds it"
                )
                .into())
            }
            Ok(SuccessorRead::LeaderHeld { .. }) => {
                last = "held at the leader, not final yet".into()
            }
            Ok(SuccessorRead::Unavailable(missing)) => last = format!("unavailable ({missing:?})"),
            Err(e) => last = format!("unread ({e})"),
        }
        if attempt < attempts {
            std::thread::sleep(FETCH_SPACING);
        }
    }
    Err(Stop::LetGo(format!(
        "R_{generation}'s successor cell after {attempts} reads: {last}"
    )))
}

/// The newest reserve carry published at a generation from `top` down (at most [`RESERVE_CATCH_UP_AT_MOST`] of them)
/// that Core's reads authenticate as DSM's: the parent's successor cell final with the carry's release, the head's
/// final with a later one (the claim's own release or one to catch up through). With the siblings of its next leaf.
/// None when nothing is published there and the search reached generation 1: the lineage starts at R_0. `Err` when none
/// is within reach yet: a claimant may still owe one.
fn reserve_base(
    job: &Job,
    set: &crate::sdk::storage_set::StorageSet,
    set_id: &D32,
    r0: &NativeReserveState,
    top: u64,
    row: &mut MetricsRow,
) -> Result<Option<(Node, econ_vault_step::reserve::Carry, Vec<D32>)>, String> {
    if top == 0 {
        return Ok(None);
    }
    let lowest = top.saturating_sub(RESERVE_CATCH_UP_AT_MOST - 1).max(1);
    let mut reasons: Vec<String> = Vec::new();
    for generation in (lowest..=top).rev() {
        row.fetch_attempts += 1;
        let found = match job
            .runtime
            .block_on(transport::reserve_candidates(set, set_id, generation))
        {
            Ok(found) => found,
            Err(e) => {
                reasons.push(format!("generation {generation}: reading the locator: {e}"));
                continue;
            }
        };
        row.candidates_read += found.read as u64;
        reasons.extend(
            found
                .passed_over
                .into_iter()
                .map(|why| format!("generation {generation}: {why}")),
        );
        for b in found.bundles {
            match authenticate_reserve(job, set, set_id, r0, &b.carry) {
                Ok(c) => return Ok(Some((b.carry, c, b.siblings))),
                Err(why) => reasons.push(format!("generation {generation}: {why}")),
            }
        }
    }
    if lowest == 1 {
        log::info!("[econ-proof] reserve: no carry published at generations 1..={top}; the lineage starts at R_0");
        return Ok(None);
    }
    reasons.dedup();
    Err(format!(
        "no reserve carry to extend at generations {lowest}..={top}{}",
        if reasons.is_empty() {
            String::new()
        } else {
            format!(": {}", reasons.join("; "))
        }
    ))
}

/// A published reserve carry authenticated as DSM's reserve state by Core's reads of its two cells
/// (`accept_reserve_head`), read again while a cell is undecided. The head's cell must be final with a later release:
/// the claim being proven was admitted after it.
fn authenticate_reserve(
    job: &Job,
    set: &crate::sdk::storage_set::StorageSet,
    set_id: &D32,
    r0: &NativeReserveState,
    carry: &Node,
) -> Result<econ_vault_step::reserve::Carry, String> {
    let c = engine::reserve_carry_of(carry)?;
    let cells = reserve_cells_to_read(&c).ok_or("a reserve carry at generation 0")?;
    let parent = r0
        .at_generation(cells.parent.0, cells.parent.1)
        .map_err(|e| format!("R_{}: {e}", cells.parent.0))?;
    let head = r0
        .at_generation(cells.head.0, cells.head.1)
        .map_err(|e| format!("R_{}: {e}", cells.head.0))?;
    let mut last = String::new();
    let attempts = reads_at_most(job, RESERVE_READ_ATTEMPTS);
    for attempt in 1..=attempts {
        if !current(job) {
            return Err("the SDK points at another fleet".into());
        }
        let (p, h) = (read_cell(job, set, &parent), read_cell(job, set, &head));
        match accept_reserve_head(&carry.0, &carry.1, set_id, p, h) {
            Ok(ReserveHead::Behind(c)) => return Ok(c),
            Ok(ReserveHead::Current(_)) => {
                return Err("the carry is the reserve's head: no later release is held, yet a claim past it was admitted".into())
            }
            Ok(ReserveHead::Pending) => last = "a cell is held at the leader, not final yet".into(),
            Ok(ReserveHead::Unavailable) => last = "a cell is unavailable".into(),
            Err(refused) => return Err(format!("refused as the reserve's state: {refused:?}")),
        }
        if attempt < attempts {
            std::thread::sleep(FETCH_SPACING);
        }
    }
    Err(format!("its cells after {attempts} reads: {last}"))
}

/// This device's carry checked against its native post-state (the proof verified, then bound), with the check's
/// bounds marked in the log for its time.
fn own_check(
    carry: &Node,
    native: &NativeOwn,
    role: &str,
    row: &mut MetricsRow,
) -> Result<econ_aggregation::EconomicStatement, String> {
    log::info!(
        "[econ-proof] check-start {role} position={} own-carry",
        native.position
    );
    let checked = bind::check_own_carry(carry, native);
    log::info!(
        "[econ-proof] check-end {role} position={} own-carry",
        native.position
    );
    row.own_carry_verified = Some(Check::of(&checked));
    checked
}

fn settle(mut row: MetricsRow, outcome: Result<(), Stop>) -> Outcome {
    match outcome {
        Ok(()) => row.verdict = Verdict::Pass,
        Err(Stop::Fail(why)) => {
            row.verdict = Verdict::Fail;
            row.reason = why;
        }
        Err(Stop::LetGo(why)) => return Outcome::LetGo(why),
    }
    Outcome::Row(Box::new(row))
}

/// The first record under a locator that binds (`bind`), with its size, read up to `FETCH_ATTEMPTS` times (`read`).
/// Missing, late or unbound, the job is let go with every candidate's reason: the payer may publish it yet.
fn fetch_bound<T, R>(
    job: &Job,
    row: &mut MetricsRow,
    read: impl Fn() -> Result<transport::Found<T>, dsm::types::error::DsmError>,
    mut bind: impl FnMut(&T, &mut MetricsRow) -> Result<R, String>,
) -> Result<(R, usize), String> {
    let mut reasons: Vec<String> = Vec::new();
    let attempts = reads_at_most(job, FETCH_ATTEMPTS);
    for attempt in 1..=attempts {
        if !current(job) {
            return Err("the SDK points at another fleet".into());
        }
        row.fetch_attempts += 1;
        match read() {
            Ok(found) => {
                row.candidates_read += found.read as u64;
                reasons.extend(found.passed_over);
                for (record, size) in found.records {
                    match bind(&record, row) {
                        Ok(bound) => return Ok((bound, size)),
                        Err(why) => reasons.push(why),
                    }
                }
            }
            Err(e) => reasons.push(format!("reading the locator: {e}")),
        }
        if attempt < attempts {
            std::thread::sleep(FETCH_SPACING);
        }
    }
    reasons.dedup();
    Err(if reasons.is_empty() {
        format!("the payer's record is missing: nothing under its locator after {attempts} reads")
    } else {
        format!(
            "no bound payer record after {attempts} reads: {}",
            reasons.join("; ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A job of a fleet the tests left behind ends after the SDK points at the next one: what it still owes and what
    /// it counted runnable are not the new fleet's, so [`settled`] answers for the new fleet at once.
    /// MUTATION CONTROL: `note_owed` counting whatever epoch asks leaves a record nobody publishes any more, and
    /// `settled` waits for it without end: red.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_job_of_an_earlier_fleet_leaves_nothing_the_next_one_waits_on() {
        let files = store::Files {
            db: PathBuf::from("an-earlier-fleet.db"),
            tsv: PathBuf::from("an-earlier-fleet.tsv"),
        };
        abandon_all();
        let earlier = epoch();
        runnable_more(earlier);
        abandon_all();

        note_owed(earlier, &files, 2);
        runnable_less(earlier);
        runnable_more(earlier);
        assert_eq!(owed_anywhere(), 0, "the earlier fleet's records");
        tokio::time::timeout(std::time::Duration::from_secs(5), settled())
            .await
            .expect("nothing of the new fleet is owed or running");

        note_owed(epoch(), &files, 2);
        assert_eq!(owed_anywhere(), 2, "this fleet's records are waited on");
        note_owed(epoch(), &files, 0);
        assert_eq!(owed_anywhere(), 0);
    }
}
