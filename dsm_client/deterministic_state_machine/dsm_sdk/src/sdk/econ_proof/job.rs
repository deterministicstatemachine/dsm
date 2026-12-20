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
//! A job that cannot finish records a FAIL with its reason, and every later carry of the register fails with it (each
//! rests on its parent): nothing is proven in place of what is missing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Condvar, Mutex};

use dsm::common::domain_tags as tags;
use dsm::economic::credit::{CreditSource, CreditSourceNativeReserveRelease};
use dsm::economic::lineage::AdmittedEconomicPosition;
use dsm::economic::native_reserve::{NativeReserveState, SuccessorRead, VerifiedRelease};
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
/// How many generations below a claim's the claimant looks for a published reserve carry to extend. Past this, the
/// claim's row is a FAIL: no catch-up reconstructs the reserve's history from further back.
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
    /// For a resolved SoFi position: what its conditional carry is proven from, captured when Core admitted it, or
    /// why it is left unproven.
    pub resolved: Option<super::resolved::Made>,
    pub epoch: u64,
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

/// The page's topic for a proof job running (payload `[1]`) or ended (`[0]`).
pub const PROOF_BUSY_TOPIC: &str = "proof.busy";

/// Each device's queue, by its store's database file.
static QUEUES: Mutex<BTreeMap<PathBuf, mpsc::Sender<Job>>> = Mutex::new(BTreeMap::new());
/// Every position queued or being worked on, by store: a resumed admission that finishes again is not queued twice.
static QUEUED: Mutex<BTreeSet<(PathBuf, u64)>> = Mutex::new(BTreeSet::new());
/// Admitted positions, with the root and claim each was admitted with, for the job waiting on it.
static ADMITTED: Mutex<BTreeMap<(PathBuf, u64), Result<(D32, D32), String>>> = Mutex::new(BTreeMap::new());
static ADMITTED_NOTICE: Condvar = Condvar::new();
/// Jobs queued and not waiting on their admission, of the current epoch.
static RUNNABLE: AtomicU64 = AtomicU64::new(0);
/// Jobs of an earlier epoch are let go unworked (a test process pointing at a new fleet).
static EPOCH: AtomicU64 = AtomicU64::new(0);
/// Records each store owes the storage nodes, by its database file.
static OWED: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());
/// Publishes a test fails, from the next one on, as an unreachable fleet would.
#[cfg(test)]
static FAILING_PUBLISHES: Mutex<u64> = Mutex::new(0);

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

/// Hands `job` to its device's prover thread, starting the thread the first time.
pub fn enqueue(job: Job) -> Result<(), String> {
    let key = (job.store.db.clone(), job.position);
    if !held(&QUEUED).insert(key.clone()) {
        log::info!("[econ-proof] position {} is queued already", job.position);
        return Ok(());
    }
    let mut queues = held(&QUEUES);
    let send = match queues.get(&job.store.db) {
        Some(send) => send.clone(),
        None => {
            let (send, receive) = mpsc::channel::<Job>();
            std::thread::Builder::new()
                .name("econ-prover".into())
                .spawn(move || run_queue(receive))
                .map_err(|e| format!("the econ-prover thread: {e}"))?;
            queues.insert(job.store.db.clone(), send.clone());
            send
        }
    };
    RUNNABLE.fetch_add(1, Ordering::SeqCst);
    let db = job.store.db.clone();
    if let Err(e) = send.send(job) {
        RUNNABLE.fetch_sub(1, Ordering::SeqCst);
        held(&QUEUED).remove(&key);
        queues.remove(&db);
        return Err(format!("the econ-prover thread is gone: {e}"));
    }
    Ok(())
}

/// The job ended: it is no longer queued, nor runnable.
fn finished(job: &Job) {
    held(&QUEUED).remove(&(job.store.db.clone(), job.position));
    if current(job) {
        RUNNABLE.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Every job of the current epoch is done or waiting on its admission, and every record a job kept is taken by the
/// storage nodes. The test devices wait on this after each step that admits a position, as a person waits for the
/// payment to show: so the next device finds the carries published.
#[cfg(test)]
pub async fn settled() {
    while RUNNABLE.load(Ordering::SeqCst) > 0 || owed_anywhere() > 0 {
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

/// The store of `files` owes `count` records.
fn note_owed(files: &store::Files, count: usize) {
    let mut owed = held(&OWED);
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
    held(&WITHHELD).contains(device).then_some("this test device makes no carries")
}

/// A test process points the SDK at a new fleet: every job of the old one is let go (a job proving finishes its proof
/// and its row goes to its own store, whose generation is gone).
#[cfg(test)]
pub fn abandon_all() {
    EPOCH.fetch_add(1, Ordering::SeqCst);
    held(&QUEUES).clear();
    held(&QUEUED).clear();
    held(&ADMITTED).clear();
    held(&WITHHELD).clear();
    held(&OWED).clear();
    *held(&FAILING_PUBLISHES) = 0;
    RUNNABLE.store(0, Ordering::SeqCst);
    ADMITTED_NOTICE.notify_all();
}

fn run_queue(receive: mpsc::Receiver<Job>) {
    let ready = engine::init();
    match &ready {
        Ok(()) => log::info!("[econ-proof] engines pinned (leanvm-e1 economic, leanvm-b3 vault); economic program compiled"),
        Err(why) => log::error!("[econ-proof] the engines are not the pinned ones: {why}"),
    }
    let mut native_since = meter::snapshot();
    // Where records are owed, and how many retries in a row found members that took none of them.
    let mut owed_at: Option<Retry> = None;
    loop {
        let job = match owed_at.take() {
            Some(retry) => match receive.recv_timeout(retry.delay()) {
                Ok(job) => {
                    owed_at = Some(retry);
                    job
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    owed_at = retry.again();
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            },
            None => match receive.recv() {
                Ok(job) => job,
                Err(mpsc::RecvError) => break,
            },
        };
        let position = job.position;
        if !current(&job) {
            log::info!("[econ-proof] position {position} belongs to an earlier fleet: let go");
            continue;
        }
        // The page pauses its endless decorative animations while a proof runs, so the prover has the CPU.
        crate::host::post_event(PROOF_BUSY_TOPIC, &[1]);
        // Freed pages go back to the system as the proofs free them, not at the allocator's next periodic release.
        if let Err(why) = super::memory::release_at_once() {
            log::info!("[econ-proof] position {position} proves with the app's decay time: {why}");
        }
        let outcome = run(&job, &ready, &native_since);
        if let Err(why) = super::memory::release_as_the_app_does() {
            log::error!("[econ-proof] after position {position} the decay time was not returned to the app's: {why}");
        }
        crate::host::post_event(PROOF_BUSY_TOPIC, &[0]);
        // The job's freed heap goes back to the system now, not at the next proof.
        if let Err(why) = super::memory::release_free() {
            log::info!("[econ-proof] after position {position} the free pages were not released: {why}");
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
            owed_at = Retry::if_owed(&job);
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
    /// The retry of what `job`'s store owes, if it owes anything.
    fn if_owed(job: &Job) -> Option<Retry> {
        match store::at(&job.store, |s| s.owed()) {
            Ok(owed) if owed.is_empty() => None,
            Ok(owed) => {
                note_owed(&job.store, owed.len());
                Some(Retry {
                    set: job.set.clone(),
                    runtime: job.runtime.clone(),
                    store: job.store.clone(),
                    epoch: job.epoch,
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
        note_owed(&self.store, still.len());
        if still.is_empty() {
            log::info!("[econ-proof] every owed record is taken");
            return None;
        }
        self.misses = self.misses.saturating_add(1);
        log::info!("[econ-proof] {} records still owed after retry {}: {}", still.len(), self.misses, still.join("; "));
        Some(self)
    }
}

/// One record put to the members and its address appended under its locator: taken when at least one member took
/// both.
async fn publish_record(set: &crate::sdk::storage_set::StorageSet, owed: &store::Owed) -> Result<(), String> {
    #[cfg(test)]
    {
        let mut failing = held(&FAILING_PUBLISHES);
        if *failing > 0 {
            *failing -= 1;
            return Err(format!("the {} at position {} was not published (a test's unreachable fleet)", owed.what, owed.position));
        }
    }
    let published = match owed.what.as_str() {
        store::OWED_CARRY => transport::publish(set, &owed.locator, &owed.record).await,
        store::OWED_OBJECTS => transport::publish_objects(set, &owed.locator, &owed.record).await,
        store::OWED_WITNESS => transport::publish_witness(set, &owed.locator, &owed.record).await,
        other => return Err(format!("a record of unknown kind {other} at position {}", owed.position)),
    }
    .map_err(|e| format!("publishing the {} at position {}: {e}", owed.what, owed.position))?;
    log::info!(
        "[econ-proof] published position={} what={} bytes={} members_took_object={} members_took_index={}",
        owed.position,
        owed.what,
        owed.record.len(),
        published.took_object,
        published.took_index
    );
    if published.took_object == 0 || published.took_index == 0 {
        return Err(format!("no member took the {} at position {} or its index entry", owed.what, owed.position));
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
    let results = runtime.block_on(futures::future::join_all(records.iter().map(|owed| publish_record(set, owed))));
    let mut still = Vec::new();
    for (owed, result) in records.iter().zip(results) {
        let kept = match result {
            Ok(()) => store::at(files, |s| s.paid(owed.position, &owed.what)),
            Err(why) => {
                still.push(why);
                store::at(files, |s| s.owe(owed.position, &owed.what, &owed.locator, &owed.record))
            }
        };
        if let Err(why) = kept {
            still.push(format!("the store did not record the {} at position {}: {why}", owed.what, owed.position));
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
        note_owed(&job.store, still.len());
        format!("kept; publishing again until taken: {}", still.join("; "))
    }
}

/// This device's carry record at the job's position, owed under its own locator until a member takes it (the debit's
/// for its payee, a credit's for its payer's check of the release, and each the device's own to recover after a
/// restore), and the history witness for the next position kept with it, owed under the witness locator: a restore
/// takes the head carry and that witness, folded to the carry's history, and reads no earlier position.
fn own_records(job: &Job, record: Vec<u8>) -> Result<Vec<store::Owed>, String> {
    let next = job.position.checked_add(1).ok_or("a position past every position")?;
    let witness = store::at(&job.store, |s| s.history_for(next))?
        .ok_or(format!("no history witness kept for position {next}"))?;
    Ok(vec![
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
}

/// The kind a resolved SoFi position's conditional carry (the third program's) is kept as.
pub const KIND_CONDITIONAL: &str = "conditional";

/// What a job came to: a row for the position, or let go with no verdict (its position not admitted in time, or a new
/// fleet), so that a later admission of the position makes its job again.
pub enum Outcome {
    Row(MetricsRow),
    LetGo(String),
}

/// Why a job stopped short: a FAIL with its reason, or let go.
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
            row.reason = format!("the engines are not the pinned ones: {why}");
            Outcome::Row(row)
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
}

fn artifact(namespace: dsm::crypto::domain::TaggedHashDomain<'static>, inner: &D32, what: &str) -> Result<Vec<u8>, String> {
    let key = crate::sdk::economic_registers::immutable_object_key_for_inner(namespace, inner);
    crate::storage::client_db::frozen_publication_artifact::get_artifact(&key)
        .map_err(|e| format!("{what}: {e}"))?
        .map(|a| a.payload)
        .ok_or(format!("{what} is not frozen on this device"))
}

/// The root and claim reference this device admitted at `position`.
pub fn single_root(position: u64) -> Result<(D32, D32), String> {
    match crate::storage::client_db::economic_lineage::get_admitted_at(position)
        .map_err(|e| format!("the admitted position {position}: {e}"))?
    {
        Some(AdmittedEconomicPosition::SingleRoot { economic_root, claim_ref, .. }) => Ok((economic_root, claim_ref)),
        Some(_) => Err(format!("position {position} is a conditional position, which the carry does not cover")),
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
        Some(AdmittedEconomicPosition::UnresolvedSofi { .. }) => {
            Err(format!("position {position} is a SoFi position that selected no root: nothing extends it"))
        }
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
        return Err(format!("the frozen claim at {position} is not the one admitted there"));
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
    let (decoded, _) = econ_vault_step::econ::claim(&claim).map_err(|e| format!("the claim at {position}: {e:?}"))?;
    let manifest = artifact(tags::TAG_DSM_ECONOMIC_ADMISSION_MANIFEST, &decoded.manifest_addr, "the manifest")?;
    let manifest_decoded = dsm::economic::decode::decode_admission_manifest(&manifest)
        .map_err(|e| format!("the manifest at {position}: {e:?}"))?;
    let witness = artifact(tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, &manifest_decoded.transition_witness_addr, "the witness")?;
    let witness_decoded =
        dsm::economic::decode::decode_transition_witness(&witness).map_err(|e| format!("the witness at {position}: {e:?}"))?;
    let successor_addr = match manifest_decoded.substrate {
        dsm::economic::claim::AdmissionSubstrate::DsmSuccessor { evidence_addr } => evidence_addr,
        dsm::economic::claim::AdmissionSubstrate::OfflineBoundary { .. } => {
            return Err(format!("position {position} is not a successor step, which the carry does not cover"))
        }
    };
    let successor = artifact(tags::TAG_DSM_ECONOMIC_SUCCESSOR_EVIDENCE, &successor_addr, "the successor evidence")?;
    let authority = artifact(tags::TAG_DSM_ECONOMIC_AUTHORITY_EVIDENCE, &manifest_decoded.authority_evidence_addr, "the authority evidence")?;
    let created = match witness_decoded.credit_sources.as_slice() {
        [CreditSource::GenesisRelease(_)] => {
            let commit = econ_vault_step::econ::create_witness(&witness)
                .map_err(|e| format!("the creation's witness at {position}: {e:?}"))?
                .policy_commit;
            let held = crate::storage::client_db::token_registry::load_policy_verified(&commit)
                .map_err(|e| format!("the token policy store at {position}: {e}"))?;
            Some((commit, held))
        }
        _ => None,
    };
    Ok(Own { claim, manifest, witness, witness_decoded, successor, authority, root, root_prev, created })
}

/// For a credit of a peer's debit, what Core kept of the payer when it accepted it; None for any other position.
pub fn payer_held(own: &Result<Own, String>) -> Option<Result<PayerHeld, String>> {
    let Ok(own) = own else {
        return None;
    };
    let [CreditSource::ValidatedPeerDebit(src)] = own.witness_decoded.credit_sources.as_slice() else {
        return None;
    };
    let (genesis, device, position) = (src.peer_genesis, src.peer_devid, src.peer_economic_position);
    Some(kept_payer_state(&genesis, &device, position).map(|(root, claim_ref)| PayerHeld {
        genesis,
        device,
        position,
        root,
        claim_ref,
        carry: crate::sdk::payer_carries::accepted(&genesis, &device, position),
    }))
}

/// Waits until the job's position is admitted, and checks it was admitted with the claim and root the job proved.
/// Let go when it is not admitted in time or the fleet changed: no verdict is recorded for it.
fn wait_admitted(job: &Job, own: &Own) -> Result<(), Stop> {
    let key = (job.store.db.clone(), job.position);
    let mut admitted = held(&ADMITTED);
    let mut parked = 0u64;
    loop {
        if let Some(found) = admitted.remove(&key) {
            if parked > 0 && current(job) {
                RUNNABLE.fetch_add(1, Ordering::SeqCst);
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
            RUNNABLE.fetch_add(1, Ordering::SeqCst);
            return Err(Stop::LetGo(format!(
                "position {} not admitted after {ADMISSION_WAITS} waits: its admission makes the job again",
                job.position
            )));
        }
        if parked == 0 {
            log::info!("[econ-proof] admission-wait position={}", job.position);
            RUNNABLE.fetch_sub(1, Ordering::SeqCst);
        }
        parked += 1;
        admitted = match ADMITTED_NOTICE.wait_timeout(admitted, FETCH_SPACING) {
            Ok((admitted, _)) => admitted,
            Err(poisoned) => poisoned.into_inner().0,
        };
    }
}

fn parent_carry(job: &Job) -> Result<Option<Node>, String> {
    let prev = job.position.checked_sub(1).ok_or("position 0 has no step")?;
    if prev == 0 {
        return Ok(None);
    }
    let Some((kind, bytes)) = store::at(&job.store, |s| s.carry_of(prev))? else {
        let row = match store::at(&job.store, |s| s.last_row(prev))? {
            Some((role, verdict, reason)) => format!("its row: {role} {verdict} {reason}"),
            None => "no row: no job worked on it on this device".into(),
        };
        return Err(format!("no carry at the parent position {prev} ({row}): every later carry rests on it"));
    };
    // A resolved SoFi position's carry is the third program's: the step after it takes it as its conditional parent,
    // which the second program verifies inside its recursion.
    match kind.as_str() {
        KIND_CONDITIONAL => super::conditional::decode_v3_node(&bytes).map(Some),
        _ => engine::decode_node(&bytes).map(Some),
    }
}

fn history_for(job: &Job) -> Result<Vec<D32>, String> {
    if job.position == 1 {
        return Ok(history::first());
    }
    let bytes = store::at(&job.store, |s| s.history_for(job.position))?
        .ok_or(format!("no history witness for position {}", job.position))?;
    history::from_bytes(&bytes)
}

/// Keeps this device's checked carry at the job's position and the history witness for the next, bringing every kept
/// setup's siblings up to date with the position written.
fn keep(job: &Job, kind: &str, carry: &Node, witness: &[D32], s: &econ_aggregation::EconomicStatement) -> Result<u64, String> {
    keep_with(job, kind, carry, witness, s, None)
}

/// [`keep`] for a SoFi step, its successor evidence given: for a setup, the siblings of the leaf it names are kept from
/// here on, and the conditional carry that later reads the setup takes them, under the history at its P, without
/// reading any earlier position's entry.
fn keep_with(
    job: &Job,
    kind: &str,
    carry: &Node,
    witness: &[D32],
    s: &econ_aggregation::EconomicStatement,
    sofi_successor: Option<&[u8]>,
) -> Result<u64, String> {
    let node = engine::encode_node(carry)?;
    let entry = history::entry_of(s);
    let next = history::next(witness, &entry)?;
    let path = history::path(witness, &entry)?;
    // A setup names the position before it (Core: the body's position is the predecessor's), whose claim is the
    // setup's claim reference: that leaf's siblings, from the witness its own merge used, brought up to date with this
    // position's path.
    let own = match sofi_successor.filter(|e| is_setup(e)) {
        Some(_) => {
            let named = job.position.checked_sub(1).ok_or("a setup at the register's first position")?;
            let bytes = store::at(&job.store, |st| st.history_for(named))?
                .ok_or(format!("no history witness kept for position {named}, the one the setup names"))?;
            let mut siblings = history::from_bytes(&bytes)?;
            history::track(&mut siblings, named, job.position, &path);
            Some((named, history::to_bytes(&siblings)))
        }
        None => None,
    };
    store::at(&job.store, |st| {
        st.put_carry(job.position, kind, &node, &history::to_bytes(&next), Some(&path), own.as_ref().map(|(at, b)| (*at, b.as_slice())))
    })?;
    Ok(node.len() as u64)
}

/// Whether a SoFi step's successor evidence carries a setup (not a vault creation).
fn is_setup(successor: &[u8]) -> bool {
    matches!(
        econ_vault_step::successor_stream::read(successor).map(|r| r.operation),
        Ok(econ_vault_step::successor_stream::Operation::Sofi { semantic, .. }) if semantic.kind == econ_vault_step::econ::SofiKind::Setup
    )
}

fn prove(job: &Job) -> Outcome {
    let position = job.position;
    if let Some(made) = &job.resolved {
        return match made {
            super::resolved::Made::Capture(c) => conditional(job, c),
            super::resolved::Made::Unproven(why) => Outcome::Row(uncovered(position, why.to_string())),
            super::resolved::Made::Failed(why) => {
                let mut row = MetricsRow::new("conditional", position);
                row.reason = format!("the resolved position's objects: {why}");
                Outcome::Row(row)
            }
        };
    }
    let own = match &job.own {
        Ok(own) => own,
        Err(why) => {
            let mut row = MetricsRow::new("unknown", position);
            row.reason = why.clone();
            return Outcome::Row(row);
        }
    };
    let sources = &own.witness_decoded.credit_sources;
    if sources.len() > 1 {
        return Outcome::Row(uncovered(position, format!("a position with {} credit sources", sources.len())));
    }
    match sources.first().cloned() {
        None if dsm::economic::payer_carry::carries_sofi_operation(&own.successor) => sofi(job, own),
        None => match own_debit(job, own) {
            Ok(()) => debit(job, own),
            Err(why) => Outcome::Row(uncovered(position, format!("no credit source and not a debit or a burn ({why})"))),
        },
        Some(CreditSource::ValidatedPeerDebit(src)) => credit(job, own, src.peer_genesis, src.peer_devid, src.peer_economic_position),
        Some(CreditSource::NativeReserveRelease(src)) => faucet(job, own, &src),
        Some(CreditSource::GenesisRelease(_)) => creation(job, own),
        Some(other) => Outcome::Row(uncovered(position, format!("a credit source of class {:#06x}", other.class()))),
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
    econ_vault_step::econ::debit_step_unsigned(&raw.inputs()?).map(|_| ()).map_err(|e| format!("Core's debit: {e:?}"))
}

fn raw_step(job: &Job, own: &Own) -> RawStep {
    RawStep {
        network: job.network.clone(),
        genesis: job.genesis,
        device: job.device,
        position_prev: job.position.saturating_sub(1),
        root_prev: own.root_prev,
        claim: own.claim.clone(),
        manifest: own.manifest.clone(),
        witness: own.witness.clone(),
        successor: own.successor.clone(),
        authority: own.authority.clone(),
    }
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
        let carry = engine::prove_debit(&raw, &parent, &witness, &mut rec)?;
        // Nothing of the position is kept or published before it is admitted, as it was proven.
        wait_admitted(job, own)?;
        let s = own_check(&carry, &native_own(job, own), "payer", &mut row)?;
        row.carry_bytes = keep(job, "debit", &carry, &witness, &s)?;
        let record = bind::encode_carry(&carry)?;
        row.bundle_bytes = (objects.len() + record.len()) as u64;
        // The carry and the debit's objects go out together: the payee accepts the debit through the carry and
        // proves its credit from both.
        let objects_at = transport::objects_locator(&job.genesis, &job.device, position);
        let objects = store::Owed { position, what: store::OWED_OBJECTS.to_string(), locator: objects_at, record: objects };
        let mut records = own_records(job, record)?;
        records.push(objects);
        row.reason = publish_kept(job, records);
        Ok(())
    })();
    row.stages = rec.stages;
    settle(row, outcome)
}

fn credit(job: &Job, own: &Own, payer_genesis: D32, payer_device: D32, payer_position: u64) -> Outcome {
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
        if (held.genesis, held.device, held.position) != (payer_genesis, payer_device, payer_position) {
            return Err("the payer state captured is of another debit than the credit's source".into());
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
        log::info!("[econ-proof] fetch-start payee position={position} payer_position={payer_position}");
        let (payer_debit, objects_len) = fetch_bound(
            job,
            &mut row,
            || job.runtime.block_on(transport::objects_candidates(&job.set, &objects_at)),
            |objects, row| {
                log::info!("[econ-proof] check-start payee position={position} payer-objects");
                let checked = bind::check_payer_objects(objects, &native);
                log::info!("[econ-proof] check-end payee position={position} payer-objects");
                if let Err(why) = &checked {
                    log::info!("[econ-proof] payee position={position} payer objects refused: {why}");
                    row.payer_carry_verified = Some(Check::Refused);
                }
                checked
            },
        )?;
        log::info!("[econ-proof] fetch-end payee position={position} attempts={}", row.fetch_attempts);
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
        let payer_carry = || {
            // The carry Core accepted the debit through (DSM Amendment A47): verified and bound there, so this
            // credit extends those very bytes and never verifies them again.
            if let Some(record) = &held.carry {
                let (carry, _) = bind::decode_carry(record)?;
                row.payer_carry_verified = Some(Check::Held);
                carry_len = record.len();
                log::info!("[econ-proof] payee position={position} extends the carry Core accepted");
                return Ok(carry);
            }
            log::info!("[econ-proof] carry-wait-start payee position={position}");
            let (carry, len) = fetch_bound(
                job,
                &mut row,
                || job.runtime.block_on(transport::candidates(&job.set, &locator)),
                |carry, row| {
                    log::info!("[econ-proof] check-start payee position={position} payer-carry");
                    let checked = bind::check_payer_carry(carry, &native, &payer_debit);
                    log::info!("[econ-proof] check-end payee position={position} payer-carry");
                    row.payer_carry_verified = Some(Check::of(&checked));
                    checked.map(|()| carry.clone())
                },
            )?;
            log::info!("[econ-proof] carry-wait-end payee position={position} attempts={}", row.fetch_attempts);
            carry_len = len;
            Ok(carry)
        };
        let carry = engine::prove_credit(&raw, &payer_debit, payer_carry, parent.as_ref(), &witness, &mut rec)?;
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
        let (commit, held) = own.created.as_ref().ok_or("the creation's token was not captured")?;
        let parent = parent_carry(job)?;
        let witness = history_for(job)?;
        // The anchored policy: as this device adopted it, else read by its commit from the storage nodes. Either way
        // the creation's proof re-hashes it to the commit and parses it as Core does.
        let policy = match held {
            Some(bytes) => bytes.clone(),
            None => crate::sdk::economic_registers::anchored_policy_bytes(&job.set, commit, &job.runtime)
                .map_err(|e| format!("the token's anchored policy: {e:?}"))?,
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
        row.carry_bytes = keep_with(job, "sofi", &carry, &witness, &s, Some(&own.successor))?;
        let record = bind::encode_carry(&carry)?;
        row.reason = publish_kept(job, own_records(job, record)?);
        Ok(())
    })();
    row.stages = rec.stages;
    settle(row, outcome)
}

// ── A resolved SoFi position ────────────────────────────────────────────────

/// A resolved SoFi position's conditional carry: proven by the third program from what was captured at its admission,
/// this device's carry at P, the witness it keeps for q, the siblings it kept for each leg's setup, its authority at P
/// and each leg's owner's creation step fields; discharged through its ladder to a carry owing nothing, verified by Core as a receiver verifies it,
/// kept as [`KIND_CONDITIONAL`] and published under locator(G, D, q). The position was admitted before the job was
/// made, so nothing waits on its admission.
fn conditional(job: &Job, c: &super::resolved::Capture) -> Outcome {
    let position = job.position;
    let mut row = MetricsRow::new("conditional", position);
    let mut rec = Recorder::new(format!("conditional position={position}"));
    let outcome = (|| -> Result<(), Stop> {
        let p = c.precommit_position;
        if p.checked_add(1) != Some(position) {
            return Err(format!("P's position {p} is not the one before {position}").into());
        }
        let parent = parent_carry(job)?.ok_or("a conditional position at the register's first position")?;
        // The siblings of q under the history at P (leaf q empty): the witness kept for q's merge.
        let witness = history_for(job)?;
        let at_p = own_admitted(p)?;
        let manifest = econ_vault_step::econ::manifest(&at_p.manifest).map_err(|e| format!("P's manifest: {e:?}"))?;
        let authority = super::conditional::authority_of(&at_p.authority, &job.genesis, &job.device, &manifest.authority_position)?;
        let legs = c.legs.iter().map(|l| leg_of(job, l)).collect::<Result<Vec<_>, String>>()?;
        let inputs = super::conditional::ConditionalInputs {
            claim: c.claim.clone(),
            exercise: c.exercise.clone(),
            pinned: c.pinned,
            parent_siblings: witness.clone(),
            authority,
            parent,
            legs,
            ladder: c.ladder.clone(),
            realized: c.realized,
        };
        let (carry, w) = super::conditional::prove_conditional(&inputs, &mut rec)?;
        let record = super::conditional::encode_record(&carry, &w)?;
        let checked = check_conditional(job, &carry, &record, &c.claim);
        row.own_carry_verified = Some(Check::of(&checked));
        let s = checked?;
        row.carry_bytes = keep(job, KIND_CONDITIONAL, &carry, &witness, &s)?;
        let read: Vec<u64> = c.legs.iter().map(|l| l.setup_position).collect();
        store::at(&job.store, |st| st.release_setups(&read))?;
        row.bundle_bytes = record.len() as u64;
        row.reason = publish_kept(job, own_records(job, record)?);
        Ok(())
    })();
    row.stages = rec.stages;
    settle(row, outcome)
}

/// The conditional carry checked as a receiver checks it (Core's `verified_conditional_carry`), and against what this
/// device admitted at q: the root its resolution selected, and the claim it registered at `K_root(q)`.
fn check_conditional(job: &Job, carry: &Node, record: &[u8], claim: &[u8]) -> Result<econ_aggregation::EconomicStatement, String> {
    let (s, _) = dsm::economic::payer_carry::verified_conditional_carry(record, &job.genesis, &job.device, job.position)
        .map_err(|e| format!("Core refuses the conditional carry: {e:?}"))?;
    let selected = root_at(job.position)?;
    if s.root != selected {
        return Err(format!("the conditional carry at {} is not at the root the resolution selected", job.position));
    }
    let own = engine::statement(carry).ok_or("the conditional carry states nothing")?;
    if own.claim != dsm::storage_cell::entry_digest(claim) {
        return Err("the conditional carry names another claim than the one registered at K_root(q)".into());
    }
    Ok(own)
}

/// A leg of P with its vault's creation: the owner's creation step fields, read by the addresses the owner's carry and
/// manifest name, as Core's `step_objects` reads them, and held to the `T` the accepted genesis keeps.
fn leg_of(job: &Job, l: &super::resolved::LegCapture) -> Result<super::conditional::Leg, String> {
    let (creation_head, creation_rest) = owner_creation(job, l)?;
    Ok(super::conditional::Leg {
        setup: l.setup.clone(),
        setup_position: l.setup_position,
        setup_claim: l.setup_claim.clone(),
        setup_siblings: setup_siblings(job, l.setup_position)?,
        closure: l.closure,
        creation_head,
        creation_rest,
    })
}

/// The siblings this device kept for its setup at `position`, brought up to date with every position written since.
fn setup_siblings(job: &Job, position: u64) -> Result<Vec<D32>, String> {
    let bytes = store::at(&job.store, |s| s.setup_siblings(position))?
        .ok_or(format!("no siblings are kept for the setup at position {position}: this device did not prove that setup"))?;
    history::from_bytes(&bytes)
}

/// The owner's creation step at `p_create`: the operation's head and T's other fields. The manifest's address is the
/// one the owner's carry states, from the carry Core accepted the genesis through when this process holds it, else from
/// the carries under the owner's locator; whichever gives the kept T.
fn owner_creation(job: &Job, l: &super::resolved::LegCapture) -> Result<(Vec<u8>, [D32; 10]), String> {
    let (g, d, p) = (l.owner_genesis, l.owner_device, l.create_position);
    let mut manifests: Vec<D32> = Vec::new();
    if let Some(record) = crate::sdk::payer_carries::accepted(&g, &d, p) {
        let (carry, _) = bind::decode_carry(&record)?;
        manifests.extend(engine::statement(&carry).map(|s| s.manifest));
    }
    if manifests.is_empty() {
        let found = job
            .runtime
            .block_on(transport::candidates(&job.set, &transport::locator(&g, &d, p)))
            .map_err(|e| format!("the owner's carries at {p}: {e}"))?;
        manifests.extend(found.records.iter().filter_map(|(n, _)| engine::statement(n).map(|s| s.manifest)));
    }
    manifests.dedup();
    let mut reasons = Vec::new();
    for m in &manifests {
        match creation_at(job, l, m) {
            Ok(found) => return Ok(found),
            Err(why) => reasons.push(why),
        }
    }
    Err(format!("the owner's creation at {p} is not found (vault {:02x?}): {}", &l.vault_id[..4], reasons.join("; ")))
}

fn creation_at(job: &Job, l: &super::resolved::LegCapture, manifest_addr: &D32) -> Result<(Vec<u8>, [D32; 10]), String> {
    use econ_vault_step as vs;
    let fetch = |ns: dsm::crypto::domain::TaggedHashDomain<'static>, addr: &D32, what: &str| -> Result<Vec<u8>, String> {
        job.runtime
            .block_on(crate::sdk::storage_io::fetch_immutable(&job.set, ns, addr))
            .map_err(|e| format!("the owner's {what}: {e}"))?
            .ok_or(format!("no member holds the owner's {what}"))
    };
    let m = vs::econ::manifest(&fetch(tags::TAG_DSM_ECONOMIC_ADMISSION_MANIFEST, manifest_addr, "manifest")?)
        .map_err(|e| format!("the owner's manifest: {e:?}"))?;
    let w = vs::econ::sofi_witness(&fetch(tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, &m.witness_addr, "witness")?)
        .map_err(|e| format!("the owner's witness: {e:?}"))?;
    let evidence = fetch(tags::TAG_DSM_ECONOMIC_SUCCESSOR_EVIDENCE, &m.successor_addr, "successor evidence")?;
    let sc = vs::successor_stream::read(&evidence).map_err(|e| format!("the owner's successor evidence: {e:?}"))?;
    let vs::successor_stream::Operation::Sofi { span, .. } = sc.operation else {
        return Err("the owner's step is not a SoFi step".into());
    };
    let head = evidence.get(span.0..span.1).ok_or("the operation's head is outside the evidence")?.to_vec();
    let signed = vs::successor_stream::signed(&sc, &l.owner_genesis, &l.owner_device);
    let rest = [w.root_prev, w.root, m.addr, sc.operation_digest, sc.c_dsm_plus, signed, m.successor_addr, m.authority_position, m.authority_addr, m.witness_addr];
    if vs::sofi_carry_program::Creation::of_head(&head, rest).statement() != l.statement {
        return Err("the creation these objects give is not the T the genesis keeps".into());
    }
    Ok((head, rest))
}

// ── A faucet claim ──────────────────────────────────────────────────────────

fn faucet(job: &Job, own: &Own, src: &CreditSourceNativeReserveRelease) -> Outcome {
    let position = job.position;
    let mut row = MetricsRow::new("faucet", position);
    let mut rec = Recorder::new(format!("faucet position={position}"));
    let outcome = (|| -> Result<(), Stop> {
        let (network, set_id, set) = (&job.network, job.set.id(), &job.set);
        let g = src.generation;
        let top = g.checked_sub(1).ok_or("a release at generation 0")?;
        let r0 = crate::sdk::native_reserve::genesis_state(network).map_err(|e| format!("R_0: {e}"))?;
        if r0.storage_set_id() != &set_id {
            return Err("R_0 commits another register set than the wallet's".into());
        }
        // The newest published reserve carry below the claim's generation, authenticated as DSM's; R_0 if none is
        // published and R_0 is within reach.
        let base = reserve_base(job, set, &set_id, &r0, top, &mut row)?;
        let (mut parent, mut siblings, mut step, from) = match base {
            None => (None, history::first(), *r0.predecessor(), 0),
            Some((node, c, siblings)) => (Some(node), siblings, c.step, c.generation),
        };
        log::info!("[econ-proof] reserve faucet position={position} generation={g} extends generation {from}");
        // Forward only: each next release as Core reads it final at its parent's successor cell.
        let mut release_g = Vec::new();
        for n in from.saturating_add(1)..=g {
            let state = r0.at_generation(n - 1, step).map_err(|e| format!("R_{}: {e}", n - 1))?;
            let (release, child) = final_successor(job, set, &state, n - 1)?;
            let envelope = release.envelope_bytes;
            if n == g && dsm::economic::native_reserve::release_evidence_addr(&envelope) != src.release_evidence_addr {
                return Err(format!("the release final at generation {g} is not the one this claim names").into());
            }
            let rc = engine::extend_reserve(parent.as_ref(), &envelope, &siblings, &mut rec)?;
            let c = engine::reserve_carry_of(&rc)?;
            if (c.generation, c.root, c.step) != (n, child.root(), *child.predecessor()) {
                return Err(format!("RC_{n} is not the reserve state Core read at generation {n}").into());
            }
            let next = history::next(&siblings, &c.entry())?;
            let bundle = transport::encode_reserve_bundle(&transport::ReserveBundle { carry: rc.clone(), siblings: next.clone() })?;
            let published = job
                .runtime
                .block_on(transport::publish_reserve(set, &set_id, n, &bundle))
                .map_err(|e| format!("publishing RC_{n}: {e}"))?;
            log::info!(
                "[econ-proof] reserve published generation={n} bytes={} members_took_object={} members_took_index={}",
                bundle.len(),
                published.took_object,
                published.took_index
            );
            if published.took_object == 0 || published.took_index == 0 {
                return Err(format!("no member took RC_{n} or its index entry").into());
            }
            parent = Some(rc);
            siblings = next;
            step = c.step;
            if n == g {
                release_g = envelope;
            }
        }
        let reserve = parent.ok_or("no reserve carry at the claim's generation")?;
        // This device's own parent carry: none at the register's first position.
        let own_parent = parent_carry(job)?;
        let witness = history_for(job)?;
        let raw = raw_step(job, own);
        let carry = engine::prove_faucet(&raw, &release_g, &reserve, own_parent.as_ref(), &witness, &mut rec)?;
        // Nothing of the position is kept before it is admitted, as it was proven.
        wait_admitted(job, own)?;
        let s = own_check(&carry, &native_own(job, own), "faucet", &mut row)?;
        row.carry_bytes = keep(job, "faucet", &carry, &witness, &s)?;
        let record = bind::encode_carry(&carry)?;
        row.reason = publish_kept(job, own_records(job, record)?);
        Ok(())
    })();
    row.stages = rec.stages;
    settle(row, outcome)
}

/// Core's reading of a reserve successor cell, as the reserve head check takes it: a release's child root and its
/// address (the child's predecessor step).
fn reserve_cell(read: &SuccessorRead) -> ReserveCell {
    match read {
        SuccessorRead::Final { child, .. } => ReserveCell::Final { child_root: child.root(), release_addr: *child.predecessor() },
        SuccessorRead::LeaderHeld { child, .. } => {
            ReserveCell::LeaderHeld { child_root: child.root(), release_addr: *child.predecessor() }
        }
        SuccessorRead::Open => ReserveCell::Open,
        SuccessorRead::Unavailable(_) => ReserveCell::Unavailable,
    }
}

fn read_cell(job: &Job, set: &crate::sdk::storage_set::StorageSet, state: &NativeReserveState) -> ReserveCell {
    match job.runtime.block_on(crate::sdk::native_reserve::read_successor(set, state)) {
        Ok(read) => reserve_cell(&read),
        Err(e) => {
            log::info!("[econ-proof] reserve cell of generation {} unread: {e}", state.generation());
            ReserveCell::Unavailable
        }
    }
}

/// The release Core reads final at `state`'s successor cell, and the state it installs; read again while the cell is
/// held at the leader or unavailable, at most [`RESERVE_READ_ATTEMPTS`] times.
fn final_successor(
    job: &Job,
    set: &crate::sdk::storage_set::StorageSet,
    state: &NativeReserveState,
    generation: u64,
) -> Result<(VerifiedRelease, NativeReserveState), String> {
    let mut last = String::new();
    for attempt in 1..=RESERVE_READ_ATTEMPTS {
        if !current(job) {
            return Err("the SDK points at another fleet".into());
        }
        match job.runtime.block_on(crate::sdk::native_reserve::read_successor(set, state)) {
            Ok(SuccessorRead::Final { release, child }) => return Ok((*release, child)),
            Ok(SuccessorRead::Open) => return Err(format!("R_{generation}'s successor cell is open: no release succeeds it")),
            Ok(SuccessorRead::LeaderHeld { .. }) => last = "held at the leader, not final yet".into(),
            Ok(SuccessorRead::Unavailable(missing)) => last = format!("unavailable ({missing:?})"),
            Err(e) => last = format!("unread ({e})"),
        }
        if attempt < RESERVE_READ_ATTEMPTS {
            std::thread::sleep(FETCH_SPACING);
        }
    }
    Err(format!("R_{generation}'s successor cell after {RESERVE_READ_ATTEMPTS} reads: {last}"))
}

/// The newest reserve carry published at a generation from `top` down (at most [`RESERVE_CATCH_UP_AT_MOST`] of them)
/// that Core's reads authenticate as DSM's: the parent's successor cell final with the carry's release, the head's
/// final with a later one (the claim's own release or one to catch up through). With the siblings of its next leaf.
/// None when nothing is published there and the search reached generation 1: the lineage starts at R_0.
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
        let found = match job.runtime.block_on(transport::reserve_candidates(set, set_id, generation)) {
            Ok(found) => found,
            Err(e) => {
                reasons.push(format!("generation {generation}: reading the locator: {e}"));
                continue;
            }
        };
        row.candidates_read += found.read as u64;
        reasons.extend(found.passed_over.into_iter().map(|why| format!("generation {generation}: {why}")));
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
        if reasons.is_empty() { String::new() } else { format!(": {}", reasons.join("; ")) }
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
    let parent = r0.at_generation(cells.parent.0, cells.parent.1).map_err(|e| format!("R_{}: {e}", cells.parent.0))?;
    let head = r0.at_generation(cells.head.0, cells.head.1).map_err(|e| format!("R_{}: {e}", cells.head.0))?;
    let mut last = String::new();
    for attempt in 1..=RESERVE_READ_ATTEMPTS {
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
        if attempt < RESERVE_READ_ATTEMPTS {
            std::thread::sleep(FETCH_SPACING);
        }
    }
    Err(format!("its cells after {RESERVE_READ_ATTEMPTS} reads: {last}"))
}

/// This device's carry checked against its native post-state (the proof verified, then bound), with the check's
/// bounds marked in the log for its time.
fn own_check(
    carry: &Node,
    native: &NativeOwn,
    role: &str,
    row: &mut MetricsRow,
) -> Result<econ_aggregation::EconomicStatement, String> {
    log::info!("[econ-proof] check-start {role} position={} own-carry", native.position);
    let checked = bind::check_own_carry(carry, native);
    log::info!("[econ-proof] check-end {role} position={} own-carry", native.position);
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
    Outcome::Row(row)
}

/// The payer's root and accepted claim at `position`, as Core kept them when it validated the debit.
fn kept_payer_state(genesis: &D32, device: &D32, position: u64) -> Result<(D32, D32), String> {
    let kept = crate::storage::client_db::economic_lineage::kept_state_at(genesis, device, position)
        .map_err(|e| format!("the state kept of the payer: {e}"))?
        .ok_or(format!("Core kept no state of the payer at {position}"))?;
    meter::peer_read(position, position, "econ_proof::job::kept_payer_state");
    Ok(kept)
}

/// The first record under a locator that binds (`bind`), with its size, read up to `FETCH_ATTEMPTS` times (`read`).
/// Missing, late or unbound, the job fails with every candidate's reason.
fn fetch_bound<T, R>(
    job: &Job,
    row: &mut MetricsRow,
    read: impl Fn() -> Result<transport::Found<T>, dsm::types::error::DsmError>,
    mut bind: impl FnMut(&T, &mut MetricsRow) -> Result<R, String>,
) -> Result<(R, usize), String> {
    let mut reasons: Vec<String> = Vec::new();
    for attempt in 1..=FETCH_ATTEMPTS {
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
        if attempt < FETCH_ATTEMPTS {
            std::thread::sleep(FETCH_SPACING);
        }
    }
    reasons.dedup();
    Err(if reasons.is_empty() {
        format!("the payer's record is missing: nothing under its locator after {FETCH_ATTEMPTS} reads")
    } else {
        format!("no bound payer record after {FETCH_ATTEMPTS} reads: {}", reasons.join("; "))
    })
}
