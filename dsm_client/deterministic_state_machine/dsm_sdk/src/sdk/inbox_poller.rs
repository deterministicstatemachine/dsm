// SPDX-License-Identifier: MIT OR Apache-2.0
//! # Inbox Poller — Rust-Driven Inbox Sync
//!
//! Background tokio task that periodically runs `storage.sync` and pushes
//! `inbox.updated` events to the WebView via the canonical reverse-spine
//! (Invariant #7: `Rust → JNI → Kotlin → MessagePort → WebView`).
//!
//! Replaces the frontend `setTimeout` polling loop that violated Invariant #7
//! by making the frontend the authority over inbox discovery timing.
//!
//! While the inbox waiter's waits cover the fleet
//! ([`crate::sdk::inbox_waiter::covers_fleet`]) the poller keeps no timer of
//! its own: a sync runs when a wait answers, when the app comes on screen, or
//! when this device sends; an open wallet with nothing to do asks the nodes
//! only to hold its waits. The poller times its syncs only for what no
//! arrival drives (settlement this device owes) and while the waits do not
//! cover the fleet (a member down, a fleet that does not hold waits).

use prost::Message;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

use dsm::types::proto as generated;

/// Poll interval while the waits do not cover the fleet and nothing else
/// hurries the poller; and the retry of settlement work still owed once
/// [`SETTLEMENT_PATIENCE_CYCLES`] have passed.
const DEFAULT_POLL_INTERVAL_MS: u64 = 60_000;

/// Eager poll interval used temporarily after items are found,
/// so follow-up messages (e.g. ACKs or rapid exchanges) are picked up faster.
const EAGER_POLL_INTERVAL_MS: u64 = 8_000;

/// Poll interval while settlement work is outstanding (see
/// [`has_pending_settlement_work`]): a sender awaiting the acceptance, a
/// recipient owing its reply or awaiting the sender's certificate, a
/// certificate not yet at quorum.
///
/// A transfer settles in three syncs — the recipient takes it and replies,
/// the sender finalizes and posts its certificate, the recipient takes the
/// certificate — and each side waits this long at most for the other's step.
/// At 5 s a two-phone round trip took up to half a minute after the money had
/// already moved, with both phones open.
const PENDING_GATE_POLL_INTERVAL_MS: u64 = 2_000;

/// Poll interval while the app is on screen and nothing is settling: an
/// incoming transfer shows within this, instead of within the idle minute.
const FOREGROUND_POLL_INTERVAL_MS: u64 = 5_000;

/// Number of consecutive eager-interval polls before reverting to default.
const EAGER_POLL_CYCLES: u32 = 5;

/// Cycles in a row that settlement work may hold the poller at the settlement
/// cadence while none of them takes anything (SA-138). Much of that work waits
/// on the counterparty alone — the carry a payer publishes for its payment — and
/// a counterparty that withholds it would otherwise hold the device at the
/// settlement cadence for good. An honest one answers well within this; past
/// it, the poller keeps its ordinary cadence, an arrival still wakes a sync,
/// and a cycle that takes anything restores the settlement cadence.
const SETTLEMENT_PATIENCE_CYCLES: u32 = 30;

/// Poll interval while settlement work is outstanding and the inbox waiter's
/// waits cover the fleet ([`crate::sdk::inbox_waiter::covers_fleet`]): a
/// reply or a certificate wakes a sync the moment it lands, and this poll
/// only retries what an arrival does not drive — a release object not yet
/// fetchable, a delivery that failed.
const COVERED_SETTLEMENT_POLL_INTERVAL_MS: u64 = 5_000;

/// Poller cycles completed in this process, and the signal each one gives.
static CYCLES_COMPLETED: AtomicU64 = AtomicU64::new(0);
/// Poller cycles in this process whose sync processed something.
static CYCLES_THAT_TOOK: AtomicU64 = AtomicU64::new(0);
static CYCLE_DONE: once_cell::sync::Lazy<Notify> = once_cell::sync::Lazy::new(Notify::new);

/// Global poller state.
static POLLER_RUNNING: AtomicBool = AtomicBool::new(false);
static POLLER_STOP: AtomicBool = AtomicBool::new(false);

/// Whether the background poller is running: the device's own syncs then
/// come round on their own.
#[cfg(test)]
pub(crate) fn poller_running() -> bool {
    POLLER_RUNNING.load(Ordering::SeqCst)
}

/// Shared notify for immediate wake-up (app foreground, bilateral commit, a
/// wait answered, the waits no longer covering the fleet).
static POLLER_WAKE: once_cell::sync::Lazy<Arc<Notify>> =
    once_cell::sync::Lazy::new(|| Arc::new(Notify::new()));

/// Holds the two-device test harness has on the background poller (see
/// [`hold_off_for_two_device_harness`]).
#[cfg(test)]
static POLLER_HOLDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A start the harness's hold deferred, or a poller the hold stopped: the
/// poller starts again when the last hold is released.
#[cfg(test)]
static POLLER_START_DEFERRED: AtomicBool = AtomicBool::new(false);

/// Signalled after every poller cycle, for tests that wait on one.
#[cfg(test)]
pub(crate) static POLLER_CYCLE_DONE: once_cell::sync::Lazy<Notify> =
    once_cell::sync::Lazy::new(Notify::new);

/// The two-device test harness stands in for two devices' processes in one
/// and drives each device's `storage.sync` itself. A background poller in that
/// process syncs whichever device the harness has entered, at times of its
/// own: a second actor the harness's serialization excludes, and one that
/// races every assertion about a state a sync moves on from. The harness
/// holds it off for a pair's life: a running poller is stopped and waited out
/// before the pair is set up, a start while the hold stands is deferred, and
/// the poller starts again once the hold is dropped — on teardown, a failing
/// test's included. A hold that starts no poller as it drops puts the stop
/// back as it found it, so the next test does not find the poller stopping.
#[cfg(test)]
#[must_use]
pub(crate) struct PollerHold {
    stopping_before: bool,
}

#[cfg(test)]
pub(crate) async fn hold_off_for_two_device_harness() -> PollerHold {
    POLLER_HOLDS.fetch_add(1, Ordering::SeqCst);
    if POLLER_RUNNING.load(Ordering::SeqCst) {
        POLLER_START_DEFERRED.store(true, Ordering::SeqCst);
    }
    let stopping_before = POLLER_STOP.load(Ordering::SeqCst);
    stop_poller();
    while POLLER_RUNNING.load(Ordering::SeqCst) {
        POLLER_WAKE.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    PollerHold { stopping_before }
}

/// Whether the two-device harness holds the background tasks off: the
/// connect listener defers to the same hold as the poller.
#[cfg(test)]
pub(crate) fn background_held() -> bool {
    POLLER_HOLDS.load(Ordering::SeqCst) > 0
}

#[cfg(test)]
impl Drop for PollerHold {
    fn drop(&mut self) {
        if POLLER_HOLDS.fetch_sub(1, Ordering::SeqCst) == 1
            && POLLER_START_DEFERRED.swap(false, Ordering::SeqCst)
        {
            start_poller();
        } else {
            // No poller runs under a hold: a start is deferred.
            put_back_the_stop(self.stopping_before);
        }
    }
}

/// Puts the poller's stop back as a test found it before it stopped the
/// poller, once no poller runs. Tests stop the poller and leave it so, and the
/// waiter reads a stopping poller as its own stop: a test of the waiter would
/// otherwise see whichever test took the serial lock before it.
#[cfg(test)]
pub(crate) fn put_back_the_stop(stopping_before: bool) {
    POLLER_STOP.store(stopping_before, Ordering::SeqCst);
}

/// Whether a start is deferred until the harness's hold is released.
#[cfg(test)]
pub(crate) fn poller_start_deferred() -> bool {
    POLLER_START_DEFERRED.load(Ordering::SeqCst)
}

/// Stop the poller and wait until its task has ended, so a test that started
/// one leaves nothing syncing behind it. A task in its initial delay ends
/// when the delay does, one in a sync cycle when the cycle does. `Err` when
/// it still runs two minutes after the stop.
#[cfg(test)]
pub(crate) fn stop_poller_and_wait() -> Result<(), String> {
    stop_poller();
    for _ in 0..12_000 {
        if !POLLER_RUNNING.load(Ordering::SeqCst) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Err("the poller was told to stop and still runs two minutes later".into())
}

/// Held by the poller task for as long as it runs, and clears the running
/// flag when it ends, however it ends. A sync cycle that panics unwinds
/// through it, so a later start is not refused as "already running" by a
/// poller that no longer runs.
struct RunningFlag;

impl Drop for RunningFlag {
    fn drop(&mut self) {
        POLLER_RUNNING.store(false, Ordering::SeqCst);
        #[cfg(test)]
        POLLER_TASKS_ENDED.fetch_add(1, Ordering::SeqCst);
    }
}

/// How many poller tasks have ended, however they ended: a test waits a task
/// out by it where another has cleared the running flag first.
#[cfg(test)]
static POLLER_TASKS_ENDED: AtomicU64 = AtomicU64::new(0);

/// Start the inbox poller background task on the SDK runtime.
///
/// Idempotent: if already running, returns immediately.
pub fn start_poller() {
    #[cfg(test)]
    if POLLER_HOLDS.load(Ordering::SeqCst) > 0 {
        POLLER_START_DEFERRED.store(true, Ordering::SeqCst);
        return;
    }
    if POLLER_RUNNING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        log::info!("[inbox_poller] Already running, ignoring start_poller()");
        return;
    }
    POLLER_STOP.store(false, Ordering::SeqCst);

    let wake = POLLER_WAKE.clone();

    crate::runtime::get_runtime().spawn(async move {
        let _running = RunningFlag;
        log::info!("[inbox_poller] Background poller started");
        // A new process draws the icon count it holds before anything lands.
        crate::sdk::money_waiting::publish();

        // Initial delay before first poll (let bootstrap settle).
        tokio::time::sleep(std::time::Duration::from_millis(5_000)).await;

        let mut cadence = Cadence::new();

        // The wallet reads its contacts' token lists each time it opens
        // (owner, 2026-11-21): when its poller starts, and each time the app
        // comes back to the screen.
        crate::sdk::contact_tokens::wallet_opened();
        let mut shown = crate::sdk::session_manager::app_in_foreground();

        loop {
            if POLLER_STOP.load(Ordering::SeqCst) {
                break;
            }
            let showing = crate::sdk::session_manager::app_in_foreground();
            if showing && !shown {
                crate::sdk::contact_tokens::wallet_opened();
            }
            shown = showing;

            let (processed, pulled, more_pending) = run_inbox_sync_cycle_counted("poll").await;
            if processed > 0 {
                CYCLES_THAT_TOOK.fetch_add(1, Ordering::SeqCst);
            }
            CYCLES_COMPLETED.fetch_add(1, Ordering::SeqCst);
            CYCLE_DONE.notify_waiters();
            #[cfg(test)]
            POLLER_CYCLE_DONE.notify_waiters();
            // Settlement-urgent covers BOTH directions: the sender awaiting an
            // acceptance receipt AND the recipient still holding an undelivered
            // countersigned reply. Polling the reply side at the idle interval
            // would leave the sender's gate held for a minute after the money
            // was already applied.
            // Settlement state that cannot be read is not "nothing owed": the
            // poller keeps the settlement cadence and says why, every cycle.
            let pending_gate_active = match has_pending_settlement_work() {
                Ok(pending) => pending,
                Err(e) => {
                    log::error!("[inbox_poller] settlement state unreadable: {e}");
                    true
                }
            };

            let activity = cadence.after_cycle(
                Cycle {
                    processed,
                    pulled,
                    routes_pending: more_pending,
                },
                pending_gate_active,
                crate::sdk::session_manager::app_in_foreground(),
            );
            let waits = if crate::sdk::inbox_waiter::covers_fleet() {
                Waits::CoverFleet
            } else {
                Waits::DoNotCover
            };

            // Wait for the poll interval, if there is one, or a wake-up. A
            // wake the waiter gives as the waits stop covering the fleet is
            // kept by the notify if it comes before this wait begins.
            match poll_interval_ms(activity, waits, cadence.owed()) {
                Some(interval_ms) => tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_millis(interval_ms)) => {},
                    _ = wake.notified() => {
                        log::info!("[inbox_poller] Woken up early");
                    },
                },
                None => {
                    wake.notified().await;
                    log::info!("[inbox_poller] Woken up");
                }
            }
        }

        log::info!("[inbox_poller] Background poller stopped");
    });
    crate::sdk::inbox_waiter::start();
}

/// What the device is doing, as the poller's cadence reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Activity {
    /// Settlement work is outstanding ([`has_pending_settlement_work`]).
    Settling,
    /// The app is on screen and nothing is settling.
    OnScreen,
    /// A recent cycle took something: follow-ups come soon.
    Eager,
    /// None of these.
    Idle,
}

/// One completed cycle, as the cadence reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cycle {
    pub(crate) processed: u32,
    pub(crate) pulled: u32,
    pub(crate) routes_pending: usize,
}

/// What the poller's cadence remembers from one cycle to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cadence {
    /// Eager cycles left after one that took something.
    eager_remaining: u32,
    /// Cycles in a row in which settlement work was outstanding and the
    /// cycle took nothing.
    settling_unanswered: u32,
    /// Whether settlement work was still outstanding after the last cycle,
    /// past [`SETTLEMENT_PATIENCE_CYCLES`].
    owed: Owed,
}

/// Settlement work this device still owes once the settlement cadence has
/// given up hurrying it ([`SETTLEMENT_PATIENCE_CYCLES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owed {
    /// None, or the settlement cadence still drives it.
    Nothing,
    /// Some: a release, a certificate or a delivery that no arrival may
    /// drive. It is retried at [`DEFAULT_POLL_INTERVAL_MS`] at the longest.
    PastPatience,
}

impl Cadence {
    pub(crate) fn new() -> Self {
        Self {
            eager_remaining: 0,
            settling_unanswered: 0,
            owed: Owed::Nothing,
        }
    }

    /// Settlement work still owed past the settlement cadence's patience.
    pub(crate) fn owed(&self) -> Owed {
        self.owed
    }

    /// What the device is doing after `cycle`, with settlement work
    /// outstanding or not (`settling`) and the app on screen or not.
    /// Settlement holds the settlement cadence for at most
    /// [`SETTLEMENT_PATIENCE_CYCLES`] cycles in a row that take nothing.
    pub(crate) fn after_cycle(
        &mut self,
        cycle: Cycle,
        settling: bool,
        on_screen: bool,
    ) -> Activity {
        if enters_eager_mode(cycle.processed, cycle.pulled, cycle.routes_pending) {
            self.eager_remaining = EAGER_POLL_CYCLES;
            log::info!(
                "[inbox_poller] Entering eager mode ({} cycles at {}ms)",
                EAGER_POLL_CYCLES,
                EAGER_POLL_INTERVAL_MS
            );
        } else {
            self.eager_remaining = self.eager_remaining.saturating_sub(1);
        }
        self.settling_unanswered = if settling && cycle.processed == 0 {
            self.settling_unanswered.saturating_add(1)
        } else {
            0
        };
        if self.settling_unanswered == SETTLEMENT_PATIENCE_CYCLES + 1 {
            log::warn!(
                "[inbox_poller] settlement work has waited {SETTLEMENT_PATIENCE_CYCLES} cycles \
                 with nothing taken; polling at the ordinary cadence until something arrives"
            );
        }
        self.owed = if settling && self.settling_unanswered > SETTLEMENT_PATIENCE_CYCLES {
            Owed::PastPatience
        } else {
            Owed::Nothing
        };
        if settling && self.settling_unanswered <= SETTLEMENT_PATIENCE_CYCLES {
            Activity::Settling
        } else if on_screen {
            Activity::OnScreen
        } else if self.eager_remaining > 0 {
            Activity::Eager
        } else {
            Activity::Idle
        }
    }
}

/// Whether the inbox waiter's waits cover the fleet
/// ([`crate::sdk::inbox_waiter::covers_fleet`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waits {
    CoverFleet,
    DoNotCover,
}

/// The time to the next poll, or `None` when only a wake starts the next
/// sync.
///
/// While the waits cover the fleet every arrival wakes a sync at once: a
/// transfer, a reply, a certificate, and a backlog a capped read left (its
/// wait's mark is behind it, so the member answers at once). The poller then
/// times only what no arrival drives: settlement in flight, at the covered
/// settlement cadence, and settlement still owed past its patience, at the
/// idle minute. Without the waits it polls: the settlement cadence while a
/// transfer is settling, the on-screen cadence while the app is shown, the
/// eager one after an exchange, else the idle minute.
pub(crate) fn poll_interval_ms(activity: Activity, waits: Waits, owed: Owed) -> Option<u64> {
    let timed = match (activity, waits) {
        (Activity::Settling, Waits::CoverFleet) => Some(COVERED_SETTLEMENT_POLL_INTERVAL_MS),
        (Activity::Settling, Waits::DoNotCover) => Some(PENDING_GATE_POLL_INTERVAL_MS),
        (Activity::OnScreen, Waits::DoNotCover) => Some(FOREGROUND_POLL_INTERVAL_MS),
        (Activity::Eager, Waits::DoNotCover) => Some(EAGER_POLL_INTERVAL_MS),
        (Activity::Idle, Waits::DoNotCover) => Some(DEFAULT_POLL_INTERVAL_MS),
        (Activity::OnScreen | Activity::Eager | Activity::Idle, Waits::CoverFleet) => None,
    };
    match owed {
        Owed::Nothing => timed,
        Owed::PastPatience => Some(timed.map_or(DEFAULT_POLL_INTERVAL_MS, |ms| {
            ms.min(DEFAULT_POLL_INTERVAL_MS)
        })),
    }
}

/// Wake the poller for a sync now, without starting one that is not running.
/// The waiter gives it when its waits stop covering the fleet: an arrival
/// that landed meanwhile is read, and the poller goes back to timing its
/// syncs.
pub(crate) fn wake() {
    POLLER_WAKE.notify_one();
}

/// Poller cycles completed in this process.
pub(crate) fn cycles_completed() -> u64 {
    CYCLES_COMPLETED.load(Ordering::SeqCst)
}

/// Poller cycles in this process whose sync processed something.
pub(crate) fn cycles_that_took() -> u64 {
    CYCLES_THAT_TOOK.load(Ordering::SeqCst)
}

/// Resolves when the next poller cycle completes.
pub(crate) fn cycle_done() -> tokio::sync::futures::Notified<'static> {
    CYCLE_DONE.notified()
}

/// Wait until a poller cycle after the `before`-th has completed, or `limit`
/// passes. An arrival the inbox waiter sees starts a cycle at once, so this
/// ends as soon as the sync that took it does.
pub(crate) async fn cycle_after(before: u64, limit: std::time::Duration) {
    let limit_passed = tokio::time::sleep(limit);
    tokio::pin!(limit_passed);
    loop {
        let done = cycle_done();
        tokio::pin!(done);
        done.as_mut().enable();
        if cycles_completed() > before {
            return;
        }
        tokio::select! {
            () = &mut done => {}
            () = &mut limit_passed => return,
        }
    }
}

/// Whether the poller has been told to stop.
pub(crate) fn poller_stopping() -> bool {
    POLLER_STOP.load(Ordering::SeqCst)
}

/// True while this device owes the network a settlement step that only polling
/// can complete:
///   * a SENDER-side pending online gate awaiting the recipient's acceptance
///     receipt (finalize-on-receipt), or
///   * a RECIPIENT-side countersigned reply that has not yet been delivered
///     back to the sender (reply window).
///
/// Money in flight must not depend on the user keeping the app on screen. A
/// transfer whose settlement stalls because the phone went in a pocket is
/// indistinguishable, to both parties, from one that failed.
///
/// `Err` when any of it cannot be read. That is not "nothing owed": a reader
/// that could not look has not seen an empty queue (storage spec §4), and the
/// counterparty's liveness rests on this device continuing to deliver.
pub fn has_pending_settlement_work() -> anyhow::Result<bool> {
    if !crate::storage::client_db::get_all_pending_online_outbox()?.is_empty() {
        return Ok(true);
    }
    // A relationship owing a cert-head resync is settlement work: the poller must
    // stay alive to drive it, otherwise a device with no other traffic can never
    // recover its ability to send.
    if crate::storage::client_db::has_outstanding_cert_resync()? {
        return Ok(true);
    }
    // A received transfer staged and held (its payer's carry not yet
    // published, say) is retried by the next sync. The waiter's waits name
    // that carry's index and sync when it is published; what else a held
    // transfer can lack arrives nowhere, so the poller keeps the settlement
    // cadence while one is in flight.
    let held = !crate::storage::client_db::recipient_staging::pairs_in_flight()?.is_empty();
    Ok(held
        || !crate::storage::client_db::pending_outbound_replies(
            crate::storage::client_db::RepliesOf::RelationshipSteps,
        )?
        .is_empty())
}

/// What the poller does when the app leaves the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backgrounded {
    /// Settlement work is outstanding ([`has_pending_settlement_work`]): the
    /// poller keeps going so the transfer completes.
    Settling,
    /// This device has contacts, and any of them can send to it at any time:
    /// the poller and its waits keep going, so what they send lands without
    /// the recipient opening the app. Nothing tells a device a transfer is
    /// coming; listening is the only way it arrives on its own.
    Listening,
    /// An application is connected (DSM Connect): its requests arrive at any
    /// time, and only a wallet that is still running fetches and answers them.
    /// The host keeps the process alive, so the connect listener keeps going.
    Serving,
    /// This device has contacts, and its doorbells stand on enough members
    /// that every delivery rings its phone
    /// ([`crate::sdk::inbox_doorbell::covers_fleet`]): the nodes push it when
    /// something lands, so it holds no connection open. The poller keeps
    /// running with no timer and its waiter holds no wait; the host may let
    /// its foreground service go, and a push wakes the app.
    Ringing,
    /// Nothing owed and nobody to hear from: the poller was stopped.
    Stopped,
}

/// Lifecycle-driven stop (app backgrounded): the poller stops only when
/// nothing is settling and no contact can send to this device. `Err` when
/// either cannot be read — the poller is not stopped then, because only a
/// readable "nothing owed, nobody to hear from" may stop it. Use
/// [`stop_poller`] for an unconditional shutdown.
pub fn stop_poller_for_lifecycle() -> anyhow::Result<Backgrounded> {
    if has_pending_settlement_work()? {
        log::info!(
            "[inbox_poller] lifecycle stop DECLINED — settlement work outstanding; \
             continuing to poll in the background so the transfer can complete"
        );
        return Ok(Backgrounded::Settling);
    }
    if crate::sdk::connect::wallet::any_connected().map_err(|e| anyhow::anyhow!(e))? {
        log::info!(
            "[inbox_poller] lifecycle stop DECLINED — an application is connected; \
             its requests keep being answered in the background"
        );
        return Ok(Backgrounded::Serving);
    }
    let contacts = crate::storage::client_db::count_contacts()?;
    if contacts > 0 {
        // Off screen now: the waiter plans again, putting the doorbells up at
        // every member, and holds no wait while they cover the fleet.
        crate::sdk::inbox_doorbell::ask_refresh();
        crate::sdk::inbox_waiter::replan();
        if crate::sdk::inbox_doorbell::covers_fleet() {
            log::info!(
                "[inbox_poller] lifecycle stop DECLINED — {contacts} contact(s) can send to \
                 this device, and the nodes ring its phone when they do: no connection held \
                 in the background"
            );
            return Ok(Backgrounded::Ringing);
        }
        log::info!(
            "[inbox_poller] lifecycle stop DECLINED — {contacts} contact(s) can send to this \
             device, and no push covers the fleet: listening in the background"
        );
        return Ok(Backgrounded::Listening);
    }
    stop_poller();
    Ok(Backgrounded::Stopped)
}

/// Stop the inbox poller unconditionally. The task will exit on its next
/// iteration.
pub fn stop_poller() {
    POLLER_STOP.store(true, Ordering::SeqCst);
    POLLER_WAKE.notify_one();
    crate::sdk::inbox_waiter::wake_to_stop();
}

/// Wake the poller immediately (e.g. app foreground, bilateral commit).
pub fn resume_poller() {
    if POLLER_RUNNING.load(Ordering::SeqCst) {
        POLLER_WAKE.notify_one();
        crate::sdk::inbox_waiter::start();
    } else {
        // If poller isn't running, start it.
        start_poller();
    }
}

/// Whether a cycle sends the poller into eager mode. It processed something,
/// so follow-up messages (ACKs, rapid exchanges) are found faster; or a route
/// holds more than the sync took and the sync took entries, so a backlog
/// drains soon (pre-audit item 11). A route still pending when nothing was
/// taken (a read that went over copies already passed over, behind one that
/// waits) is left to the normal cadence: junk cannot hold the poller at the
/// eager rate.
pub(crate) fn enters_eager_mode(processed: u32, pulled: u32, routes_pending: usize) -> bool {
    processed > 0 || (routes_pending > 0 && pulled > 0)
}

/// The `storage.sync` request every poll makes: pull the inbox, push what is
/// owed, at most 50 entries from each route.
pub(crate) fn poll_sync_request() -> generated::StorageSyncRequest {
    generated::StorageSyncRequest {
        pull_inbox: true,
        push_pending: true,
        limit: 50,
    }
}

/// Run one sync cycle: call `storage.sync` through the app router,
/// then push `inbox.updated` to the WebView if items were processed.
/// Returns the processed and pulled counts and how many routes are
/// `more_pending`, for adaptive polling.
async fn run_inbox_sync_cycle_counted(source: &str) -> (u32, u32, usize) {
    let router = match crate::bridge::app_router() {
        Some(r) => r,
        None => {
            log::debug!("[inbox_poller] AppRouter not installed yet, skipping cycle");
            return (0, 0, 0);
        }
    };

    let sync_req = poll_sync_request();
    let arg_pack = generated::ArgPack {
        codec: generated::Codec::Proto as i32,
        body: sync_req.encode_to_vec(),
        schema_hash: None,
    };
    let sync = crate::bridge::AppInvoke {
        method: "storage.sync".to_string(),
        args: arg_pack.encode_to_vec(),
    };

    let result = router.invoke(sync).await;

    if !result.success {
        let msg = result.error_message.as_deref().unwrap_or("unknown");
        log::warn!("[inbox_poller] storage.sync failed: {msg}");
        return (0, 0, 0);
    }

    // Decode the Envelope response to get StorageSyncResponse.
    let (processed, pulled, more_pending) = match decode_sync_response(&result.data) {
        Ok(counts) => counts,
        Err(e) => {
            log::error!("[inbox_poller] storage.sync answer is not readable: {e}");
            return (0, 0, 0);
        }
    };

    log::info!(
        "[inbox_poller] sync cycle complete: pulled={pulled}, processed={processed}, \
         more_pending={}, source={source}",
        more_pending.len()
    );

    let routes_pending = more_pending.len();
    // Push `inbox.updated` event to WebView via the canonical reverse-spine.
    push_inbox_event_to_webview(pulled, processed, more_pending);

    (processed, pulled, routes_pending)
}

/// Push inbox.updated, and a wallet refresh when something was processed, to
/// the page through the host.
fn push_inbox_event_to_webview(pulled: u32, processed: u32, more_pending: Vec<String>) {
    let event_payload = generated::StorageSyncResponse {
        success: true,
        pulled,
        processed,
        pushed: 0,
        errors: vec![],
        more_pending,
    };
    crate::host::post_event("inbox.updated", &event_payload.encode_to_vec());
    if processed > 0 {
        crate::host::post_event("dsm-wallet-refresh", &[]);
    }
}

/// The `(processed, pulled)` counts of `storage.sync`'s answer. The router
/// answers its own caller with a local answer (`pack_envelope_ok`: `[0x03]`
/// framing, no sender headers, no message id), so it is read as one.
fn decode_sync_response(data: &[u8]) -> Result<(u32, u32, Vec<String>), String> {
    let envelope = crate::handlers::response_helpers::decode_local_envelope(data)?;
    match envelope.payload {
        Some(generated::envelope::Payload::StorageSyncResponse(resp)) => {
            if !resp.errors.is_empty() {
                log::warn!(
                    "[inbox_poller] storage.sync reported {} error(s): {:?}",
                    resp.errors.len(),
                    resp.errors
                );
            }
            Ok((resp.processed, resp.pulled, resp.more_pending))
        }
        _ => Err("storage.sync answered with a payload that is not a StorageSyncResponse".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rename one settlement table out of reach for the guard's lifetime, so
    /// every query over it fails as a production read would.
    struct Unreadable(&'static str);
    impl Unreadable {
        fn table(name: &'static str) -> Self {
            crate::storage::client_db::get_connection()
                .expect("the store")
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .execute_batch(&format!("ALTER TABLE {name} RENAME TO {name}_unreadable"))
                .expect("hide the table");
            Self(name)
        }
    }
    impl Drop for Unreadable {
        fn drop(&mut self) {
            let name = self.0;
            let restored = crate::storage::client_db::get_connection().and_then(|conn| {
                conn.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .execute_batch(&format!("ALTER TABLE {name}_unreadable RENAME TO {name}"))
                    .map_err(anyhow::Error::from)
            });
            if let Err(e) = restored {
                eprintln!("{name} was not restored; later tests will fail on it: {e}");
            }
        }
    }

    /// Storage spec §4: settlement state that cannot be read is not "nothing
    /// owed". With either settlement table unreadable, the check is an error
    /// and the lifecycle stop declines — the stop flag stays down. With the
    /// store readable and empty, the same stop goes through.
    #[test]
    #[serial_test::serial]
    fn a_lifecycle_stop_is_declined_while_settlement_state_is_unreadable() {
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        POLLER_STOP.store(false, Ordering::SeqCst);
        assert!(!has_pending_settlement_work().expect("a readable, empty store"));
        for table in ["pending_online_outbox", "recipient_outbound_reply"] {
            let _hidden = Unreadable::table(table);
            assert!(has_pending_settlement_work().is_err(), "{table}");
            assert!(stop_poller_for_lifecycle().is_err(), "{table}");
            assert!(
                !POLLER_STOP.load(Ordering::SeqCst),
                "{table}: the poller was stopped"
            );
        }
        assert_eq!(
            stop_poller_for_lifecycle().expect("readable again"),
            Backgrounded::Stopped
        );
        assert!(POLLER_STOP.load(Ordering::SeqCst));
        POLLER_STOP.store(false, Ordering::SeqCst);
    }

    /// A connected application asks at any time, and only a running wallet
    /// answers: with one connected and no contact, the lifecycle stop declines
    /// and the host keeps the process alive; once it is disconnected, the stop
    /// goes through.
    #[test]
    #[serial_test::serial]
    fn a_wallet_serving_a_connected_application_keeps_running_in_the_background() {
        use crate::storage::client_db::connect::{
            disconnect, insert_session, SessionStatus, WalletSession,
        };
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        let stopping_before = POLLER_STOP.load(Ordering::SeqCst);
        let session = WalletSession {
            session_id: [0x51; 32],
            app_device_id: [0x52; 32],
            app_genesis: [0x53; 32],
            app_ak: vec![0x54; 32],
            display_name: "a game".into(),
            endpoint: "https://127.0.0.1:8443".into(),
            cert_pin: [0x55; 32],
            offer_digest: [0x56; 32],
            accept_body: Vec::new(),
            last_seq: 0,
            connected: SessionStatus::Connected,
            read_secret: crate::storage::client_db::connect::ReadSecret([0x57; 32]),
        };
        insert_session(&session).expect("a session stored");
        assert_eq!(
            stop_poller_for_lifecycle().expect("a readable store"),
            Backgrounded::Serving
        );
        assert_eq!(
            POLLER_STOP.load(Ordering::SeqCst),
            stopping_before,
            "the poller was told to stop"
        );
        disconnect(&session.session_id).expect("disconnected");
        assert_eq!(
            stop_poller_for_lifecycle().expect("a readable store"),
            Backgrounded::Stopped
        );
        assert!(
            POLLER_STOP.load(Ordering::SeqCst),
            "nothing to serve: the poller stops"
        );
        POLLER_STOP.store(stopping_before, Ordering::SeqCst);
    }

    /// Nothing tells a device a transfer is on its way. A device with a
    /// contact keeps listening when the app leaves the screen, so what the
    /// contact sends lands without the recipient opening the app; the stop
    /// flag stays down. Without a contact there is nobody to hear from.
    #[test]
    #[serial_test::serial]
    fn a_device_with_contacts_keeps_listening_in_the_background() {
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        let stopping_before = POLLER_STOP.load(Ordering::SeqCst);
        crate::storage::client_db::store_contact_record_for_tests([0x5E; 32], "listener");
        assert_eq!(
            stop_poller_for_lifecycle().expect("a readable store"),
            Backgrounded::Listening
        );
        assert_eq!(
            POLLER_STOP.load(Ordering::SeqCst),
            stopping_before,
            "the poller was told to stop"
        );
        assert_eq!(
            crate::storage::client_db::count_contacts().expect("count"),
            1
        );
    }

    // ── Constants ──

    #[test]
    fn default_poll_interval_is_60s() {
        assert_eq!(DEFAULT_POLL_INTERVAL_MS, 60_000);
    }

    #[test]
    fn eager_poll_interval_shorter_than_default() {
        assert_eq!(DEFAULT_POLL_INTERVAL_MS - EAGER_POLL_INTERVAL_MS, 52_000);
    }

    #[test]
    fn eager_poll_cycles_nonzero() {
        assert_eq!(EAGER_POLL_CYCLES, 5);
    }

    #[test]
    fn eager_interval_is_8s() {
        assert_eq!(EAGER_POLL_INTERVAL_MS, 8_000);
    }

    #[test]
    fn eager_cycles_is_5() {
        assert_eq!(EAGER_POLL_CYCLES, 5);
    }

    // ── decode_sync_response ──

    /// The answer as the router builds it for its own caller.
    fn router_answer(payload: generated::envelope::Payload) -> Vec<u8> {
        crate::handlers::response_helpers::pack_envelope_ok(payload).data
    }

    fn sync_answer(pulled: u32, processed: u32, errors: Vec<String>) -> Vec<u8> {
        router_answer(generated::envelope::Payload::StorageSyncResponse(
            generated::StorageSyncResponse {
                success: true,
                pulled,
                processed,
                pushed: 0,
                errors,
                more_pending: Vec::new(),
            },
        ))
    }

    /// The poller reads `storage.sync`'s answer in the shape the router sends
    /// it: a local answer, with no headers and no message id. Reading it as an
    /// addressed envelope failed on every cycle, so the poller saw `(0, 0)`
    /// and never announced a sync.
    #[test]
    fn a_storage_sync_answer_as_the_router_frames_it_is_read() {
        assert_eq!(
            decode_sync_response(&sync_answer(7, 3, vec![])),
            Ok((3, 7, Vec::new()))
        );
        assert_eq!(
            decode_sync_response(&sync_answer(u32::MAX, u32::MAX - 1, vec!["e".into()])),
            Ok((u32::MAX - 1, u32::MAX, Vec::new()))
        );
    }

    #[test]
    fn an_answer_with_another_payload_is_an_error() {
        let data = router_answer(generated::envelope::Payload::AppStateResponse(
            generated::AppStateResponse {
                key: "test".to_string(),
                value: Some("val".to_string()),
            },
        ));
        assert!(decode_sync_response(&data).is_err());
    }

    #[test]
    fn bytes_that_are_not_a_local_answer_are_an_error() {
        for data in [
            &[][..],
            &[0x00],
            &[0x03],
            &[0xFF, 0x01, 0x02, 0x03],
            &[0x03, 0xFF, 0xFF],
        ] {
            assert!(decode_sync_response(data).is_err(), "{data:?}");
        }
        // Unframed: the router always frames its answer.
        let framed = sync_answer(1, 1, vec![]);
        assert!(decode_sync_response(&framed[1..]).is_err());
    }

    // ── Poller state flags ──

    /// A test that fails while it holds the poller off still releases the
    /// hold as it unwinds, and a start deferred under it runs then.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_hold_is_released_when_its_test_fails() {
        let stopping_before = POLLER_STOP.load(Ordering::SeqCst);
        stop_poller();
        POLLER_RUNNING.store(false, Ordering::SeqCst);
        POLLER_START_DEFERRED.store(false, Ordering::SeqCst);
        let hold = hold_off_for_two_device_harness().await;
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _hold = hold;
            start_poller();
            assert!(!poller_running() && poller_start_deferred());
            panic!("the test fails while it holds the poller off");
        }));
        assert!(failed.is_err());
        assert!(
            poller_running() && !poller_start_deferred(),
            "the hold was not released as the failing test unwound"
        );
        stop_poller_and_wait().expect("the released poller stops");
        // A later test (the waiter's among them) starts from the stop it found.
        POLLER_STOP.store(stopping_before, Ordering::SeqCst);
    }

    /// A poller task that ends by panicking clears the running flag as it
    /// unwinds: the flag says a poller runs only while one does.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_poller_that_panics_is_no_longer_running() {
        // The real start marks a poller running; its task is stopped before
        // it polls anything.
        let stopping_before = POLLER_STOP.load(Ordering::SeqCst);
        let ended_before = POLLER_TASKS_ENDED.load(Ordering::SeqCst);
        start_poller();
        stop_poller();
        assert!(poller_running(), "the poller was started");
        let ended = tokio::spawn(async {
            let _running = RunningFlag;
            panic!("a sync cycle panics");
        })
        .await;
        assert!(ended.unwrap_err().is_panic());
        assert!(
            !poller_running(),
            "a poller that panicked is still reported running, so it can never start again"
        );
        // The real task ends at its first look at the stop; only then is the
        // stop put back, or it would poll.
        while POLLER_TASKS_ENDED.load(Ordering::SeqCst) < ended_before + 2 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        POLLER_STOP.store(stopping_before, Ordering::SeqCst);
    }

    #[test]
    #[serial_test::serial]
    fn stop_poller_sets_flag() {
        let stopping_before = POLLER_STOP.load(Ordering::SeqCst);
        POLLER_STOP.store(false, Ordering::SeqCst);
        POLLER_RUNNING.store(false, Ordering::SeqCst);
        stop_poller();
        assert!(POLLER_STOP.load(Ordering::SeqCst));
        POLLER_STOP.store(stopping_before, Ordering::SeqCst);
    }

    // ── resume_poller when not running calls start_poller ──

    #[test]
    #[serial_test::serial]
    fn resume_when_running_does_not_restart() {
        POLLER_RUNNING.store(true, Ordering::SeqCst);
        POLLER_STOP.store(false, Ordering::SeqCst);
        resume_poller();
        assert!(POLLER_RUNNING.load(Ordering::SeqCst));
        // Reset for other tests
        POLLER_RUNNING.store(false, Ordering::SeqCst);
    }

    // ── Constants: relationships ──

    #[test]
    fn eager_total_time_less_than_default_interval() {
        let total_eager_ms = EAGER_POLL_INTERVAL_MS * (EAGER_POLL_CYCLES as u64);
        assert!(
            total_eager_ms < DEFAULT_POLL_INTERVAL_MS * 2,
            "eager burst should not be excessively long"
        );
    }

    // ── Poller flags: independent checks ──

    #[test]
    #[serial_test::serial]
    fn poller_stop_flag_initially_false() {
        POLLER_STOP.store(false, Ordering::SeqCst);
        assert!(!POLLER_STOP.load(Ordering::SeqCst));
    }

    #[test]
    #[serial_test::serial]
    fn poller_running_flag_initially_false() {
        POLLER_RUNNING.store(false, Ordering::SeqCst);
        assert!(!POLLER_RUNNING.load(Ordering::SeqCst));
    }

    #[test]
    #[serial_test::serial]
    fn stop_then_stop_is_idempotent() {
        let stopping_before = POLLER_STOP.load(Ordering::SeqCst);
        POLLER_STOP.store(false, Ordering::SeqCst);
        POLLER_RUNNING.store(false, Ordering::SeqCst);
        stop_poller();
        stop_poller();
        assert!(POLLER_STOP.load(Ordering::SeqCst));
        POLLER_STOP.store(stopping_before, Ordering::SeqCst);
    }

    // ── push_inbox_event_to_webview is no-op on non-android ──

    /// With the waits covering the fleet an arrival syncs at once: the
    /// poller keeps no timer on screen, after an exchange or idle, and times
    /// only settlement in flight (5 s) and settlement owed past its patience
    /// (the minute). Without the waits it polls: 2 s settling, 5 s on screen,
    /// 8 s after an exchange, the minute idle.
    /// MUTATION CONTROL: any timer on an idle covered wallet turns this red,
    /// and so does dropping the owed retry.
    #[test]
    fn the_waits_covering_the_fleet_leave_the_poller_no_timer_but_settlement() {
        use Activity::{Eager, Idle, OnScreen, Settling};
        use Owed::{Nothing, PastPatience};
        use Waits::{CoverFleet, DoNotCover};
        assert_eq!(poll_interval_ms(Settling, DoNotCover, Nothing), Some(2_000));
        assert_eq!(poll_interval_ms(Settling, CoverFleet, Nothing), Some(5_000));
        assert_eq!(poll_interval_ms(OnScreen, DoNotCover, Nothing), Some(5_000));
        assert_eq!(poll_interval_ms(OnScreen, CoverFleet, Nothing), None);
        assert_eq!(poll_interval_ms(Eager, DoNotCover, Nothing), Some(8_000));
        assert_eq!(poll_interval_ms(Eager, CoverFleet, Nothing), None);
        assert_eq!(poll_interval_ms(Idle, DoNotCover, Nothing), Some(60_000));
        assert_eq!(poll_interval_ms(Idle, CoverFleet, Nothing), None);
        assert_eq!(
            poll_interval_ms(OnScreen, CoverFleet, PastPatience),
            Some(60_000)
        );
        assert_eq!(
            poll_interval_ms(Idle, CoverFleet, PastPatience),
            Some(60_000)
        );
        assert_eq!(
            poll_interval_ms(OnScreen, DoNotCover, PastPatience),
            Some(5_000)
        );
    }

    /// SA-138: A sends B 10 and its carry reaches no member. B holds the
    /// transfer and credits nothing: settlement work that only A can end, and
    /// every sync B runs takes nothing. B's poller keeps
    /// the settlement cadence for SETTLEMENT_PATIENCE_CYCLES such syncs, then
    /// the ordinary one while the work is still outstanding. Once A's carry is
    /// published, B's sync credits the transfer and the work is done.
    /// MUTATION CONTROL: holding the settlement cadence while any settlement
    /// work is outstanding turns this red.
    #[cfg(feature = "econ-proof")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_contact_withholding_its_carry_cannot_hold_the_settlement_cadence() {
        let p = crate::test_support::two_device::Pair::boot(100, 0).await;
        p.a.makes_no_carries();
        let sent = p.a.send(&p.b, 10).await;
        assert!(sent.success, "{:?}", sent.error_message);
        let mut cadence = Cadence::new();
        // (what the sync processed, the activity after it), until
        // SETTLEMENT_PATIENCE_CYCLES + 1 syncs in a row have taken nothing.
        let mut cycles = Vec::new();
        let mut taking_nothing = 0;
        while taking_nothing <= SETTLEMENT_PATIENCE_CYCLES {
            assert!(
                cycles.len() < 2 * SETTLEMENT_PATIENCE_CYCLES as usize,
                "B's syncs keep taking something: {cycles:?}"
            );
            let synced = p.b.sync_unsettled().await;
            assert!(synced.success, "{:?}", synced.errors);
            let settling = has_pending_settlement_work().expect("B's settlement state");
            let activity = cadence.after_cycle(
                Cycle {
                    processed: synced.processed,
                    pulled: synced.pulled,
                    routes_pending: synced.more_pending.len(),
                },
                settling,
                crate::sdk::session_manager::app_in_foreground(),
            );
            taking_nothing = match synced.processed {
                0 => taking_nothing + 1,
                _ => 0,
            };
            cycles.push((synced.processed, activity));
        }
        assert_eq!(p.b.era_balance(), 0, "B credits nothing without the carry");
        assert!(
            has_pending_settlement_work().expect("B's settlement state"),
            "B still awaits A's carry"
        );
        let (last, held) = cycles.split_last().expect("B synced");
        assert!(
            held[held.len() - SETTLEMENT_PATIENCE_CYCLES as usize..]
                .iter()
                .all(|(_, activity)| *activity == Activity::Settling),
            "{cycles:?}"
        );
        assert_ne!(
            last.1,
            Activity::Settling,
            "the withheld carry still holds the settlement cadence: {cycles:?}"
        );
        assert_eq!(
            cadence.owed(),
            Owed::PastPatience,
            "the carry B still awaits is retried at the minute, waits or none"
        );

        // A's prover runs again: its next position waits on this carry, so the
        // gate proves it from A's store and publishes it.
        crate::sdk::econ_proof::job::abandon_all();
        p.a.enter();
        let set = crate::sdk::storage_set::canonical_set(b"dsm-testnet").expect("the pinned set");
        crate::sdk::econ_proof::gate::parent_published(&p.a.router().core_sdk, &set, 3)
            .await
            .expect("A's carry is published");
        crate::test_support::two_device::carries_settled().await;
        // B's wait names the carry: the sync settles the transfer first, and
        // what it reads of the inbox afterwards credits nothing again.
        crate::sdk::payer_carries::note_announced(&[vec![0x5A; 32]]);
        let synced = p.b.sync().await;
        assert!(synced.success, "{:?}", synced.errors);
        assert_eq!(synced.processed, 1, "B takes the transfer in, once");
        assert_eq!(p.b.era_balance(), 10, "B is credited it once");
        assert!(!has_pending_settlement_work().expect("B's settlement state"));
    }

    #[test]
    fn a_pending_route_hurries_the_poller_only_while_entries_are_taken() {
        assert!(enters_eager_mode(1, 0, 0), "something processed");
        assert!(enters_eager_mode(0, 3, 1), "a backlog being taken");
        assert!(
            !enters_eager_mode(0, 0, 1),
            "a pending route from which nothing was taken"
        );
        assert!(!enters_eager_mode(0, 3, 0), "junk taken, nothing left");
    }

    #[test]
    fn push_inbox_event_noop_on_test_platform() {
        // Should not panic on non-Android
        push_inbox_event_to_webview(5, 3, Vec::new());
    }
}
