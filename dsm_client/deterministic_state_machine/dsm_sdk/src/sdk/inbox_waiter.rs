// SPDX-License-Identifier: MIT OR Apache-2.0
//! # Inbox waiter — long-poll on the storage nodes
//!
//! Holds a wait (`/api/v2/b0x/wait`) open on every member of the pinned set,
//! over every inbox route this device reads, and runs a sync the moment any
//! member answers that one of them holds something new. A transfer, a reply
//! or a certificate is then taken within a round trip of landing, instead of
//! at the next poll. While it holds transfers for their payers' carries
//! (DSM Amendment A47), the wait names those carries' indexes too, so a
//! carry is read as it is published.
//!
//! A wait reads nothing and moves nothing: the sync it wakes reads the spools
//! exactly as a poll does. While the waits cover the fleet ([`covers_fleet`])
//! the poller keeps no timer for arrivals: the waits are the only thing an
//! open wallet with nothing to do asks of the nodes. A device with no route
//! to read (no contact) has nothing that can arrive, and is covered with no
//! wait at all. Whenever the waits stop covering the fleet — a fleet that
//! does not serve waits yet, a member down, no connection — the poller is
//! woken to sync, and polls at its own cadence until they cover it again.
//!
//! Off screen, the members ring the phone instead (`inbox_doorbell`): each
//! plan puts this device's doorbell up at every member for the routes it
//! plans on, and while the doorbells cover the fleet the waiter holds no
//! wait at all; a push wakes the sync a wait's answer would have. On screen,
//! or without doorbells that cover the fleet, it holds its waits as before.
//!
//! The waiter runs while the poller runs, and stops with it.

use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;

use crate::sdk::b0x_sdk::WaitAnswer;

/// How long a member that failed a wait, or does not hold them, is left out
/// of the next ones. The poller reads it meanwhile.
const MEMBER_REST: Duration = Duration::from_secs(30);

/// How long the waiter waits for the sync a wake asked for.
const SYNC_WAIT: Duration = Duration::from_secs(60);

/// The shortest a round of waits takes. A wait a member holds runs for its
/// whole hold, far longer; a round that ends sooner with nothing new held no
/// wait (no member to wait on, or every one answered at once), and the next
/// one waits out the rest of this, so no answer, however quick, turns the
/// waiter into a loop. It is a sleep, not a clock read.
const MIN_ROUND: Duration = Duration::from_secs(5);

/// How long the waiter rests when every member rests or it could not work out
/// what to wait on, before it looks again. A sync that completes meanwhile
/// ends the rest early.
const IDLE_REST: Duration = Duration::from_secs(30);

/// Wakes in a row whose sync took nothing before the waiter backs off. A
/// member names a spool on its own word, however soon or late it answers: a
/// wake is judged by what the sync it asked for took, which only verified
/// objects make (SA-139). A member naming a spool the sync does not read to
/// its end, or one naming spools that hold nothing this device takes, is
/// backed off from the same way.
const IDLE_WAKES_BEFORE_BACKOFF: u32 = 3;

/// The longest back-off between wakes whose syncs take nothing.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Waiter tasks running: one at most.
static WAITERS_RUNNING: AtomicUsize = AtomicUsize::new(0);

/// Members whose last wait was held to an answer, and the members needed for
/// those waits to see every delivery (see [`covers_fleet`]). None are needed
/// until a plan says how many: until then the fleet is not covered.
static MEMBERS_HOLDING: AtomicUsize = AtomicUsize::new(0);
static MEMBERS_NEEDED: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Ends a held round at once when the poller is stopped.
static WAITER_STOP: once_cell::sync::Lazy<Notify> = once_cell::sync::Lazy::new(Notify::new);

/// Ends a held round, or the rest of one with no waits, at once when what it
/// planned on changed: the app went off screen, or the push token changed.
static WAITER_REPLAN: once_cell::sync::Lazy<Notify> = once_cell::sync::Lazy::new(Notify::new);

/// Whether waits are held on enough members that every delivery lands on one
/// of them: a delivery is complete at the register quorum K of N members, so
/// waits held on N - K + 1 of them see every delivery. While they are, the
/// poller can poll slowly.
pub(crate) fn covers_fleet() -> bool {
    MEMBERS_HOLDING.load(Ordering::SeqCst) >= MEMBERS_NEEDED.load(Ordering::SeqCst)
}

/// Record that waits are held on `holding` members of the `needed` that
/// cover the fleet. When the fleet was covered and is no longer, the poller,
/// which keeps no timer while it is, is woken: it syncs what may have landed
/// meanwhile and times its syncs again.
fn record_coverage(holding: usize, needed: usize) {
    let was_covered = covers_fleet();
    MEMBERS_NEEDED.store(needed, Ordering::SeqCst);
    MEMBERS_HOLDING.store(holding, Ordering::SeqCst);
    if was_covered && !covers_fleet() {
        log::info!(
            "[inbox_waiter] waits held on {holding} of the {needed} members that cover the \
             fleet: the poller syncs and times its syncs"
        );
        crate::sdk::inbox_poller::wake();
    }
}

/// The fleet is no longer known to be covered.
fn uncovered() {
    record_coverage(0, MEMBERS_NEEDED.load(Ordering::SeqCst));
}

/// The members needed to cover a fleet of `members` whose deliveries are
/// complete at `quorum_k`.
pub(crate) fn members_to_cover(members: usize, quorum_k: usize) -> usize {
    (members + 1).saturating_sub(quorum_k).max(1)
}

/// Ends a round held now; the waiter then sees the poller stopped and stops.
pub(crate) fn wake_to_stop() {
    WAITER_STOP.notify_waiters();
}

/// Ends a round held now, or a rest with no waits, and plans again: the app
/// went off screen, or the push token changed.
pub(crate) fn replan() {
    WAITER_REPLAN.notify_waiters();
}

/// Clears the running flag when the waiter ends, however it ends.
struct RunningFlag;

impl Drop for RunningFlag {
    fn drop(&mut self) {
        uncovered();
        WAITERS_RUNNING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Start the waiter beside the poller. Idempotent: a waiter already running
/// keeps running.
pub(crate) fn start() {
    if WAITERS_RUNNING.fetch_add(1, Ordering::SeqCst) > 0 {
        WAITERS_RUNNING.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    crate::runtime::get_runtime().spawn(async move {
        let _running = RunningFlag;
        log::info!("[inbox_waiter] started");
        run().await;
        log::info!("[inbox_waiter] stopped");
    });
}

/// One member's spool marks: where each of this device's routes was read to.
struct MemberPlan {
    endpoint: String,
    client: reqwest::Client,
    marks: Vec<(String, u64)>,
    /// The carries this device holds transfers for, from where each was read to.
    indexes: Vec<dsm::types::proto::IndexWaitMark>,
}

/// What the waiter has to wait on.
enum Planned {
    /// Waits on these members.
    Waits(Plan),
    /// No route to read: no identity, or no contact. Nothing can arrive, so
    /// there is nothing to wait on or poll for until the routes change, and a
    /// contact added wakes a sync that replans.
    NothingToHear,
    /// Every member is resting; the poller reads meanwhile.
    AllResting,
}

/// What a round waits on.
struct Plan {
    members: Vec<MemberPlan>,
    addresses: BTreeSet<String>,
    /// The locators of the payers' carries it holds transfers for.
    carries: BTreeSet<[u8; 32]>,
    /// Members whose waits cover every delivery ([`members_to_cover`]).
    needed: usize,
}

/// Members left out of the next waits, each for [`MEMBER_REST`], put back
/// by a timer of its own. No clock is read: a rest is a sleep.
#[derive(Clone, Default)]
struct Resting(Arc<Mutex<HashSet<String>>>);

impl Resting {
    /// The resting members. A timer that panicked left at worst one member
    /// resting until it is next rested.
    fn members(&self) -> MutexGuard<'_, HashSet<String>> {
        match self.0.lock() {
            Ok(members) => members,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn contains(&self, endpoint: &str) -> bool {
        self.members().contains(endpoint)
    }

    /// Leave `endpoint` out of the waits for [`MEMBER_REST`].
    fn rest(&self, endpoint: String) {
        if !self.members().insert(endpoint.clone()) {
            return;
        }
        let resting = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(MEMBER_REST).await;
            resting.members().remove(&endpoint);
        });
    }
}

/// What the syncs a wake asked for took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeSync {
    /// A sync since the wake processed something: a transfer, a reply, a
    /// certificate.
    TookSomething,
    /// None did.
    TookNothing,
}

/// Wakes in a row whose syncs took nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IdleWakes(u32);

impl IdleWakes {
    pub(crate) fn new() -> Self {
        Self(0)
    }

    /// Count a wake whose syncs did `synced`, and say how long to rest
    /// before the next round, if at all.
    pub(crate) fn after_wake(&mut self, synced: WakeSync) -> Option<Duration> {
        self.0 = match synced {
            WakeSync::TookSomething => 0,
            WakeSync::TookNothing => self.0.saturating_add(1),
        };
        backoff_after(self.0)
    }

    /// A round in which every wait ran out with nothing new.
    fn quiet(&mut self) {
        self.0 = 0;
    }
}

/// How a round ended.
enum Round {
    /// A member named a spool holding something new.
    Ready,
    /// Every member's wait ran out with nothing new, or no member held one.
    Quiet,
    /// A sync moved the routes this device reads: wait on the new ones.
    Replan,
    /// The poller was stopped.
    Stopped,
}

async fn run() {
    // The first sync records where each spool was read to; until it has run,
    // a wait would only wake for what that sync is about to read anyway.
    wait_for_cycle_after(crate::sdk::inbox_poller::cycles_completed(), SYNC_WAIT).await;

    let resting = Resting::default();
    let mut holding: HashSet<String> = HashSet::new();
    let mut idle_wakes = IdleWakes::new();
    let mut refreshed_at = crate::sdk::inbox_doorbell::refreshes_asked();
    while !crate::sdk::inbox_poller::poller_stopping() {
        let plan = match plan(&resting) {
            Ok(Planned::Waits(plan)) => plan,
            Ok(Planned::NothingToHear) => {
                record_coverage(0, 0);
                wait_for_next_cycle(crate::sdk::inbox_poller::cycles_completed()).await;
                continue;
            }
            Ok(Planned::AllResting) => {
                uncovered();
                wait_for_cycle_after(crate::sdk::inbox_poller::cycles_completed(), IDLE_REST).await;
                continue;
            }
            Err(e) => {
                uncovered();
                log::error!("[inbox_waiter] cannot work out what to wait on: {e}");
                wait_for_cycle_after(crate::sdk::inbox_poller::cycles_completed(), IDLE_REST).await;
                continue;
            }
        };

        let refreshes = crate::sdk::inbox_doorbell::refreshes_asked();
        let refresh = if refreshes != refreshed_at {
            crate::sdk::inbox_doorbell::Refresh::Everywhere
        } else {
            crate::sdk::inbox_doorbell::Refresh::WhereChanged
        };
        let members: Vec<crate::sdk::inbox_doorbell::Member<'_>> = plan
            .members
            .iter()
            .map(|m| crate::sdk::inbox_doorbell::Member {
                endpoint: &m.endpoint,
                client: &m.client,
            })
            .collect();
        crate::sdk::inbox_doorbell::put_up(&members, &plan.addresses, plan.needed, refresh).await;
        refreshed_at = refreshes;
        if !crate::sdk::session_manager::app_in_foreground()
            && crate::sdk::inbox_doorbell::covers_fleet()
        {
            // Off screen, every delivery rings this phone: no wait is held,
            // and the poller keeps no timer for arrivals.
            holding.clear();
            record_coverage(plan.needed, plan.needed);
            log::info!(
                "[inbox_waiter] off screen, and the doorbells cover the fleet: no waits; a push \
                 wakes the sync"
            );
            wait_for_next_cycle(crate::sdk::inbox_poller::cycles_completed()).await;
            continue;
        }

        let floor = tokio::time::sleep(MIN_ROUND);
        tokio::pin!(floor);
        let round = hold(&plan, &resting, &mut holding).await;
        record_coverage(holding.len(), plan.needed);
        match round {
            Round::Stopped => break,
            Round::Replan => continue,
            Round::Quiet => quiet_round(&mut idle_wakes, floor).await,
            Round::Ready => {
                let before = crate::sdk::inbox_poller::cycles_completed();
                let took_before = crate::sdk::inbox_poller::cycles_that_took();
                crate::sdk::inbox_poller::resume_poller();
                wait_for_cycle_after(before, SYNC_WAIT).await;
                let synced = if crate::sdk::inbox_poller::cycles_that_took() > took_before {
                    WakeSync::TookSomething
                } else {
                    WakeSync::TookNothing
                };
                if let Some(backoff) = idle_wakes.after_wake(synced) {
                    log::warn!(
                        "[inbox_waiter] {} wakes in a row and the syncs they asked for took \
                         nothing — waiting {backoff:?}",
                        idle_wakes.0
                    );
                    rest_unless_stopped(backoff).await;
                }
            }
        }
    }
}

/// After a round in which every wait ran out with nothing new: the wakes in
/// a row start again, and the next round waits out what is left of this
/// one's floor ([`MIN_ROUND`]).
async fn quiet_round(idle_wakes: &mut IdleWakes, floor: std::pin::Pin<&mut tokio::time::Sleep>) {
    idle_wakes.quiet();
    rest_out(floor).await;
}

/// Wait out what is left of a round's floor, unless the poller stops.
async fn rest_out(floor: std::pin::Pin<&mut tokio::time::Sleep>) {
    let stop = WAITER_STOP.notified();
    tokio::pin!(stop);
    stop.as_mut().enable();
    if crate::sdk::inbox_poller::poller_stopping() {
        return;
    }
    tokio::select! {
        () = floor => {}
        () = &mut stop => {}
    }
}

/// The back-off after `idle_wakes` wakes in a row whose syncs took nothing:
/// none before [`IDLE_WAKES_BEFORE_BACKOFF`], then one second, doubling, at
/// most [`MAX_BACKOFF`].
pub(crate) fn backoff_after(idle_wakes: u32) -> Option<Duration> {
    if idle_wakes < IDLE_WAKES_BEFORE_BACKOFF {
        return None;
    }
    let doublings = (idle_wakes - IDLE_WAKES_BEFORE_BACKOFF).min(5);
    Some(Duration::from_secs(1u64 << doublings).min(MAX_BACKOFF))
}

/// This device's routes and where each member's spool at each was read to,
/// or why there is nothing to wait on.
fn plan(resting: &Resting) -> Result<Planned, String> {
    let Some(device) = crate::sdk::app_state::AppState::get_device_id() else {
        return Ok(Planned::NothingToHear);
    };
    let Some(genesis) = crate::sdk::app_state::AppState::get_genesis_hash() else {
        return Ok(Planned::NothingToHear);
    };
    let device: [u8; 32] = device
        .as_slice()
        .try_into()
        .map_err(|e| format!("device id is not 32 bytes: {e}"))?;
    let genesis: [u8; 32] = genesis
        .as_slice()
        .try_into()
        .map_err(|e| format!("genesis is not 32 bytes: {e}"))?;
    let contacts = crate::storage::client_db::get_all_contacts()
        .map_err(|e| format!("contacts unreadable: {e}"))?;
    if contacts.is_empty() {
        return Ok(Planned::NothingToHear);
    }
    let addresses: BTreeSet<String> =
        crate::handlers::app_router_impl::collect_tagged_inbox_addresses(
            genesis, device, &contacts,
        )?
        .into_iter()
        .map(|tagged| tagged.address)
        .collect();
    if addresses.is_empty() {
        return Ok(Planned::NothingToHear);
    }
    let carries = crate::sdk::payer_carries::held_carries()?;

    let network = crate::sdk::economic_admission_flow::committed_network_id()
        .map_err(|e| format!("no committed network: {e}"))?;
    let set = crate::sdk::storage_set::canonical_set(&network)
        .map_err(|e| format!("no pinned storage set: {e}"))?;
    let profile = dsm::economic::register::resolve_root_register_profile(&network)
        .map_err(|e| format!("root register profile: {e}"))?;
    let quorum_k =
        crate::storage::client_db::publication::quorum_for(profile.members.len()) as usize;

    let mut members = Vec::with_capacity(set.members().len());
    for member in set.members() {
        if resting.contains(&member.endpoint) {
            continue;
        }
        let client =
            crate::sdk::storage_node_sdk::member_client(&member.member_id, &member.endpoint)
                .map_err(|e| format!("client for {}: {e}", member.endpoint))?;
        let mut marks = Vec::with_capacity(addresses.len());
        for address in &addresses {
            let from = match crate::sdk::b0x_sdk::spool_end(address, &member.endpoint) {
                Some(end) => end,
                None => crate::storage::client_db::b0x_consumed::read_position(
                    address,
                    &member.endpoint,
                )
                .map_err(|e| format!("read position unreadable: {e}"))?,
            };
            marks.push((address.clone(), from));
        }
        members.push(MemberPlan {
            endpoint: member.endpoint.clone(),
            client,
            marks,
            // Past the node's limit the rest are read at the settlement cadence.
            indexes: carries
                .iter()
                .take(crate::sdk::b0x_sdk::MAX_WAIT_INDEXES)
                .map(|locator| dsm::types::proto::IndexWaitMark {
                    namespace: crate::sdk::payer_carries::NS_LOCATOR
                        .source_bytes()
                        .to_vec(),
                    locator: locator.to_vec(),
                    from_seq: crate::sdk::payer_carries::unread_from(locator, &member.endpoint),
                })
                .collect(),
        });
    }
    // Every member resting: there is nothing to hold until one is back, and
    // the poller reads meanwhile.
    if members.is_empty() {
        return Ok(Planned::AllResting);
    }
    Ok(Planned::Waits(Plan {
        members,
        addresses,
        carries,
        needed: members_to_cover(set.members().len(), quorum_k),
    }))
}

/// Hold one round of waits, one per member not resting, until a member names
/// a spool, every wait runs out, a sync moves the routes, or the poller
/// stops. Keeps the members that held their wait to an answer in `holding`,
/// and rests those that failed or do not hold waits.
async fn hold(plan: &Plan, resting: &Resting, holding: &mut HashSet<String>) -> Round {
    let mut waits = tokio::task::JoinSet::new();
    for member in &plan.members {
        let endpoint = member.endpoint.clone();
        let client = member.client.clone();
        let marks = member.marks.clone();
        let indexes = member.indexes.clone();
        waits.spawn(async move {
            let answer =
                crate::sdk::b0x_sdk::wait_on_member(&client, &endpoint, &marks, &indexes).await;
            (endpoint, answer)
        });
    }
    let cycles_at_start = crate::sdk::inbox_poller::cycles_completed();
    loop {
        let cycle_done = crate::sdk::inbox_poller::cycle_done();
        tokio::pin!(cycle_done);
        cycle_done.as_mut().enable();
        let stop = WAITER_STOP.notified();
        tokio::pin!(stop);
        stop.as_mut().enable();
        let replanned = WAITER_REPLAN.notified();
        tokio::pin!(replanned);
        replanned.as_mut().enable();
        if crate::sdk::inbox_poller::poller_stopping() {
            return Round::Stopped;
        }
        if crate::sdk::inbox_poller::cycles_completed() != cycles_at_start && routes_moved(plan) {
            return Round::Replan;
        }
        // Off screen with doorbells that cover the fleet: the nodes ring the
        // phone, and no wait is held.
        if !crate::sdk::session_manager::app_in_foreground()
            && crate::sdk::inbox_doorbell::covers_fleet()
        {
            return Round::Replan;
        }
        tokio::select! {
            joined = waits.join_next() => {
                let Some(joined) = joined else {
                    return Round::Quiet;
                };
                let (endpoint, answer) = match joined {
                    Ok(answered) => answered,
                    Err(e) => {
                        log::error!("[inbox_waiter] a wait task ended without an answer: {e}");
                        continue;
                    }
                };
                match answer {
                    Ok(WaitAnswer::Ready { spools, indexes }) => {
                        holding.insert(endpoint.clone());
                        log::info!(
                            "[inbox_waiter] {endpoint} has new entries on {} route(s) and {} \
                             payer carries: syncing",
                            spools.len(),
                            indexes.len()
                        );
                        crate::sdk::payer_carries::note_announced(&indexes);
                        return Round::Ready;
                    }
                    Ok(WaitAnswer::Quiet) => {
                        holding.insert(endpoint);
                    }
                    Ok(WaitAnswer::NotHeld(status)) => {
                        log::info!(
                            "[inbox_waiter] {endpoint} does not hold waits ({status}); the poller \
                             reads it"
                        );
                        crate::sdk::inbox_doorbell::forget(&endpoint);
                        holding.remove(&endpoint);
                        resting.rest(endpoint);
                        record_coverage(holding.len(), plan.needed);
                    }
                    Err(e) => {
                        log::warn!("[inbox_waiter] wait at {endpoint} failed: {e}");
                        crate::sdk::inbox_doorbell::forget(&endpoint);
                        holding.remove(&endpoint);
                        resting.rest(endpoint);
                        record_coverage(holding.len(), plan.needed);
                    }
                }
            }
            () = &mut cycle_done => {}
            () = &mut stop => return Round::Stopped,
            () = &mut replanned => return Round::Replan,
        }
    }
}

/// Whether the routes this device reads, or the carries it holds transfers
/// for, are no longer the ones `plan` waits on. Any that cannot be worked out
/// now count as moved: the next plan says why.
fn routes_moved(plan: &Plan) -> bool {
    carries_moved(plan) || addresses_moved(plan)
}

fn carries_moved(plan: &Plan) -> bool {
    let held = match crate::sdk::payer_carries::held_carries() {
        Ok(held) => Some(held),
        Err(e) => {
            log::error!("[inbox_waiter] {e}");
            None
        }
    };
    held.as_ref() != Some(&plan.carries)
}

fn addresses_moved(plan: &Plan) -> bool {
    let Some(device) = crate::sdk::app_state::AppState::get_device_id() else {
        return plan_differs(plan, BTreeSet::new());
    };
    let Some(genesis) = crate::sdk::app_state::AppState::get_genesis_hash() else {
        return plan_differs(plan, BTreeSet::new());
    };
    let (Ok(device), Ok(genesis)) = (
        <[u8; 32]>::try_from(device.as_slice()),
        <[u8; 32]>::try_from(genesis.as_slice()),
    ) else {
        return plan_differs(plan, BTreeSet::new());
    };
    let contacts = match crate::storage::client_db::get_all_contacts() {
        Ok(contacts) => contacts,
        Err(e) => {
            log::error!("[inbox_waiter] contacts unreadable: {e}");
            return plan_differs(plan, BTreeSet::new());
        }
    };
    match crate::handlers::app_router_impl::collect_tagged_inbox_addresses(
        genesis, device, &contacts,
    ) {
        Ok(tagged) => plan_differs(plan, tagged.into_iter().map(|t| t.address).collect()),
        Err(e) => {
            log::error!("[inbox_waiter] routes unreadable: {e}");
            plan_differs(plan, BTreeSet::new())
        }
    }
}

fn plan_differs(plan: &Plan, now: BTreeSet<String>) -> bool {
    plan.addresses != now
}

/// Wait until a poller cycle after the `before`-th has completed, `limit`
/// passes, or the poller stops.
async fn wait_for_cycle_after(before: u64, limit: Duration) {
    let limit_passed = tokio::time::sleep(limit);
    tokio::pin!(limit_passed);
    loop {
        let cycle_done = crate::sdk::inbox_poller::cycle_done();
        tokio::pin!(cycle_done);
        cycle_done.as_mut().enable();
        let stop = WAITER_STOP.notified();
        tokio::pin!(stop);
        stop.as_mut().enable();
        if crate::sdk::inbox_poller::cycles_completed() > before
            || crate::sdk::inbox_poller::poller_stopping()
        {
            return;
        }
        tokio::select! {
            () = &mut cycle_done => {}
            () = &mut stop => return,
            () = &mut limit_passed => return,
        }
    }
}

/// Wait until a poller cycle after the `before`-th has completed, the poller
/// stops, or what the waiter planned on changed ([`replan`]): with no time
/// limit.
async fn wait_for_next_cycle(before: u64) {
    loop {
        let cycle_done = crate::sdk::inbox_poller::cycle_done();
        tokio::pin!(cycle_done);
        cycle_done.as_mut().enable();
        let stop = WAITER_STOP.notified();
        tokio::pin!(stop);
        stop.as_mut().enable();
        let replanned = WAITER_REPLAN.notified();
        tokio::pin!(replanned);
        replanned.as_mut().enable();
        if crate::sdk::inbox_poller::cycles_completed() > before
            || crate::sdk::inbox_poller::poller_stopping()
        {
            return;
        }
        tokio::select! {
            () = &mut cycle_done => {}
            () = &mut stop => return,
            () = &mut replanned => return,
        }
    }
}

/// Rest for `limit`, or until the poller stops.
async fn rest_unless_stopped(limit: Duration) {
    let stop = WAITER_STOP.notified();
    tokio::pin!(stop);
    stop.as_mut().enable();
    if crate::sdk::inbox_poller::poller_stopping() {
        return;
    }
    tokio::select! {
        () = &mut stop => {}
        () = tokio::time::sleep(limit) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A delivery is complete at K of N members, so waits on N - K + 1 of
    /// them see every one: 3 of 5 for the beta fleet's 5/3, 2 of 3 for a
    /// 3/2 one. One fewer can miss a delivery that skipped exactly those.
    #[test]
    fn waits_cover_the_fleet_on_one_more_than_a_delivery_can_skip() {
        assert_eq!(members_to_cover(5, 3), 3);
        assert_eq!(members_to_cover(3, 2), 2);
        assert_eq!(members_to_cover(1, 1), 1);
        assert_eq!(members_to_cover(4, 4), 1);
    }

    /// A wait that names an index is held while the index holds nothing this
    /// process has not read, and answered, naming the locator, when an address
    /// is appended there. Read once, that append wakes no later wait: a record
    /// that binds nothing cannot keep the receiver syncing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_wait_on_a_payers_carry_is_answered_when_it_is_published_and_once() {
        use crate::sdk::payer_carries::{locator, read_under, unread_from, NS_BUNDLE, NS_LOCATOR};
        let nodes = crate::test_support::nodes::NodeSet::start().await;
        let _config = crate::economic_fixtures::point_sdk_at(&nodes.members(), nodes.ca_pem());
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("the pinned set");
        let member = set.members()[0].clone();
        let client =
            crate::sdk::storage_node_sdk::member_client(&member.member_id, &member.endpoint)
                .expect("a member client");
        let carry_at = locator(&[0x61; 32], &[0x62; 32], 7);
        let hold = || {
            let (client, endpoint) = (client.clone(), member.endpoint.clone());
            let mark = dsm::types::proto::IndexWaitMark {
                namespace: NS_LOCATOR.source_bytes().to_vec(),
                locator: carry_at.to_vec(),
                from_seq: unread_from(&carry_at, &member.endpoint),
            };
            tokio::spawn(async move {
                crate::sdk::b0x_sdk::wait_on_member(&client, &endpoint, &[], &[mark]).await
            })
        };

        let waiting = hold();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !waiting.is_finished(),
            "the wait was answered before anything was published"
        );

        let writer = crate::sdk::storage_node_sdk::SetClient::new(&set).expect("a set client");
        assert_eq!(writer.put_immutable(NS_BUNDLE, b"a record").await, 5);
        let address = dsm::storage_object::immutable_addr(NS_BUNDLE, b"a record");
        assert_eq!(
            writer
                .append_index(NS_LOCATOR.source_bytes(), &carry_at, &address)
                .await,
            5
        );
        let answer = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("the wait was not answered when the record was published")
            .expect("the waiting task")
            .expect("the member answered the wait");
        assert_eq!(
            answer,
            WaitAnswer::Ready {
                spools: Vec::new(),
                indexes: vec![carry_at.to_vec()],
            }
        );

        let read = read_under(&set, NS_LOCATOR, &carry_at)
            .await
            .expect("the published record is read");
        assert_eq!(read.candidates, vec![b"a record".to_vec()]);
        let again = hold();
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(
            !again.is_finished(),
            "an append already read answered a later wait"
        );
        again.abort();
    }

    /// On the storage node's own code, over TLS as a device reaches it: a
    /// wait held at a member on a spool past its last entry is answered,
    /// naming the spool, when an envelope lands there; a wait whose mark is
    /// already met is answered at once; and one whose mark is past the end is
    /// held.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_wait_held_at_a_member_is_answered_when_a_delivery_lands() {
        let nodes = crate::test_support::nodes::NodeSet::start().await;
        let _config = crate::economic_fixtures::point_sdk_at(&nodes.members(), nodes.ca_pem());
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("the pinned set");
        let member = set.members()[0].clone();
        let client =
            crate::sdk::storage_node_sdk::member_client(&member.member_id, &member.endpoint)
                .expect("a member client");
        // An inbox address bound to a writer's own lock, as a relationship's
        // first inbox is (DSM Amendment A37): a write proves it from its route
        // digest and that key.
        let writer =
            dsm::crypto::sphincs::generate_keypair(dsm::crypto::sphincs::SphincsVariant::SPX256f)
                .expect("a writer's key");
        let address =
            dsm::crypto::spool_address::locked_inbox_address(&[0x7Au8; 32], &writer.public_key);

        let waiting = {
            let (client, endpoint, marks) = (
                client.clone(),
                member.endpoint.clone(),
                vec![(address.clone(), 1)],
            );
            tokio::spawn(async move {
                crate::sdk::b0x_sdk::wait_on_member(&client, &endpoint, &marks, &[]).await
            })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !waiting.is_finished(),
            "the wait was answered before anything landed"
        );

        // A write under that key, lock and write key at once.
        let message_id = [0x7Bu8; 16];
        let write = dsm::core::relationship_write_grant::self_granted_spool_write(
            &writer,
            &[0x5A; 32],
            &[0x7Au8; 32],
            &dsm::crypto::spool_address::locked_inbox_address_bytes(
                &[0x7Au8; 32],
                &writer.public_key,
            ),
            &message_id,
            &[0x0Au8, 0x01, 0x03],
        )
        .expect("a signed write");
        let submitted = client
            .post(format!("{}/api/v2/b0x/submit", member.endpoint))
            .header("Content-Type", "application/octet-stream")
            .header("x-dsm-recipient", address.as_str())
            .header(
                "x-dsm-message-id",
                crate::util::text_id::encode_base32_crockford(&message_id),
            )
            .body(write)
            .send()
            .await
            .expect("the member takes the delivery");
        assert_eq!(submitted.status(), reqwest::StatusCode::NO_CONTENT);

        let answer = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("the wait was not answered when the delivery landed")
            .expect("the waiting task")
            .expect("the member answered the wait");
        assert_eq!(
            answer,
            WaitAnswer::Ready {
                spools: vec![address.clone()],
                indexes: Vec::new()
            }
        );

        let met = crate::sdk::b0x_sdk::wait_on_member(
            &client,
            &member.endpoint,
            &[(address.clone(), 1)],
            &[],
        )
        .await
        .expect("the member answers");
        assert_eq!(
            met,
            WaitAnswer::Ready {
                spools: vec![address.clone()],
                indexes: Vec::new()
            }
        );

        let past_the_end = {
            let (client, endpoint, marks) = (client, member.endpoint.clone(), vec![(address, 2)]);
            tokio::spawn(async move {
                crate::sdk::b0x_sdk::wait_on_member(&client, &endpoint, &marks, &[]).await
            })
        };
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            !past_the_end.is_finished(),
            "a wait whose mark is past the spool's last entry was answered"
        );
        past_the_end.abort();
    }

    /// A round that held no wait ends Quiet at once: here no member is left to
    /// wait on, as when all five failed their last waits and rest. The next
    /// round waits out the rest of the floor, so the waiter cannot loop
    /// planning and replanning; on 2026-11-16 that loop, re-reading the
    /// network config at every turn, wrote 24.9 GB of host log in ten hours.
    /// MUTATION CONTROL: `quiet_round` without its `rest_out` turns this red.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_round_that_held_no_wait_waits_out_its_floor() {
        let plan = Plan {
            members: Vec::new(),
            addresses: BTreeSet::new(),
            carries: BTreeSet::new(),
            needed: 3,
        };
        let resting = Resting::default();
        let mut holding = HashSet::new();
        let mut idle = IdleWakes::new();
        let floor = tokio::time::sleep(MIN_ROUND);
        tokio::pin!(floor);
        let round = tokio::time::timeout(
            Duration::from_millis(500),
            hold(&plan, &resting, &mut holding),
        )
        .await
        .expect("a round with no wait to hold ends at once");
        assert!(matches!(round, Round::Quiet), "the round did not end Quiet");
        tokio::time::timeout(
            MIN_ROUND - Duration::from_millis(1500),
            quiet_round(&mut idle, floor.as_mut()),
        )
        .await
        .expect_err("the next round began before the floor had passed");
        tokio::time::timeout(
            Duration::from_millis(3000),
            quiet_round(&mut idle, floor.as_mut()),
        )
        .await
        .expect("the floor ends the wait once it has passed");
    }

    /// The back-off starts at one second after the third wake in a row whose
    /// syncs took nothing, doubles with each one after, and stops at thirty
    /// seconds.
    #[test]
    fn idle_wakes_back_off_doubling_to_thirty_seconds() {
        assert_eq!(backoff_after(2), None);
        assert_eq!(backoff_after(3), Some(Duration::from_secs(1)));
        assert_eq!(backoff_after(4), Some(Duration::from_secs(2)));
        assert_eq!(backoff_after(6), Some(Duration::from_secs(8)));
        assert_eq!(backoff_after(8), Some(Duration::from_secs(30)));
        assert_eq!(backoff_after(u32::MAX), Some(Duration::from_secs(30)));
    }

    /// SA-139: a hostile member answers every wait just after the old
    /// one-second "quick" mark, naming a spool whose syncs take nothing. Its
    /// timing is its own to choose, so it does not decide the back-off: from
    /// the third such wake the waiter rests, doubling to thirty seconds, and
    /// it never again syncs back to back. A wake whose sync takes a transfer,
    /// a reply or a certificate ends the back-off.
    #[test]
    fn a_member_answering_after_the_quick_mark_cannot_skip_the_back_off() {
        let mut idle = IdleWakes::new();
        let rests: Vec<Option<Duration>> = (0..10)
            .map(|_| idle.after_wake(WakeSync::TookNothing))
            .collect();
        assert_eq!(&rests[..2], &[None, None]);
        assert_eq!(rests[2], Some(Duration::from_secs(1)));
        assert_eq!(rests[3], Some(Duration::from_secs(2)));
        assert!(
            rests[7..].iter().all(|r| *r == Some(MAX_BACKOFF)),
            "{rests:?}"
        );
        assert_eq!(idle.after_wake(WakeSync::TookSomething), None);
        assert_eq!(idle.after_wake(WakeSync::TookNothing), None);
    }
}
