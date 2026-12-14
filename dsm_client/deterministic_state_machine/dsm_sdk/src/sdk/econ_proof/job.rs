// SPDX-License-Identifier: MIT OR Apache-2.0

//! The econ-proof prover thread: one job per admitted position, in order, each after Core admitted it.
//!
//! - A debit (a transfer this device paid): prove its carry from the parent carry, check it against the native
//!   post-state, keep it, publish the bundle under the payer's locator.
//! - A credit (a peer's debit this device received): read the payer's bundle under its locator (a bounded wait),
//!   bind it to the debit Core accepted, prove this device's own carry from it, check it against the native post-state,
//!   keep it.
//! - A faucet claim: build RC_g, the reserve-lineage carry of the claim's release, from the newest reserve carry
//!   published under its generation's locator (authenticated by Core's reads of two reserve cells), catching up only
//!   forward through releases Core reads final, or from R_0 when no carry is published below it within
//!   [`RESERVE_CATCH_UP_AT_MOST`] generations of it; publish each RC built once its release reads final; then prove the
//!   claim's carry from RC_g, check it against the native post-state, keep it.
//! - Any other position (no transfer debit, a credit source the carry does not cover): an `uncovered` row naming
//!   what it is. The narrowed carry does not cover it, and every later carry of the register rests on it.
//!
//! Whatever a job comes to, native acceptance already happened and is untouched. A job that cannot finish records a
//! FAIL with its reason, and every later carry of the register fails with it (each rests on its parent): nothing is
//! proven in place of what is missing.

use std::sync::mpsc;
use std::sync::Mutex;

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

/// One admitted position of this device, and what the job needs of the device and the runtime.
pub struct Job {
    pub position: u64,
    pub genesis: D32,
    pub device: D32,
    pub runtime: tokio::runtime::Handle,
}

/// The page's topic for a proof job running (payload `[1]`) or ended (`[0]`).
pub const PROOF_BUSY_TOPIC: &str = "proof.busy";

static QUEUE: Mutex<Option<mpsc::Sender<Job>>> = Mutex::new(None);
/// Every position handed to the thread in this process: a resumed admission that finishes again is not queued twice.
static QUEUED: Mutex<std::collections::BTreeSet<u64>> = Mutex::new(std::collections::BTreeSet::new());

/// Hands `job` to the prover thread, starting the thread the first time.
pub fn enqueue(job: Job) -> Result<(), String> {
    let mut queued = match QUEUED.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    };
    if !queued.insert(job.position) {
        log::info!("[econ-proof] position {} is queued already", job.position);
        return Ok(());
    }
    let mut held = match QUEUE.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    };
    if held.is_none() {
        let (send, receive) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("econ-prover".into())
            .spawn(move || run_queue(receive))
            .map_err(|e| format!("the econ-prover thread: {e}"))?;
        *held = Some(send);
    }
    let send = held.as_ref().ok_or("the econ-prover queue")?;
    send.send(job).map_err(|e| format!("the econ-prover thread is gone: {e}"))
}

fn run_queue(receive: mpsc::Receiver<Job>) {
    let ready = engine::init();
    match &ready {
        Ok(()) => log::info!("[econ-proof] engines pinned (leanvm-e1 economic, leanvm-b3 vault); economic program compiled"),
        Err(why) => log::error!("[econ-proof] the engines are not the pinned ones: {why}"),
    }
    let mut native_since = meter::snapshot();
    for job in receive {
        let position = job.position;
        // The page pauses its endless decorative animations while a proof runs, so the prover has the CPU.
        crate::host::post_event(PROOF_BUSY_TOPIC, &[1]);
        // Freed pages go back to the system as the proofs free them, not at the allocator's next periodic release.
        if let Err(why) = super::memory::release_at_once() {
            log::info!("[econ-proof] position {position} proves with the app's decay time: {why}");
        }
        let row = run(&job, &ready, &native_since);
        if let Err(why) = super::memory::release_as_the_app_does() {
            log::error!("[econ-proof] after position {position} the decay time was not returned to the app's: {why}");
        }
        crate::host::post_event(PROOF_BUSY_TOPIC, &[0]);
        // The job's freed heap goes back to the system now, not at the next proof.
        if let Err(why) = super::memory::release_free() {
            log::info!("[econ-proof] after position {position} the free pages were not released: {why}");
        }
        native_since = meter::snapshot();
        let recorded = store::with(|s| s.record(&row));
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
}

fn run(job: &Job, ready: &Result<(), String>, native_since: &meter::Snapshot) -> MetricsRow {
    let native = meter::snapshot().since(native_since);
    let scope = meter::proof_scope(job.position);
    let before = meter::snapshot();
    log::info!("[econ-proof] job-start position={}", job.position);
    let mut row = match ready {
        Ok(()) => prove(job),
        Err(why) => {
            let mut row = MetricsRow::new("unknown", job.position);
            row.reason = format!("the engines are not the pinned ones: {why}");
            row
        }
    };
    row.reads = meter::snapshot().since(&before);
    drop(scope);
    row.native = native;
    row
}

/// The position's objects as this device froze them.
struct Own {
    claim: Vec<u8>,
    manifest: Vec<u8>,
    witness: Vec<u8>,
    witness_decoded: dsm::economic::witness::EconomicTransitionWitness,
    successor: Vec<u8>,
    authority: Vec<u8>,
    root: D32,
    root_prev: D32,
}

fn artifact(namespace: dsm::crypto::domain::TaggedHashDomain<'static>, inner: &D32, what: &str) -> Result<Vec<u8>, String> {
    let key = crate::sdk::economic_registers::immutable_object_key_for_inner(namespace, inner);
    crate::storage::client_db::frozen_publication_artifact::get_artifact(&key)
        .map_err(|e| format!("{what}: {e}"))?
        .map(|a| a.payload)
        .ok_or(format!("{what} is not frozen on this device"))
}

fn single_root(position: u64) -> Result<(D32, D32), String> {
    match crate::storage::client_db::economic_lineage::get_admitted_at(position)
        .map_err(|e| format!("the admitted position {position}: {e}"))?
    {
        Some(AdmittedEconomicPosition::SingleRoot { economic_root, claim_ref, .. }) => Ok((economic_root, claim_ref)),
        Some(_) => Err(format!("position {position} is a conditional position, which the carry does not cover")),
        None => Err(format!("this device admitted nothing at {position}")),
    }
}

fn own_position(position: u64) -> Result<Own, String> {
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
        Some(prev) => single_root(prev)?.0,
    };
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
    Ok(Own { claim, manifest, witness, witness_decoded, successor, authority, root, root_prev })
}

fn network_and_set() -> Result<(Vec<u8>, D32, crate::sdk::storage_set::StorageSet), String> {
    let network = crate::sdk::economic_admission_flow::committed_network_id().map_err(|e| format!("the network: {e}"))?;
    let set = crate::sdk::storage_set::canonical_set(&network).map_err(|e| format!("the register set: {e}"))?;
    Ok((network, set.id(), set))
}

fn parent_carry(position: u64) -> Result<Option<Node>, String> {
    let prev = position.checked_sub(1).ok_or("position 0 has no step")?;
    if prev == 0 {
        return Ok(None);
    }
    let Some(bytes) = store::with(|s| s.carry_at(prev))? else {
        let row = match store::with(|s| s.last_row(prev))? {
            Some((role, verdict, reason)) => format!("its row: {role} {verdict} {reason}"),
            None => "no row: the benchmark did not work on it in this build".into(),
        };
        return Err(format!("no carry at the parent position {prev} ({row}): every later carry rests on it"));
    };
    engine::decode_node(&bytes).map(Some)
}

fn history_for(position: u64) -> Result<Vec<D32>, String> {
    if position == 1 {
        return Ok(history::first());
    }
    let bytes = store::with(|s| s.history_for(position))?.ok_or(format!("no history witness for position {position}"))?;
    history::from_bytes(&bytes)
}

/// Keeps this device's checked carry at `position` and the history witness for the next.
fn keep(position: u64, kind: &str, carry: &Node, witness: &[D32], s: &econ_aggregation::EconomicStatement) -> Result<u64, String> {
    let node = engine::encode_node(carry)?;
    let next = history::next(witness, &history::entry_of(s))?;
    store::with(|st| st.put_carry(position, kind, &node, &history::to_bytes(&next)))?;
    Ok(node.len() as u64)
}

fn prove(job: &Job) -> MetricsRow {
    let position = job.position;
    let own = match own_position(position) {
        Ok(own) => own,
        Err(why) => {
            let mut row = MetricsRow::new("unknown", position);
            row.reason = why;
            return row;
        }
    };
    let sources = &own.witness_decoded.credit_sources;
    if sources.len() > 1 {
        return uncovered(position, format!("a position with {} credit sources", sources.len()));
    }
    match sources.first().cloned() {
        None => match transfer_debit(job, &own) {
            Ok(()) => debit(job, own),
            Err(why) => uncovered(position, format!("no credit source and not a transfer debit ({why})")),
        },
        Some(CreditSource::ValidatedPeerDebit(src)) => credit(job, own, src.peer_genesis, src.peer_devid, src.peer_economic_position),
        Some(CreditSource::NativeReserveRelease(src)) => faucet(job, own, &src),
        Some(other) => uncovered(position, format!("a credit source of class {:#06x}", other.class())),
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

/// Whether the position is a transfer debit as Core produced it (its decoding, without its signatures).
fn transfer_debit(job: &Job, own: &Own) -> Result<(), String> {
    let (network, _, _) = network_and_set()?;
    let raw = raw_step(job, own, network);
    econ_vault_step::econ::debit_step_unsigned(&raw.inputs()?).map(|_| ()).map_err(|e| format!("Core's debit: {e:?}"))
}

fn raw_step(job: &Job, own: &Own, network: Vec<u8>) -> RawStep {
    RawStep {
        network,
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

fn native_own(job: &Job, own: &Own, set_id: D32) -> NativeOwn {
    NativeOwn {
        set_id,
        genesis: job.genesis,
        device: job.device,
        position: job.position,
        root: own.root,
        claim_entry: dsm::storage_cell::entry_digest(&own.claim),
    }
}

fn debit(job: &Job, own: Own) -> MetricsRow {
    let position = job.position;
    let mut row = MetricsRow::new("payer", position);
    let mut rec = Recorder::new(format!("payer position={position}"));
    let outcome = (|| -> Result<(), String> {
        let (network, set_id, set) = network_and_set()?;
        let parent = parent_carry(position)?.ok_or("a debit at the register's first position")?;
        let witness = history_for(position)?;
        let raw = raw_step(job, &own, network);
        // The debit's objects go out now, beside the proving: the payee proves its credit step and merge from them
        // while this device proves the carry.
        let objects = bind::encode_objects(&raw)?;
        let objects_len = objects.len();
        let objects_at = transport::objects_locator(&job.genesis, &job.device, position);
        let objects_set = set.clone();
        let objects_out =
            job.runtime.spawn(async move { transport::publish_objects(&objects_set, &objects_at, &objects).await });
        let carry = engine::prove_debit(&raw, &parent, &witness, &mut rec)?;
        let s = own_check(&carry, &native_own(job, &own, set_id), "payer", &mut row)?;
        row.carry_bytes = keep(position, "debit", &carry, &witness, &s)?;
        let record = bind::encode_carry(&carry)?;
        row.bundle_bytes = (objects_len + record.len()) as u64;
        let locator = transport::locator(&job.genesis, &job.device, position);
        let published = job
            .runtime
            .block_on(transport::publish(&set, &locator, &record))
            .map_err(|e| format!("publishing the carry: {e}"))?;
        let objects_published = job
            .runtime
            .block_on(objects_out)
            .map_err(|e| format!("publishing the debit's objects: {e}"))?
            .map_err(|e| format!("publishing the debit's objects: {e}"))?;
        log::info!(
            "[econ-proof] published position={position} members_took_object={} members_took_index={} objects_took_object={} objects_took_index={}",
            published.took_object,
            published.took_index,
            objects_published.took_object,
            objects_published.took_index
        );
        if published.took_object == 0
            || published.took_index == 0
            || objects_published.took_object == 0
            || objects_published.took_index == 0
        {
            return Err("no member took the carry, the debit's objects or an index entry".into());
        }
        Ok(())
    })();
    row.stages = rec.stages;
    settle(&mut row, outcome);
    row
}

fn credit(job: &Job, own: Own, payer_genesis: D32, payer_device: D32, payer_position: u64) -> MetricsRow {
    let position = job.position;
    let mut row = MetricsRow::new("payee", position);
    row.peer_device = Some(payer_device);
    row.peer_position = Some(payer_position);
    let mut rec = Recorder::new(format!("payee position={position}"));
    let outcome = (|| -> Result<(), String> {
        let (network, set_id, set) = network_and_set()?;
        // This device's own parent carry first: without it no credit carry can be made, whatever the payer published.
        let parent = parent_carry(position)?;
        let witness = history_for(position)?;
        let (root, claim_ref) = kept_payer_state(&payer_genesis, &payer_device, payer_position)?;
        let native = NativeDebit { network, set_id, genesis: payer_genesis, device: payer_device, position: payer_position, root, claim_ref };
        let objects_at = transport::objects_locator(&payer_genesis, &payer_device, payer_position);
        log::info!("[econ-proof] fetch-start payee position={position} payer_position={payer_position}");
        let (payer_debit, objects_len) = fetch_bound(
            &mut row,
            || job.runtime.block_on(transport::objects_candidates(&set, &objects_at)),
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
            if let Some(record) = crate::sdk::payer_carries::accepted(&payer_genesis, &payer_device, payer_position) {
                let (carry, _) = bind::decode_carry(&record)?;
                row.payer_carry_verified = Some(Check::Held);
                carry_len = record.len();
                log::info!("[econ-proof] payee position={position} extends the carry Core accepted");
                return Ok(carry);
            }
            log::info!("[econ-proof] carry-wait-start payee position={position}");
            let (carry, len) = fetch_bound(
                &mut row,
                || job.runtime.block_on(transport::candidates(&set, &locator)),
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
        let s = own_check(&carry, &native_own(job, &own, set_id), "payee", &mut row)?;
        row.carry_bytes = keep(position, "credit", &carry, &witness, &s)?;
        Ok(())
    })();
    row.stages = rec.stages;
    settle(&mut row, outcome);
    row
}

// ── A faucet claim ──────────────────────────────────────────────────────────

fn faucet(job: &Job, own: Own, src: &CreditSourceNativeReserveRelease) -> MetricsRow {
    let position = job.position;
    let mut row = MetricsRow::new("faucet", position);
    let mut rec = Recorder::new(format!("faucet position={position}"));
    let outcome = (|| -> Result<(), String> {
        let (network, set_id, set) = network_and_set()?;
        let g = src.generation;
        let top = g.checked_sub(1).ok_or("a release at generation 0")?;
        let r0 = crate::sdk::native_reserve::genesis_state(&network).map_err(|e| format!("R_0: {e}"))?;
        if r0.storage_set_id() != &set_id {
            return Err("R_0 commits another register set than the wallet's".into());
        }
        // The newest published reserve carry below the claim's generation, authenticated as DSM's; R_0 if none is
        // published and R_0 is within reach.
        let base = reserve_base(job, &set, &set_id, &r0, top, &mut row)?;
        let (mut parent, mut siblings, mut step, from) = match base {
            None => (None, history::first(), *r0.predecessor(), 0),
            Some((node, c, siblings)) => (Some(node), siblings, c.step, c.generation),
        };
        log::info!("[econ-proof] reserve faucet position={position} generation={g} extends generation {from}");
        // Forward only: each next release as Core reads it final at its parent's successor cell.
        let mut release_g = Vec::new();
        for n in from.saturating_add(1)..=g {
            let state = r0.at_generation(n - 1, step).map_err(|e| format!("R_{}: {e}", n - 1))?;
            let (release, child) = final_successor(&job.runtime, &set, &state, n - 1)?;
            let envelope = release.envelope_bytes;
            if n == g && dsm::economic::native_reserve::release_evidence_addr(&envelope) != src.release_evidence_addr {
                return Err(format!("the release final at generation {g} is not the one this claim names"));
            }
            let rc = engine::extend_reserve(parent.as_ref(), &envelope, &siblings, &mut rec)?;
            let c = engine::reserve_carry_of(&rc)?;
            if (c.generation, c.root, c.step) != (n, child.root(), *child.predecessor()) {
                return Err(format!("RC_{n} is not the reserve state Core read at generation {n}"));
            }
            let next = history::next(&siblings, &c.entry())?;
            let bundle = transport::encode_reserve_bundle(&transport::ReserveBundle { carry: rc.clone(), siblings: next.clone() })?;
            let published = job
                .runtime
                .block_on(transport::publish_reserve(&set, &set_id, n, &bundle))
                .map_err(|e| format!("publishing RC_{n}: {e}"))?;
            log::info!(
                "[econ-proof] reserve published generation={n} bytes={} members_took_object={} members_took_index={}",
                bundle.len(),
                published.took_object,
                published.took_index
            );
            if published.took_object == 0 || published.took_index == 0 {
                return Err(format!("no member took RC_{n} or its index entry"));
            }
            parent = Some(rc);
            siblings = next;
            step = c.step;
            if n == g {
                release_g = envelope;
            }
        }
        let reserve = parent.ok_or("no reserve carry at the claim's generation")?;
        let witness = history_for(position)?;
        let raw = raw_step(job, &own, network);
        let carry = engine::prove_faucet(&raw, &release_g, &reserve, &witness, &mut rec)?;
        let s = own_check(&carry, &native_own(job, &own, set_id), "faucet", &mut row)?;
        row.carry_bytes = keep(position, "faucet", &carry, &witness, &s)?;
        Ok(())
    })();
    row.stages = rec.stages;
    settle(&mut row, outcome);
    row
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

fn read_cell(runtime: &tokio::runtime::Handle, set: &crate::sdk::storage_set::StorageSet, state: &NativeReserveState) -> ReserveCell {
    match runtime.block_on(crate::sdk::native_reserve::read_successor(set, state)) {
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
    runtime: &tokio::runtime::Handle,
    set: &crate::sdk::storage_set::StorageSet,
    state: &NativeReserveState,
    generation: u64,
) -> Result<(VerifiedRelease, NativeReserveState), String> {
    let mut last = String::new();
    for attempt in 1..=RESERVE_READ_ATTEMPTS {
        match runtime.block_on(crate::sdk::native_reserve::read_successor(set, state)) {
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
            match authenticate_reserve(&job.runtime, set, set_id, r0, &b.carry) {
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
    runtime: &tokio::runtime::Handle,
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
        let (p, h) = (read_cell(runtime, set, &parent), read_cell(runtime, set, &head));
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

fn settle(row: &mut MetricsRow, outcome: Result<(), String>) {
    match outcome {
        Ok(()) => row.verdict = Verdict::Pass,
        Err(why) => {
            row.verdict = Verdict::Fail;
            row.reason = why;
        }
    }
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
    row: &mut MetricsRow,
    read: impl Fn() -> Result<transport::Found<T>, dsm::types::error::DsmError>,
    mut bind: impl FnMut(&T, &mut MetricsRow) -> Result<R, String>,
) -> Result<(R, usize), String> {
    let mut reasons: Vec<String> = Vec::new();
    for attempt in 1..=FETCH_ATTEMPTS {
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
