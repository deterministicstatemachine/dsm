// SPDX-License-Identifier: MIT OR Apache-2.0

//! The econ-proof prover thread: one job per admitted position, in order, each after Core admitted it.
//!
//! - A debit (a transfer this device paid): prove its carry from the parent carry, check it against the native
//!   post-state, keep it, publish the bundle under the payer's locator.
//! - A credit (a peer's debit this device received): read the payer's bundle under its locator (a bounded wait),
//!   bind it to the debit Core accepted, prove this device's own carry from it, check it against the native post-state,
//!   keep it.
//! - A faucet claim: the reserve-lineage carry is not wired here yet; the row says so.
//!
//! Whatever a job comes to, native acceptance already happened and is untouched. A job that cannot finish records a
//! FAIL with its reason, and every later carry of the register fails with it (each rests on its parent): nothing is
//! proven in place of what is missing.

use std::sync::mpsc;
use std::sync::Mutex;

use dsm::common::domain_tags as tags;
use dsm::economic::credit::CreditSource;
use dsm::economic::lineage::AdmittedEconomicPosition;

use super::bind::{self, NativeDebit, NativeOwn};
use super::engine::{self, Node, RawCredit, RawStep, Recorder, D32};
use super::store::{self, Check, MetricsRow, Verdict};
use super::{history, meter, transport};

/// The payee reads the payer's locator this many times at most, `FETCH_SPACING` apart, before it records the
/// payer's carry missing.
const FETCH_ATTEMPTS: u64 = 90;
const FETCH_SPACING: std::time::Duration = std::time::Duration::from_secs(2);

/// One admitted position of this device, and what the job needs of the device and the runtime.
pub struct Job {
    pub position: u64,
    pub genesis: D32,
    pub device: D32,
    pub runtime: tokio::runtime::Handle,
}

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
        let row = run(&job, &ready, &native_since);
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
    let scope = meter::proof_scope();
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
    let bytes = store::with(|s| s.carry_at(prev))?
        .ok_or(format!("no carry at the parent position {prev}: every later carry rests on it"))?;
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
    let source = own.witness_decoded.credit_sources.first().cloned();
    match source {
        None => debit(job, own),
        Some(CreditSource::ValidatedPeerDebit(src)) => credit(job, own, src.peer_genesis, src.peer_devid, src.peer_economic_position),
        Some(CreditSource::NativeReserveRelease(_)) => {
            let mut row = MetricsRow::new("faucet", position);
            let mut rec = Recorder::new(format!("faucet position={position}"));
            let raw = raw_step(job, &own, Vec::new());
            row.reason = match engine::prove_faucet(&raw, &[], &mut rec) {
                Ok(_) => "a faucet carry with no reserve carry wired".into(),
                Err(why) => why,
            };
            row
        }
        Some(other) => {
            let mut row = MetricsRow::new("unknown", position);
            row.reason = format!("a credit source the carry does not cover (class {:#06x})", other.class());
            row
        }
    }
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
        let carry = engine::prove_debit(&raw, &parent, &witness, &mut rec)?;
        let s = own_check(&carry, &native_own(job, &own, set_id), "payer", &mut row)?;
        row.carry_bytes = keep(position, "debit", &carry, &witness, &s)?;
        let bundle = bind::encode_bundle(&carry, &raw)?;
        row.bundle_bytes = bundle.len() as u64;
        let locator = transport::locator(&job.genesis, &job.device, position);
        let published = job
            .runtime
            .block_on(transport::publish(&set, &locator, &bundle))
            .map_err(|e| format!("publishing the bundle: {e}"))?;
        log::info!(
            "[econ-proof] published position={position} members_took_object={} members_took_index={}",
            published.took_object,
            published.took_index
        );
        if published.took_object == 0 || published.took_index == 0 {
            return Err("no member took the bundle or its index entry".into());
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
        let locator = transport::locator(&payer_genesis, &payer_device, payer_position);
        log::info!("[econ-proof] fetch-start payee position={position} payer_position={payer_position}");
        let (bundle, payer_debit) = fetch_bound(job, &set, &locator, &native, &mut row)?;
        log::info!("[econ-proof] fetch-end payee position={position} attempts={}", row.fetch_attempts);
        row.bundle_bytes = bundle.1 as u64;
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
        let carry = engine::prove_credit(&raw, &payer_debit, &bundle.0.carry, parent.as_ref(), &witness, &mut rec)?;
        let s = own_check(&carry, &native_own(job, &own, set_id), "payee", &mut row)?;
        row.carry_bytes = keep(position, "credit", &carry, &witness, &s)?;
        Ok(())
    })();
    row.stages = rec.stages;
    settle(&mut row, outcome);
    row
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

/// The payer's bundle bound to the native debit: the first candidate under the locator that binds, read up to
/// `FETCH_ATTEMPTS` times. Missing, late or unbound, the job fails with every candidate's reason.
fn fetch_bound(
    job: &Job,
    set: &crate::sdk::storage_set::StorageSet,
    locator: &D32,
    native: &NativeDebit,
    row: &mut MetricsRow,
) -> Result<((bind::Bundle, usize), RawStep), String> {
    let mut reasons: Vec<String> = Vec::new();
    for attempt in 1..=FETCH_ATTEMPTS {
        row.fetch_attempts = attempt;
        match job.runtime.block_on(transport::candidates(set, locator)) {
            Ok(found) => {
                row.candidates_read += found.read as u64;
                reasons.extend(found.passed_over);
                for (bundle, size) in found.bundles {
                    log::info!("[econ-proof] check-start payee position={} payer-carry", job.position);
                    let checked = bind::check_payer_bundle(&bundle, native);
                    log::info!("[econ-proof] check-end payee position={} payer-carry", job.position);
                    row.payer_carry_verified = Some(Check::of(&checked));
                    match checked {
                        Ok(debit) => return Ok(((bundle, size), debit)),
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
        format!("the payer's carry is missing: nothing under its locator after {FETCH_ATTEMPTS} reads")
    } else {
        format!("no bound payer carry after {FETCH_ATTEMPTS} reads: {}", reasons.join("; "))
    })
}
