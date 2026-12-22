// SPDX-License-Identifier: Apache-2.0
//! Stages 6 to 8 and 10 of §31, rebuild step R13: the fulfillment through the
//! one Core transition, and the resolved position into the validated lineage
//! through `advance_resolved`.
//!
//! `SofiFulfill` (36) rides the generalized admission seam like every other
//! value-bearing operation: a `SofiFulfillment` admission is prepared for
//! position `q`, attached to the head, and `DeviceState::advance` refuses the
//! operation without it. That admission is the fence: it engages the moment
//! local acceptance is durable and stands until the route resolves — it is
//! not finished by this device's own action (there is no witness to freeze
//! and no root to register) but by facts that arrive at storage, which
//! [`resolve_pending_position`] reads. While it stands, nothing descends
//! from `q` and no economic write advances.
//!
//! What resolution installs comes from Core alone: the ladder's answer over
//! raw reads (R12), and `advance_resolved`, which recomputes `C_q` from `P`
//! and `F` and never reads it out of a register, checks the parent claim
//! against the one this device itself registered at `p`, and selects the
//! root — `P.R_realize` for Realized, the predecessor's for Void. The leaves
//! that form the installed root are Core's too
//! (`ResolvedAdvance::installed_leaves`): the states `T°` writes, bound to the
//! values it states, put into this device's cache, and refused unless the
//! whole cache recomputes exactly that root. This module writes them and
//! computes no root of its own (SoFi §2.1).
use std::collections::BTreeMap;

use dsm::economic::admission::{
    dsm_operation_digest, AcceptedAdmissionCoords, PendingAdmissionKind, PendingEconomicAdmission,
};
use dsm::economic::lineage::{AdmittedEconomicPosition, ValidatedEconomicRoot};
use dsm::economic::register::read_root_cell;
use dsm::route_chain::{CellReading, ChainState, Missing as CellMissing};
use dsm::sofi::conformance::ConformanceMissing;
use dsm::sofi::derive;
use dsm::sofi::facts::{Established, NotEstablished};
use dsm::sofi::lineage::{advance_resolved, descendant_fence, AdvanceError};
use dsm::sofi::publication::Publication;
use dsm::sofi::registration::Registration;
use dsm::sofi::resolution::{PositionEffect, Resolution};
use dsm::sofi::resolve::{AcceptedGeneses, Acquired, SofiReads as _};
use dsm::sofi::storage::Resolved;
use dsm::sofi::validation::trader_balance_changes;
use dsm::sofi::wire::{
    next_position, ParentClaimRef, SettlementBody, SettlementPreimage, TraderFulfillmentBody,
    TraderPrecommitBody, ValidationRef,
};
use dsm::types::device_state::RelationshipChainState;
use dsm::types::error::DsmError;
use dsm::types::operations::Operation;

use crate::sdk::core_sdk::CoreSDK;
use crate::sdk::realized_records::{record_realized, Moved, Realized};
use crate::sdk::economic_admission_flow::validated_root_or_activate;
use crate::sdk::route_seats::{read_cell_kept, root_claim_final, AtLeader, NodeSeats};
use crate::sdk::sofi_exercise::{write_exercise, LegWrite};
use crate::sdk::sofi_publish::{fetch_fulfillment, fetch_precommit, fetch_preimage};
use crate::sdk::sofi_reads::{verifier_error, KeptReadings, LiveSofiReads, VerifierContext};
use crate::sdk::sofi_register::{
    install_fulfillment, position_cells, InstallError, InstallRequest, Installed,
};
use crate::sdk::storage_set::StorageSet;
use dsm::sofi::resolution::{Incomplete, VaultChain};
use crate::storage::client_db::economic_lineage;

type D32 = [u8; 32];

fn refuse(what: impl std::fmt::Display) -> DsmError {
    DsmError::invalid_operation(format!("sofi advance: {what}"))
}

fn storage(what: &str, e: impl std::fmt::Display) -> DsmError {
    DsmError::storage(format!("sofi advance: {what}: {e}"), None::<std::io::Error>)
}

/// What the trader holds once `build_fulfillment` returned and `m_F`, the
/// trade's one signature (SoFi Amendment S40), is signed: the objects `publish_produced` published, and the exact
/// bytes it alone holds for the closure references that are its own.
#[derive(Debug, Clone, Copy)]
pub struct FulfillRequest<'a> {
    pub precommit: &'a TraderPrecommitBody,
    pub preimage: &'a SettlementPreimage,
    pub fulfillment: &'a TraderFulfillmentBody,
    pub fulfillment_signature: &'a [u8],
    pub own_objects: &'a BTreeMap<ValidationRef, Vec<u8>>,
}

/// The fulfillment's transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fulfilled {
    /// `q`, the position the fulfillment holds under its conditional claim.
    pub position: u64,
    pub fulfillment_id: D32,
}

/// Stages 7 and 8, written from what storage holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completed {
    pub position: u64,
    pub fulfillment_id: D32,
    /// Stage 7: the pair at the leader of `s(q)` (R9).
    pub installed: Installed,
    /// Stage 8: the exercise at every leg's key (R11).
    pub exercise: Vec<LegWrite>,
}

/// What [`complete_pending_fulfillment`] did for the pending position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completion {
    /// The pair reached the leader of `s(q)` and the exercise the leader of
    /// every leg's key.
    Written(Box<Completed>),
    /// The network did not take a write, or did not establish an object a
    /// stage reads, this pass. The position stays pending and fenced and
    /// nothing negative is recorded (Amendment S3, storage §3): the next
    /// `sofi.resolve` runs the stages again from what storage holds.
    NotTaken { position: u64, why: NotTaken },
}

/// The network's status when stages 7 and 8 could not be written: never a
/// refusal, which is an error, and never a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTaken {
    /// The pending `F`, its `P` or its `P(E)` — the named one — could not be
    /// read back: the scan did not establish the object's bytes.
    Unavailable(&'static str),
    /// Evidence conformance needs is not in hand after the acquisition
    /// rounds (rule T5).
    Evidence(Vec<ConformanceMissing>),
    /// The leader of `s(q)` did not answer with the pair's links.
    PairLeaderUnreached,
    /// The leader of a leg's key did not answer with the exercise's link, at
    /// these vaults.
    LegLeaderUnreached(Vec<D32>),
    /// The proof the exercise carries is not made this pass: the record of
    /// a leg's parent, or the route's evidence, is not in hand. A key the
    /// position lost needs no exercise; the ladder reads it so.
    LegProofNotInHand(String),
}

/// The acceptance coordinates of a fulfillment's admission: what the durable
/// pending row carries for a position whose claim is CONDITIONAL.
///
/// A resolved position's root enters the lineage through `advance_resolved`
/// and nowhere else, so until then the device's economic root is the
/// predecessor's — the root Void keeps and Realized leaves for `R_realize`.
/// That is what `post_economic_root` records here; nothing about it is a
/// selection. The accepted substrate is `F`'s own published object and the
/// manifest of what the position commits is `P`'s: both are content
/// addresses a verifier fetches (R8), not something this device asserts.
fn fulfillment_acceptance_coords(
    chain_state: &RelationshipChainState,
    predecessor_root: D32,
    fulfillment_addr: D32,
    precommit_addr: D32,
) -> AcceptedAdmissionCoords {
    AcceptedAdmissionCoords {
        post_economic_root: predecessor_root,
        accepted_substrate_addr: fulfillment_addr,
        admission_manifest_addr: precommit_addr,
        substrate: dsm::economic::admission::AcceptedSubstrateCoords::Successor {
            c_dsm_plus: chain_state.compute_chain_tip(),
            embedded_parent: chain_state.embedded_parent,
        },
    }
}

/// Stage 6 of §31: the trader's transition carrying `SofiFulfill` through the
/// one Core transition. The head advances with a `SofiFulfillment` admission
/// at `q` that fences the lineage until the route resolves. Stages 7 and 8 —
/// the install and the exercise — are written from what storage holds by
/// [`complete_pending_fulfillment`], for a device that just advanced and for
/// one that comes back after a crash alike.
///
/// Refused before anything is written unless `P` is built on exactly this
/// device's validated predecessor — its position and root — and names this
/// device.
pub async fn fulfill(
    core: &CoreSDK,
    set: &StorageSet,
    request: &FulfillRequest<'_>,
) -> Result<Fulfilled, DsmError> {
    // The admission this flow creates is its own until it returns; the sync
    // finishes it after, if it is held for resume (owner ruling, 2026-10-30).
    let _admission_handler = core.admission_handler();
    let precommit = request.precommit;
    let head = core
        .device_head()
        .ok_or_else(|| storage("device head", "none"))?;
    if let Some(pending) = head.pending_economic_admission() {
        return Err(refuse(format!(
            "a pending admission stands at position {}; finish or resolve it first",
            pending.economic_position
        )));
    }
    if *precommit.genesis() != head.genesis_digest() || *precommit.device_id() != head.devid() {
        return Err(refuse(
            "P names another trader than the device whose head advances",
        ));
    }
    // Stage 0: the predecessor is resolved (the fence is inside this read),
    // and P was built on exactly it.
    let validated = validated_root_or_activate(core)?;
    if precommit.position() != validated.economic_position()
        || *precommit.void_root() != validated.economic_root()
    {
        return Err(refuse(format!(
            "P is built on position {} at another root; the validated predecessor is position {}",
            precommit.position(),
            validated.economic_position()
        )));
    }
    let q = next_position(precommit.position()).map_err(refuse)?;
    if request.fulfillment.position() != q
        || *request.fulfillment.precommit_id() != derive::precommit_id(precommit)
    {
        return Err(refuse("F is not this P's fulfillment at p + 1"));
    }
    let fulfillment_id = derive::fulfillment_id(request.fulfillment);
    let operation = Operation::SofiFulfill {
        fulfillment_body: request.fulfillment.encode(),
        precommit_id: derive::precommit_id(precommit).to_vec(),
        signature: request.fulfillment_signature.to_vec(),
    };
    let prepared = PendingEconomicAdmission::prepared(
        PendingAdmissionKind::SofiFulfillment { fulfillment_id },
        q,
        validated.economic_root(),
        dsm_operation_digest(&operation.to_bytes()),
    );
    let fulfillment_addr = Publication::Fulfillment {
        body: request.fulfillment,
        signature: request.fulfillment_signature,
    }
    .address()
    .map_err(refuse)?;
    let precommit_addr = Publication::Precommit(precommit)
        .address()
        .map_err(refuse)?;
    let predecessor_root = validated.economic_root();
    // The transition: no balance delta — the claim it installs is
    // conditional, and the root a resolution selects enters through
    // `advance_resolved` (stage 10), never here.
    core.admitted_advance(
        operation,
        &[],
        prepared,
        |chain_state| {
            Ok((
                fulfillment_acceptance_coords(
                    chain_state,
                    predecessor_root,
                    fulfillment_addr,
                    precommit_addr,
                ),
                Vec::new(),
            ))
        },
        &set.id(),
        None,
    )?;
    Ok(Fulfilled {
        position: q,
        fulfillment_id,
    })
}

fn install_request<'a>(request: &FulfillRequest<'a>) -> InstallRequest<'a> {
    InstallRequest {
        precommit: request.precommit,
        preimage: request.preimage,
        fulfillment: request.fulfillment,
        fulfillment_signature: request.fulfillment_signature,
        own_objects: request.own_objects,
    }
}

/// This device as the verifier of its own position: its identity, and the
/// position it resolved itself.
struct OwnStanding {
    own: (D32, D32),
    admitted: AdmittedEconomicPosition,
}

impl OwnStanding {
    fn of(core: &CoreSDK, admitted: AdmittedEconomicPosition) -> Result<Self, DsmError> {
        let head = core
            .device_head()
            .ok_or_else(|| storage("device head", "none"))?;
        Ok(Self {
            own: (head.genesis_digest(), head.devid()),
            admitted,
        })
    }

    fn context<'a>(
        &'a self,
        set: &'a StorageSet,
        accepted: &AcceptedGeneses,
        kept: &KeptReadings,
    ) -> Result<VerifierContext<'a>, DsmError> {
        VerifierContext::sharing_kept(set, Some(self.own), Some(&self.admitted), accepted, kept)
    }
}

/// What an install that wrote nothing means: the network's status when the
/// leader did not answer or the evidence is not in hand, an error otherwise
/// — a position another claim took, a non-conforming `F`, an object without
/// canonical bytes, a member or this device's own store that could not be
/// read or written.
fn install_failure(e: InstallError) -> Result<NotTaken, DsmError> {
    match e {
        InstallError::LeaderUnreached => Ok(NotTaken::PairLeaderUnreached),
        InstallError::PositionTaken => Err(refuse(
            "install: another value is first at the leader of the position's pair: the \
             position went to it, and this fulfillment can never register there",
        )),
        InstallError::Unavailable(missing) => Ok(NotTaken::Evidence(missing)),
        InstallError::NotConforming(why) => Err(refuse(format!("install: {why:?}"))),
        InstallError::Wire(e) => Err(refuse(format!("install: {e:?}"))),
        InstallError::Storage(e) => Err(storage("install", e)),
    }
}

/// Stage 7: the pair at `s(q)`, conformance first (R9). Idempotent at the
/// members, which keep what they are given.
async fn install_pair(
    ctx: &VerifierContext<'_>,
    set: &StorageSet,
    request: &FulfillRequest<'_>,
    evidence: &dsm::sofi::conformance::ConformanceEvidence,
) -> Result<Result<Installed, NotTaken>, DsmError> {
    match install_fulfillment(&ctx.verifier(), set, &install_request(request), evidence).await {
        Ok(installed) => Ok(Ok(installed)),
        Err(e) => install_failure(e).map(Err),
    }
}

/// The proof record of each leg of a swap, in `P`'s leg order: each
/// extended from the proof accepted with the vault's state at the leg's
/// parent root, as `verifier` established it from the accepted genesis,
/// before anything of the trade is written. The exercise carries them, and
/// there is no trade without them (SoFi Amendment S36): a swap, a close or a
/// release, each of which changes the vault's authenticated state. The
/// trade's own stage 8 reads why they are not made ([`exercise_legs`]).
#[cfg(test)]
pub(crate) fn leg_records<R: dsm::sofi::resolve::SofiReads + ?Sized>(
    verifier: &dsm::sofi::resolve::Verifier<'_, R>,
    objects: &dsm::sofi::resolve::ExerciseObjects<'_>,
) -> Result<dsm::sofi::vault_proof::LegRecords, DsmError> {
    let missing = |why| storage("the trader's proof at the position before", why);
    let parent = crate::sdk::econ_proof::trader::OwnParent::of(objects.fulfillment.position())
        .and_then(|own| own.wait())
        .map_err(missing)?;
    let trader = dsm::sofi::vault_proof::TraderSide::of(objects, objects.own_objects)
        .map_err(|why| refuse(format!("the exercise's proof: {why}; nothing written")))?;
    verifier
        .leg_records(objects, &trader, &parent)
        .map_err(verifier_error)?
        .map_err(|why| refuse(format!("the exercise's proof: {why}; nothing written")))
}

/// The record of each leg of a fulfillment and the one proof of them all and
/// of this trader's position (SoFi Amendments S45, S48), being
/// made on a thread of its own once `F` is signed. It extends the trader's own
/// proof at the position before, which it waits for where that is still being
/// made; everything else it reads is read before it starts
/// ([`dsm::sofi::resolve::Verifier::leg_steps`]), so the stages between the
/// start and the exercise (publishing `F`, the transition, the registration
/// pair) run while it is made, and the exercise waits only for what is left
/// of it. The proof and the records are the same ones stage 8 makes when it
/// makes them itself.
pub(crate) struct LegProofs(
    tokio::task::JoinHandle<Result<dsm::sofi::vault_proof::LegRecords, DsmError>>,
);

impl LegProofs {
    /// Start the proof of `objects`' legs, each from the vault at the leg's
    /// parent root as `verifier` established it. The inner `Err` says why
    /// it is not started: nothing is proven then.
    pub(crate) fn start<R: dsm::sofi::resolve::SofiReads + ?Sized>(
        verifier: &dsm::sofi::resolve::Verifier<'_, R>,
        objects: &dsm::sofi::resolve::ExerciseObjects<'_>,
    ) -> Result<Result<Self, dsm::sofi::resolve::LegProofMissing>, DsmError> {
        match verifier.leg_steps(objects).map_err(verifier_error)? {
            Ok(steps) => Self::proving(steps, objects, own_parent(objects)?).map(Ok),
            Err(why) => Ok(Err(why)),
        }
    }

    /// [`Self::start`] ahead of stage 8, while `F` is published and
    /// registered: over `validated` where the caller holds the evidence its
    /// draft was checked on. `None`, the reason logged, when it cannot start
    /// yet; stage 8 then starts it, and says why it is not made. A fulfillment
    /// that is then not published leaves a proof nothing carries.
    pub(crate) fn start_ahead<R: dsm::sofi::resolve::SofiReads + ?Sized>(
        verifier: &dsm::sofi::resolve::Verifier<'_, R>,
        objects: &dsm::sofi::resolve::ExerciseObjects<'_>,
        validated: Option<&dsm::sofi::validation::Evidence>,
    ) -> Result<Option<Self>, DsmError> {
        let parent = own_parent(objects)?;
        if let Some(why) = parent
            .not_coming()
            .map_err(|e| storage("the trader's proof at the position before", e))?
        {
            log::info!("[sofi] position: its proof is not started ahead of the exercise: {why}");
            return Ok(None);
        }
        let steps = match validated {
            Some(validated) => verifier.leg_steps_over(
                objects.precommit,
                objects.preimage,
                objects.fulfillment,
                validated,
            ),
            None => verifier.leg_steps(objects),
        };
        match steps.map_err(verifier_error)? {
            Ok(steps) => Self::proving(steps, objects, parent).map(Some),
            Err(why) => {
                log::info!(
                    "[sofi] position: its proof is not started ahead of the exercise: {why}"
                );
                Ok(None)
            }
        }
    }

    /// `steps` and this trader's side of `objects`, being proven on a thread
    /// of their own over `parent`, in the process's one turn to prove. The
    /// turn is taken once `parent` is made, which takes it too.
    fn proving(
        steps: dsm::sofi::vault_proof::LegSteps,
        objects: &dsm::sofi::resolve::ExerciseObjects<'_>,
        parent: crate::sdk::econ_proof::trader::OwnParent,
    ) -> Result<Self, DsmError> {
        let trader = dsm::sofi::vault_proof::TraderSide::of(objects, objects.own_objects)
            .map_err(|why| refuse(format!("the exercise's proof: {why}; nothing written")))?;
        let busy = crate::sdk::proving::Busy::start();
        let stopped = |e| storage("the exercise's proof", e);
        Ok(Self(tokio::spawn(async move {
            let parent = tokio::task::spawn_blocking(move || parent.wait())
                .await
                .map_err(stopped)?
                .map_err(|why| storage("the trader's proof at the position before", why))?;
            let one = crate::sdk::proving::TURN.lock().await;
            tokio::task::spawn_blocking(move || {
                let _one = one;
                let _busy = busy;
                steps.prove(&trader, &parent)
            })
            .await
            .map_err(stopped)?
            .map_err(|why| refuse(format!("the exercise's proof: {why}; nothing written")))
        })))
    }

    /// The records and their proof, once it is made.
    async fn records(self) -> Result<dsm::sofi::vault_proof::LegRecords, DsmError> {
        self.0
            .await
            .map_err(|stopped| storage("the exercise's proof", stopped))?
    }
}

/// This device's own proof before the trade `objects` are.
fn own_parent(
    objects: &dsm::sofi::resolve::ExerciseObjects<'_>,
) -> Result<crate::sdk::econ_proof::trader::OwnParent, DsmError> {
    crate::sdk::econ_proof::trader::OwnParent::of(objects.fulfillment.position())
        .map_err(|e| storage("the trader's proof at the position before", e))
}

/// Stage 8: the exercise, built over `evidence`, the evidence its
/// conformance was decided on, and carrying `F` and `P`, what the install
/// wrote at `K_root`, at every leg's key (R11, SoFi Amendment S40). Written
/// when the leader of every leg's key answered with its link. `proofs` are
/// the legs' proofs when they were started ahead of this stage; with none,
/// they are started here.
async fn exercise_legs(
    ctx: &VerifierContext<'_>,
    set: &StorageSet,
    request: &FulfillRequest<'_>,
    evidence: &dsm::sofi::conformance::ConformanceEvidence,
    proofs: Option<LegProofs>,
) -> Result<Result<Vec<LegWrite>, NotTaken>, DsmError> {
    let install = install_request(request);
    let objects = install.objects();
    let proofs = match proofs {
        Some(started) => started,
        None => match LegProofs::start(&ctx.verifier(), &objects)? {
            Ok(started) => started,
            Err(
                why @ (dsm::sofi::resolve::LegProofMissing::ParentNotEstablished { .. }
                | dsm::sofi::resolve::LegProofMissing::Evidence(..)),
            ) => return Ok(Err(NotTaken::LegProofNotInHand(why.to_string()))),
            Err(why @ dsm::sofi::resolve::LegProofMissing::NotProven(..)) => {
                return Err(refuse(format!(
                    "the exercise's proof: {why}; nothing written"
                )))
            }
        },
    };
    let records = proofs.records().await?;
    let exercise = dsm::sofi::exercise::exercise_from_objects(&objects, evidence, records)
        .map_err(|e| refuse(format!("the exercise: {e}")))?;
    let recognized = dsm::sofi::exercise::recognize_exercise(&exercise.encode())
        .ok_or_else(|| refuse("the exercise built here does not recognize"))?;
    let writes = write_exercise(set, &exercise, &recognized).await?;
    // A key another exercise is first at is decided for it: what that means
    // for this position is the ladder's, from the cells (stage 10). Only a
    // leader that did not answer leaves the stage to run again.
    let unreached: Vec<D32> = writes
        .iter()
        .filter(|write| write.leader == AtLeader::Unanswered)
        .map(|write| write.vault_id)
        .collect();
    if !unreached.is_empty() {
        return Ok(Err(NotTaken::LegLeaderUnreached(unreached)));
    }
    Ok(Ok(writes))
}

/// The pending fulfillment admission on the head, or why there is none.
fn pending_fulfillment(core: &CoreSDK) -> Result<(PendingEconomicAdmission, D32), DsmError> {
    let head = core
        .device_head()
        .ok_or_else(|| storage("device head", "none"))?;
    let pending = head
        .pending_economic_admission()
        .cloned()
        .ok_or_else(|| refuse("no pending admission: nothing to resolve"))?;
    match pending.kind {
        PendingAdmissionKind::SofiFulfillment { fulfillment_id } => Ok((pending, fulfillment_id)),
        PendingAdmissionKind::DsmBacked
        | PendingAdmissionKind::OfflineLoad { .. }
        | PendingAdmissionKind::OfflineUnload { .. }
        | PendingAdmissionKind::OfflineSettle { .. } => Err(refuse(format!(
            "the pending admission at position {} is not a SoFi fulfillment",
            pending.economic_position
        ))),
    }
}

/// The claim this device registered at `position`, in its exact envelope, when
/// it is the one `claim_ref` names.
fn own_single_root_claim(position: u64, claim_ref: &D32) -> Result<Option<Vec<u8>>, DsmError> {
    Ok(economic_lineage::get_frozen_root_claim(position)
        .map_err(|e| storage("frozen root claim", e))?
        .map(|(.., bytes)| bytes)
        .filter(|bytes| derive::claim_ref(bytes) == *claim_ref))
}

/// The one object of its own a trade's proof reads: the exact claim before the
/// trade, when `precommit` names a single-root one. A conditional one is read
/// by nothing in the proof.
pub(crate) fn own_parent_object(
    precommit: &TraderPrecommitBody,
) -> Result<BTreeMap<ValidationRef, Vec<u8>>, DsmError> {
    let reference = precommit.parent_reference();
    let ValidationRef::SingleRootClaim { claim_ref } = &reference else {
        return Ok(BTreeMap::new());
    };
    Ok(own_single_root_claim(precommit.position(), claim_ref)?
        .map(|bytes| (reference, bytes))
        .into_iter()
        .collect())
}

/// The closure objects only this trader holds exactly, from its own durable
/// state: the claim envelope it registered at `p` for a `SingleRootClaim`
/// naming that claim; a `ConditionalClaim` is the final bytes at `K_root` of
/// the position it names, which are storage's, read where that position's
/// cells are routed — by the root it was built on.
pub(crate) async fn own_closure_objects(
    set: &StorageSet,
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
) -> Result<BTreeMap<ValidationRef, Vec<u8>>, DsmError> {
    let mut own = BTreeMap::new();
    for reference in preimage.settlement().closure().refs() {
        match reference {
            ValidationRef::SingleRootClaim { claim_ref } => {
                if let Some(bytes) = own_single_root_claim(precommit.position(), claim_ref)? {
                    own.insert(*reference, bytes);
                }
            }
            ValidationRef::ConditionalClaim {
                genesis,
                device_id,
                position,
                ..
            } => {
                let Some(built_on) = own_root_before(genesis, device_id, *position).await? else {
                    continue;
                };
                if let Some(bytes) =
                    final_root_cell(set, genesis, device_id, *position, &built_on).await?
                {
                    own.insert(*reference, bytes);
                }
            }
            ValidationRef::ContentAddr { .. } | ValidationRef::Setup { .. } => {}
        }
    }
    Ok(own)
}

/// The root this device's position `position` was built on — the root its
/// position `position - 1` selected — which routes the cells of
/// `position` (`s(q)` from the parent root, as [`crate::sdk::sofi_register::cells_of`] routes `F.q` by
/// `P.void_root`). `None` when position `position - 1` selected no root or
/// was not admitted. The admitted head is read as this device admitted it; a
/// position before it is read one hop, Core's check of it from its own parent
/// (DSM Amendment A49). Where `position` is the head itself and the claim it
/// was admitted with is recorded, that claim's `P` states the root, and the
/// position before is not verified over again to route a read. It routes and
/// nothing more: whether the claim is final is the cell's.
async fn own_root_before(
    genesis: &D32,
    device_id: &D32,
    position: u64,
) -> Result<Option<D32>, DsmError> {
    let Some(before) = position.checked_sub(1) else {
        return Ok(None);
    };
    if before == 0 {
        return Ok(None);
    }
    if let Some(root) = root_the_head_was_built_on(position)? {
        return Ok(Some(root));
    }
    Ok(match crate::sdk::head_rows::own_position(before)? {
        crate::sdk::head_rows::OwnPosition::Head(admitted) => match admitted {
            AdmittedEconomicPosition::SingleRoot { economic_root, .. } => Some(economic_root),
            AdmittedEconomicPosition::ResolvedSofi { selected_root, .. } => Some(selected_root),
            AdmittedEconomicPosition::UnresolvedSofi { .. } => None,
        },
        crate::sdk::head_rows::OwnPosition::NotAdmitted => None,
        crate::sdk::head_rows::OwnPosition::BeforeHead => {
            match crate::sdk::economic_registers::own_root_one_hop(*genesis, *device_id, before)
                .await
            {
                Ok((root, _)) => Some(root.economic_root()),
                Err(dsm::economic::provenance::PeerLineageFailure::Unresolved(_)) => None,
                Err(e) => return Err(storage("the register at the position before", e)),
            }
        }
    })
}

/// The void root of the `P` this device's head was admitted with, when
/// `position` is that head and a resolved SoFi position. `None` for any other
/// position, and for a head whose claim this device did not record (a restored
/// wallet's). A recorded claim that is not the one admitted is an error.
fn root_the_head_was_built_on(position: u64) -> Result<Option<D32>, DsmError> {
    let crate::sdk::head_rows::OwnPosition::Head(AdmittedEconomicPosition::ResolvedSofi {
        claim_entry,
        ..
    }) = crate::sdk::head_rows::own_position(position)?
    else {
        return Ok(None);
    };
    let Some(held) = economic_lineage::get_resolved_claim(position)
        .map_err(|e| storage("the head's recorded claim", e))?
    else {
        return Ok(None);
    };
    if dsm::storage_cell::entry_digest(&held) != claim_entry {
        return Err(refuse(format!(
            "the claim recorded at position {position} is not the one admitted there"
        )));
    }
    let claim = dsm::sofi::wire::AuthorizedSofiResolutionClaim::decode(&held)
        .map_err(|e| refuse(format!("the claim recorded at position {position}: {e:?}")))?;
    let precommit = TraderPrecommitBody::decode(claim.precommit())
        .map_err(|e| refuse(format!("the P recorded at position {position}: {e:?}")))?;
    Ok(Some(*precommit.void_root()))
}

/// The bytes final at `K_root(position)` of `(genesis, device_id)`, routed
/// by `s(q)` from `parent_root`: the claim holding the cell whose chain is
/// Final. `None` while no claim is final there, or the reads do not decide
/// the cell yet — either way the final bytes are not in hand.
async fn final_root_cell(
    set: &StorageSet,
    genesis: &D32,
    device_id: &D32,
    position: u64,
    parent_root: &D32,
) -> Result<Option<Vec<u8>>, DsmError> {
    let cells = position_cells(set, genesis, device_id, position, parent_root)?;
    let seats = NodeSeats::new(set)?;
    // A claim final at K_root holds it for good: kept once read final.
    let evidence = read_cell_kept(
        &seats,
        cells.root().routed(),
        &cells.root().keeps(),
        |evidence| root_claim_final(cells.root(), evidence),
    )
    .await;
    Ok(match read_root_cell(cells.root(), &evidence) {
        Ok(CellReading::Held {
            value,
            state: ChainState::Final,
            ..
        }) => Some(value),
        Ok(CellReading::Held { .. } | CellReading::Open) => None,
        Err(missing) => {
            log::info!("[sofi advance] K_root({position}) is not decided yet: {missing:?}");
            None
        }
    })
}

/// The registered `F`, its `P` and `P(E)` for the pending position, from
/// storage: what a restarted device needs to finish or resolve without
/// having kept anything but the admission. `Err(name)` names the object the
/// scan could not establish this pass. An object the scan established absent
/// is a refusal: each was read back `Stored` before the transition, so a
/// network that has none of it contradicts this device's record.
async fn pending_objects(
    set: &StorageSet,
    fulfillment_id: &D32,
) -> Result<
    Result<
        (
            dsm::sofi::publication::Signed<TraderFulfillmentBody>,
            TraderPrecommitBody,
            SettlementPreimage,
        ),
        &'static str,
    >,
    DsmError,
> {
    let fulfillment = match fetch_fulfillment(set, fulfillment_id).await? {
        Resolved::Kept(fulfillment) => fulfillment,
        Resolved::Unavailable => return Ok(Err("fulfillment")),
        Resolved::None => {
            return Err(refuse(
                "the pending fulfillment is not Stored; nothing to finish from",
            ))
        }
    };
    let precommit = match fetch_precommit(set, fulfillment.body.precommit_id()).await? {
        Resolved::Kept(precommit) => precommit,
        Resolved::Unavailable => return Ok(Err("precommit")),
        Resolved::None => return Err(refuse("the pending fulfillment's P is not Stored")),
    };
    let preimage = match fetch_preimage(set, precommit.external_commitment()).await? {
        Resolved::Kept(preimage) => preimage,
        Resolved::Unavailable => return Ok(Err("preimage")),
        Resolved::None => return Err(refuse("the pending fulfillment's P(E) is not Stored")),
    };
    Ok(Ok((fulfillment, precommit, preimage)))
}

/// Stages 7 and 8 for the pending position, from what storage holds: the
/// device that just advanced and one that crashed after its transition write
/// their install and exercise here alike.
///
/// A stage the network did not take is [`Completion::NotTaken`], never an
/// error and never a verdict; an error is a refusal — the fence, a
/// non-conforming `F`, an object the network established absent — or a read
/// or write that failed, and it is reported as what it is.
///
/// OWNER LOCAL, and the signature says so: it reads this device's head and
/// the admission on it, and it builds the exercise from the trader's OWN
/// closure objects. It is not the relay, whatever a passing device might
/// want — only the owning device may touch its own admission, fence, lineage
/// and leaf cache (owner ruling). What any device may do is carry
/// already-signed material to storage: `sofi_relay::{relay_fulfillment,
/// relay_exercise}`, which hold no `CoreSDK` and write nothing local.
pub async fn complete_pending_fulfillment(
    core: &CoreSDK,
    set: &StorageSet,
    accepted: &AcceptedGeneses,
    kept: &KeptReadings,
) -> Result<Completion, DsmError> {
    let (position, fulfillment_id, standing) = pending_fenced(core)?;
    parent_published(core, set, position).await?;
    let not_taken = |why: NotTaken| Ok(Completion::NotTaken { position, why });
    let (fulfillment, precommit, preimage) = match pending_objects(set, &fulfillment_id).await? {
        Ok(objects) => objects,
        Err(what) => return not_taken(NotTaken::Unavailable(what)),
    };
    let own = own_closure_objects(set, &precommit, &preimage).await?;
    let request = FulfillRequest {
        precommit: &precommit,
        preimage: &preimage,
        fulfillment: &fulfillment.body,
        fulfillment_signature: &fulfillment.signature,
        own_objects: &own,
    };
    let ctx = standing.context(set, accepted, kept)?;
    let evidence = match ctx
        .verifier()
        .acquire_conformance_evidence(&install_request(&request).objects())
        .map_err(verifier_error)?
    {
        Acquired::Complete(evidence) => evidence,
        Acquired::Exhausted(missing) => return not_taken(NotTaken::Evidence(missing)),
    };
    write_pair_and_exercise(
        &ctx,
        set,
        &request,
        &evidence,
        None,
        position,
        fulfillment_id,
    )
    .await
}

/// Stages 7 and 8 for the position this device just advanced, from what it
/// holds in hand: the objects it published and the evidence their
/// conformance was decided on before `F` was published. Nothing of them is
/// read again. `request` must be the pending position's own fulfillment.
pub(crate) async fn complete_fulfillment(
    core: &CoreSDK,
    set: &StorageSet,
    accepted: &AcceptedGeneses,
    kept: &KeptReadings,
    request: &FulfillRequest<'_>,
    evidence: &dsm::sofi::conformance::ConformanceEvidence,
    proofs: Option<LegProofs>,
) -> Result<Completion, DsmError> {
    let (position, fulfillment_id, standing) = pending_fenced(core)?;
    parent_published(core, set, position).await?;
    if derive::fulfillment_id(request.fulfillment) != fulfillment_id {
        return Err(refuse(
            "the fulfillment in hand is not the pending position's",
        ));
    }
    let ctx = standing.context(set, accepted, kept)?;
    write_pair_and_exercise(
        &ctx,
        set,
        request,
        evidence,
        proofs,
        position,
        fulfillment_id,
    )
    .await
}

/// No claim at `q` is submitted before the carry, the history witness and the
/// head rows at `q - 1` are published and read back (`econ_proof::gate`):
/// `K_root(q)` takes `C_q` at the install, the trade's claim.
async fn parent_published(core: &CoreSDK, set: &StorageSet, position: u64) -> Result<(), DsmError> {
    #[cfg(feature = "econ-proof")]
    crate::sdk::econ_proof::gate::parent_published(core, set, position)
        .await
        .map_err(|why| storage("the parent's carry", why))?;
    #[cfg(not(feature = "econ-proof"))]
    log::debug!("[sofi advance] no prover in this build: position {position} of {:?} on set {:?} is not gated", core.device_head().map(|h| h.devid()), set.id());
    Ok(())
}

/// The pending position, its fulfillment and this device's standing as its
/// verifier, behind THE FENCE: the pending position stands on the root its
/// resolved predecessor selected, or it is not finished.
fn pending_fenced(core: &CoreSDK) -> Result<(u64, D32, OwnStanding), DsmError> {
    let (pending, fulfillment_id) = pending_fulfillment(core)?;
    let admitted = economic_lineage::get_admitted()
        .map_err(|e| storage("load admitted", e))?
        .ok_or_else(|| refuse("no admitted predecessor for the pending position"))?;
    descendant_fence(admitted.predecessor_claim(), &pending.pre_economic_root)
        .map_err(|e| refuse(e.to_string()))?;
    Ok((
        pending.economic_position,
        fulfillment_id,
        OwnStanding::of(core, admitted)?,
    ))
}

/// The install and the exercise over `evidence`, the evidence `F`'s
/// conformance is decided on: the install decides it, and the exercise
/// carries it.
async fn write_pair_and_exercise(
    ctx: &VerifierContext<'_>,
    set: &StorageSet,
    request: &FulfillRequest<'_>,
    evidence: &dsm::sofi::conformance::ConformanceEvidence,
    proofs: Option<LegProofs>,
    position: u64,
    fulfillment_id: D32,
) -> Result<Completion, DsmError> {
    let not_taken = |why: NotTaken| Ok(Completion::NotTaken { position, why });
    let installed = match install_pair(ctx, set, request, evidence).await? {
        Ok(installed) => installed,
        Err(why) => return not_taken(why),
    };
    let exercise = match exercise_legs(ctx, set, request, evidence, proofs).await? {
        Ok(exercise) => exercise,
        Err(why) => return not_taken(why),
    };
    Ok(Completion::Written(Box::new(Completed {
        position,
        fulfillment_id,
        installed,
        exercise,
    })))
}

/// Why the pending position is not resolved yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotResolved {
    /// The position pair's reads do not decide registration yet.
    Registration(CellMissing),
    /// `F` is not registered at `q` yet.
    NotRegistered,
    /// `F`'s `P` is not `Stored` yet.
    PrecommitNotStored,
    /// The first leg's cell does not hold the exercise yet, or its reads do
    /// not decide it.
    ExerciseNotRead,
    /// Another exercise holds the first leg's key, and this position's
    /// exercise is not rebuilt from its public objects yet: what Core names is
    /// not in hand.
    ExerciseNotRebuilt(String),
    /// The facts are complete and the ladder, run inside the advance, does
    /// not resolve the position yet (Amendment S7).
    Ladder(Incomplete),
    /// A fact the ladder reads is not established.
    Facts(NotEstablished),
}

/// What stage 10 did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Advanced {
    /// The position is not resolved yet: it stays fenced, and nothing is
    /// written.
    NotYet { position: u64, why: NotResolved },
    /// The route resolved Invalid: the lineage is terminal at `q`, no root
    /// follows it, and the fence stands.
    Invalid { position: u64 },
    /// The route resolved and the lineage advanced: the admitted position is
    /// now `q` under the root the resolution selected.
    Installed {
        resolution: Resolution,
        effect: PositionEffect,
        validated: ValidatedEconomicRoot,
    },
}

/// The claim this device registered at `p`, in the form `P` names it — from
/// the device's own durable state, never read back out of a register: an
/// ordinary position's frozen claim envelope, a resolved SoFi position's
/// fulfillment.
pub(crate) fn own_parent_claim(
    admitted: &AdmittedEconomicPosition,
) -> Result<ParentClaimRef, DsmError> {
    match admitted {
        AdmittedEconomicPosition::SingleRoot {
            economic_position, ..
        } => {
            let (.., bytes) = economic_lineage::get_frozen_root_claim(*economic_position)
                .map_err(|e| storage("frozen root claim", e))?
                .ok_or_else(|| {
                    refuse(format!(
                        "no claim of this device's own at position {economic_position}: the \
                         parent claim P names cannot be checked"
                    ))
                })?;
            Ok(ParentClaimRef::SingleRoot {
                claim_ref: derive::claim_ref(&bytes),
            })
        }
        AdmittedEconomicPosition::ResolvedSofi {
            fulfillment_id,
            claim_entry,
            ..
        } => Ok(ParentClaimRef::Conditional {
            fulfillment_id: *fulfillment_id,
            claim_entry: *claim_entry,
        }),
        AdmittedEconomicPosition::UnresolvedSofi {
            economic_position, ..
        } => Err(refuse(format!(
            "the admitted position {economic_position} is conditional and unresolved"
        ))),
    }
}

/// A vault or position named in a log line by its first five bytes.
fn short_id(id: &D32) -> String {
    crate::util::text_id::encode_base32_crockford(&id[..5])
}

/// The cells this device's pending position at `q` settles on, read ahead
/// of the verification that asks for each in turn: the pair at
/// `K_ful(q)` and `K_root(q)`, and every leg's successor key the fulfillment
/// names. Each is its own cell on its own route, and none of their reads
/// depends on another's answer: the device prepared the fulfillment and its
/// precommit itself, frozen against the position `built_on` it is built on
/// and the root there, so it knows every key before it reads any. Without a
/// prepared fulfillment the verification reads each cell when it asks.
async fn read_position_ahead(
    verifier: &dsm::sofi::resolve::Verifier<'_, LiveSofiReads<'_>>,
    set: &StorageSet,
    (built_on, q): (u64, u64),
    parent_root: &D32,
    (genesis, device_id): &(D32, D32),
) -> Result<(), DsmError> {
    let Some(attempts) = crate::sdk::sofi_flow::prepared_attempts(built_on, parent_root)? else {
        return Ok(());
    };
    let pair = crate::sdk::sofi_register::position_cells(set, genesis, device_id, q, parent_root)?;
    let mut legs = Vec::with_capacity(attempts.len());
    for (vault_id, leg_parent, attempt) in &attempts {
        legs.push(crate::sdk::sofi_exercise::attempt_cell(
            set, vault_id, leg_parent, *attempt,
        )?);
    }
    type Keep<'k> = &'k (dyn Fn(&dsm::route_chain::RouteEntry) -> bool + Sync);
    let keeps_fulfillment = pair.keeps_fulfillment();
    let keeps_root = pair.root().keeps();
    let leg_keeps: Vec<_> = legs.iter().map(|leg| leg.keeps()).collect();
    // The first read closes each seat's cycle over every entry the position
    // wrote; the rest then read committed state, at once.
    let first: [(&dsm::route_chain::RoutedCell, Keep<'_>); 1] =
        [(pair.fulfillment(), &keeps_fulfillment)];
    verifier.reads.read_ahead(&first).await?;
    let mut rest: Vec<(&dsm::route_chain::RoutedCell, Keep<'_>)> =
        vec![(pair.root().routed(), &keeps_root)];
    for (leg, keeps) in legs.iter().zip(&leg_keeps) {
        rest.push((leg.routed(), keeps));
    }
    verifier.reads.read_ahead(&rest).await
}

/// Stages 9 and 10 of §31: resolve the device's pending position from raw
/// reads (R12) and, once it is decided, advance the validated lineage through
/// `advance_resolved` and make it durable in the one admit transaction —
/// the resolved row at `q`, the leaf cache that recomputes the installed
/// root, the pending admission cleared, the head unfenced.
///
/// `Pending` writes nothing and keeps the fence. An `Invalid` resolution is
/// refused with its reason and keeps the fence too: the lineage is terminal
/// there, and no root follows it.
///
/// `kept` is what the operation this position is finished in read and keeps:
/// a claim it verified before the position was written is not verified again
/// to settle it.
pub async fn resolve_pending_position(
    core: &CoreSDK,
    set: &StorageSet,
    accepted: &AcceptedGeneses,
    kept: &KeptReadings,
    _turn: &crate::sdk::vault_proof_io::PositionTurn,
) -> Result<Advanced, DsmError> {
    let (pending, fulfillment_id) = pending_fulfillment(core)?;
    let q = pending.economic_position;
    let not_yet = |why: NotResolved| Ok(Advanced::NotYet { position: q, why });
    let admitted = economic_lineage::get_admitted()
        .map_err(|e| storage("load admitted", e))?
        .ok_or_else(|| refuse("no admitted predecessor for the pending position"))?;
    // THE FENCE, on the path that produces the descendant at q: a resolved
    // conditional predecessor parents exactly the root it selected, and an
    // unresolved one parents nothing.
    descendant_fence(admitted.predecessor_claim(), &pending.pre_economic_root)
        .map_err(|e| refuse(e.to_string()))?;
    let validated = ValidatedEconomicRoot::rehydrate_from_admitted_store(admitted)
        .map_err(|e| refuse(e.to_string()))?;
    if validated.economic_position() + 1 != q
        || validated.economic_root() != pending.pre_economic_root
    {
        return Err(refuse(
            "the pending position does not extend the admitted coordinate — local store \
             incoherent; refusing to guess",
        ));
    }
    let head = core
        .device_head()
        .ok_or_else(|| storage("device head", "none"))?;
    let (genesis, device_id) = (head.genesis_digest(), head.devid());

    // Registration, from the pair (R10). The F at q must be THIS one: the
    // device only ever writes its own claims at its own positions, so any
    // other outcome is a local incoherence, not a race to wait out.
    let standing = OwnStanding::of(core, admitted)?;
    let ctx = standing.context(set, accepted, kept)?;
    let verifier = ctx.verifier();
    read_position_ahead(
        &verifier,
        set,
        (validated.economic_position(), q),
        &validated.economic_root(),
        &(genesis, device_id),
    )
    .await?;
    let registration = match verifier
        .read_registration(&genesis, &device_id, q, &validated.economic_root())
        .map_err(verifier_error)?
    {
        Ok(registration) => registration,
        Err(missing) => return not_yet(NotResolved::Registration(missing)),
    };
    let fulfillment = match registration.registration() {
        Registration::Registered(signed)
            if derive::fulfillment_id(&signed.body) == fulfillment_id =>
        {
            signed.clone()
        }
        // This device's own fulfillment holds K_ful(q), and the pair is not
        // final on it yet.
        Registration::Held(signed) if derive::fulfillment_id(&signed.body) == fulfillment_id => {
            return not_yet(NotResolved::NotRegistered)
        }
        Registration::Registered(..)
        | Registration::Held(..)
        | Registration::NeverRegistered { .. } => {
            return Err(refuse(format!(
                "position {q} is held by a claim other than the pending fulfillment"
            )))
        }
        // No fulfillment holds K_ful(q) yet; the root cell's claim is weighed
        // once this device's own fulfillment is read back there.
        Registration::RootTaken { .. } | Registration::Unresolved => {
            return not_yet(NotResolved::NotRegistered)
        }
    };
    // Each stage logs where it ends; the log's own timestamps time it.
    log::info!("[sofi settle] position {q}: its registration read");
    // Through the verifier's reads: the walks below read the same precommit,
    // and this resolution fetches it once.
    let precommit = match verifier
        .reads
        .precommit(fulfillment.body.precommit_id())
        .map_err(|e| storage("precommit", e))?
    {
        Resolved::Kept(precommit) => precommit,
        Resolved::None | Resolved::Unavailable => return not_yet(NotResolved::PrecommitNotStored),
    };
    log::info!("[sofi settle] position {q}: its precommit fetched");

    // The exercise, read back from the first leg's cell: the object the
    // ladder resolves, and the one a restarted device has not kept.
    let Some(first) = precommit.legs().first() else {
        return Err(refuse("P names no leg"));
    };
    let attempt = fulfillment
        .body
        .attempts()
        .iter()
        .find(|a| a.vault_id == first.vault_id)
        .map(|a| a.attempt)
        .ok_or_else(|| refuse("F names no attempt for P's first leg"))?;
    let exercise = match verifier
        .read_attempt_cell(&first.vault_id, &first.parent_root, attempt)
        .map_err(verifier_error)?
    {
        Ok(read) => match read.into_exercise() {
            Some(exercise)
                if derive::fulfillment_id(&exercise.fulfillment().body) == fulfillment_id =>
            {
                exercise
            }
            // Another trader's exercise holds the key this F names: two
            // trades were built on one head and this one lost the key. What
            // is resolved is still this device's own exercise, which Core
            // rebuilds from its public objects as any verifier does (SoFi
            // Amendment S25); the ladder then reads the key held by the
            // other, and decides as it would with the exercise in hand.
            Some(..) => match verifier
                .rebuild_exercise(&precommit, &fulfillment)
                .map_err(verifier_error)?
            {
                Ok(rebuilt) => rebuilt,
                Err(missing) => {
                    return not_yet(NotResolved::ExerciseNotRebuilt(format!("{missing:?}")))
                }
            },
            None => return not_yet(NotResolved::ExerciseNotRead),
        },
        Err(missing) => {
            log::info!("[sofi advance] the first leg's cell is not decided yet: {missing:?}");
            return not_yet(NotResolved::ExerciseNotRead);
        }
    };

    // What this verifier brings: its leaves, the position it resolved
    // itself, and the canonical chain of each vault a leg names, as far as
    // the parent the leg names, as Core's own position facts take it. A
    // chain to the head starts at the vault's newest proof record (SoFi
    // Amendment S36), which stands above the leg's parent once the vault
    // has moved on: the parent was then Unavailable, the route never read
    // as consumed, and the position stayed StorageNotFinal for good (found
    // 2026-11-25: a trade from the vault's genesis, settled after the
    // record of the next generation was published).
    log::info!("[sofi settle] position {q}: its exercise read back");
    let mut chains: BTreeMap<D32, VaultChain> = BTreeMap::new();
    for leg in precommit.legs() {
        if chains.contains_key(&leg.vault_id) {
            continue;
        }
        chains.insert(
            leg.vault_id,
            verifier
                .chain_until(&leg.vault_id, &leg.parent_root)
                .map_err(verifier_error)?,
        );
        log::info!(
            "[sofi settle] position {q}: vault {} walked to the leg's parent",
            short_id(&leg.vault_id)
        );
    }
    let established = match verifier
        .establish_own(&chains, &exercise, &registration)
        .map_err(verifier_error)?
    {
        Ok(established) => established,
        Err(why) => return not_yet(NotResolved::Facts(why)),
    };
    log::info!("[sofi settle] position {q}: its facts established");

    // Stage 10. Every input to `advance_resolved` is this device's own: the
    // validated predecessor, the claim it registered at p, the facts Core
    // established over its own reads, and the head whose adoptions decide
    // what a realized route may credit. The ladder runs inside the advance;
    // no resolution is named here.
    let parent = own_parent_claim(&admitted)?;
    let advanced = match advance_resolved(
        &validated,
        &precommit,
        &fulfillment.body,
        &parent,
        &established,
        &head,
    ) {
        Ok(advanced) => {
            log::info!("[sofi settle] position {q}: advanced");
            advanced
        }
        Err(AdvanceError::FactsIncomplete(incomplete)) => {
            return not_yet(NotResolved::Ladder(incomplete))
        }
        // The route resolved Invalid: the lineage is terminal at q, no root
        // follows it, and the fence stands.
        Err(AdvanceError::LineageIsTerminal) => return Ok(Advanced::Invalid { position: q }),
        Err(e) => return Err(refuse(e.to_string())),
    };

    // The leaves behind the installed root, as Core binds them to it. Void
    // moved nothing; Realized wrote exactly what T° states, recomputed by
    // Core from the evidence the verdict was reached on — the same bytes the
    // advance derived the balances from.
    let current = economic_lineage::load_leaf_cache().map_err(|e| storage("leaf cache", e))?;
    let leaves = advanced
        .installed_leaves(current)
        .map_err(|e| refuse(format!("nothing written: {e}")))?;
    let mut realized = None;
    match (advanced.resolution, &established) {
        (Resolution::Realized, Established::Facts(facts)) => {
            // What realized, and every token it moved, from the same
            // evidence: what the history row names once the position is
            // installed.
            let what = match facts.preimage().settlement() {
                SettlementBody::Close { .. } => Realized::Close,
                SettlementBody::Swap { .. } => Realized::Trade,
                SettlementBody::Release { .. } => Realized::EscrowRelease,
            };
            let mut moved = Vec::new();
            for change in trader_balance_changes(&precommit, facts.preimage(), facts.evidence())
                .map_err(|e| refuse(format!("balance changes: {e:?}")))?
            {
                moved.extend(Moved::between(
                    change.policy_commit,
                    change.before,
                    change.after,
                ));
            }
            realized = Some((what, moved));
        }
        (Resolution::Void, _) => {}
        // The advance answers Realized over established facts only, and
        // never Invalid; stated so that a change to it is refused here.
        (Resolution::Realized, Established::RefutedInHand(..)) | (Resolution::Invalid, _) => {
            return Err(refuse(
                "the advance installed a root these facts cannot have produced",
            ))
        }
    }
    // Settled and realized: each of its vaults' header cells is owed a
    // pointer to the operation, which carries the proof a reader checks it
    // by. Owed before the position is admitted, published after; a header
    // leader that does not answer leaves the pointer owed, and only the
    // publication is retried.
    if realized.is_some() {
        for record in exercise.records() {
            crate::storage::client_db::sofi_vault_head::owe_header(
                &record.header().vault_id,
                record.header().generation,
                exercise.bytes(),
            )
            .map_err(|e| storage("owed header", e))?;
        }
    }
    // Each vault generation this position makes is this device's trade, and
    // its proof went out inside the exercise (SoFi Amendment S36): the admit
    // commits inside the turn of the operation that answers for it.
    // C_q, the claim K_root(q) holds (SoFi Amendment S40): F in its signed
    // envelope and the P it names, admitted with the position.
    let held = dsm::sofi::wire::AuthorizedSofiResolutionClaim::new(
        Publication::Fulfillment {
            body: &fulfillment.body,
            signature: &fulfillment.signature,
        }
        .object_bytes()
        .map_err(|e| refuse(format!("F's envelope: {e:?}")))?,
        precommit.encode(),
    )
    .map_err(|e| refuse(format!("C_q: {e:?}")))?
    .encode();
    // A trade that Realized is proven already: its proof is this device's
    // carry at `q` (SoFi Amendment S48).
    let carry = match realized {
        Some(_) => exercise.realized_carry(),
        None => None,
    };
    core.admit_resolved_sofi_position(
        &advanced,
        fulfillment_id,
        &pending.operation_digest,
        &leaves,
        &set.id(),
        &held,
        carry.as_deref(),
    )?;
    // The position is admitted: its carry is the trade's own proof when it Realized, and is proven over the parent's
    // when it is Void, from what the admission recorded.
    crate::sdk::econ_proof::resolved(core, q);
    // The position is admitted: the pointers are published now. A leader
    // that does not answer leaves its pointer owed, which is no error; an
    // error here is this device's own store or set, after the admit.
    if realized.is_some() {
        crate::sdk::sofi_exercise::publish_owed_headers(set).await?;
    }
    // A realized route is the event the wallet shows: its history row, and
    // the projection of every token it moved rebuilt from the installed
    // head. A void route moved nothing and has none.
    if let Some((what, moved)) = realized {
        let installed = core
            .device_head()
            .ok_or_else(|| storage("device head", "none after the install"))?;
        // The row names every vault the route went through.
        let vaults: Vec<D32> = precommit.legs().iter().map(|leg| leg.vault_id).collect();
        record_realized(&installed, what, &fulfillment_id, q, &vaults, &moved);
    }
    Ok(Advanced::Installed {
        resolution: advanced.resolution,
        effect: advanced.effect,
        validated: advanced.root,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dsm::sofi::conformance::FulfillmentConformanceError;
    use dsm::sofi::wire::SofiWireError;

    /// An install the network did not take — the leader of `s(q)` silent,
    /// the evidence not in hand after the rounds — is the network's status.
    /// An install refused, a position another claim took, or an install
    /// whose read or write failed, is an error: never the status, never
    /// `RetriesExhausted`.
    #[test]
    fn only_an_install_the_network_did_not_take_is_the_network_status() {
        assert!(matches!(
            install_failure(InstallError::LeaderUnreached),
            Ok(NotTaken::PairLeaderUnreached)
        ));
        assert!(matches!(
            install_failure(InstallError::PositionTaken),
            Err(DsmError::InvalidOperation(..))
        ));
        assert!(matches!(
            install_failure(InstallError::Unavailable(vec![ConformanceMissing::Preimage])),
            Ok(NotTaken::Evidence(missing)) if missing == vec![ConformanceMissing::Preimage]
        ));
        assert!(matches!(
            install_failure(InstallError::NotConforming(
                FulfillmentConformanceError::PrecommitMismatch
            )),
            Err(DsmError::InvalidOperation(..))
        ));
        assert!(matches!(
            install_failure(InstallError::Wire(SofiWireError::UnknownSignatureAlg {
                alg: 7
            })),
            Err(DsmError::InvalidOperation(..))
        ));
        assert!(matches!(
            install_failure(InstallError::Storage("the route record".to_string())),
            Err(DsmError::Storage { .. })
        ));
    }
}
