// SPDX-License-Identifier: Apache-2.0

//! The beta ERA faucet claim — one release of the network's native reserve
//! to the claimant, through the whole economic admission lifecycle.
//!
//! ```text
//! target position = admitted + 1        (position 0 = activate(), empty root)
//! loop attempts:
//!     head     = walk the reserve lineage to its established head (memoised)
//!     op       = FaucetClaim { era_reserve_id(network), head.generation + 1 }
//!     release  = frozen-or-sign-once(NativeReserveRelease naming THIS device,
//!                target position, op digest, x = ERA_FAUCET_PAYOUT)
//!     write it along K(reserve, R_head)'s route, leader first
//!     read back: OUR release Final  -> keep its completion proof; break
//!                another release    -> the head moved; next attempt
//! witness  = FROM the accepted core transition (one +x ERA credit,
//!            0x005D source)              -- core decides what +x means
//! manifest = provenance index DERIVED from the witness
//! ONE TX   = advance (fence-coupled) + pending row + FROZEN evidence
//! put the evidence, read it back Stored             -> EvidencePublished
//! register the root claim along K_root(q)'s route   -> Registered
//! read it back Final at K_root(q)
//! advance_validated with the LIVE resolver          -> verifier's answer
//! ONE TX   = admitted coordinate + leaf cache + clear pending + unfenced head
//! ```
//!
//! The claim names its recipient directly: the release is signed by this
//! device's AK and names this device, so `FaucetClaim(A, x) ⇒ recipient = A`
//! — no selection, no spend gate, nobody else paid. The release is final
//! once three of its cell's five seats hold its chain (storage spec §9).
//!
//! ## Recovery
//!
//! No timeout ever aborts an admission. Every external step is preceded by a
//! durable frozen artifact, so a resumed claim finishes the exact same
//! admission byte-identically from whichever boundary the crash hit:
//!
//! ```text
//! release final, nothing local  -> the walk memoises it; the release naming
//!                                  this device's target position is reused
//! accepted, evidence unpublished-> republish sweep carries the frozen bytes
//! published, root unregistered  -> the frozen root claim registers (or a
//!                                  lost response is resolved by READING)
//! registered, not admitted      -> re-verify, then admit
//! ```

use dsm::economic::admission::{dsm_operation_digest, PendingAdmissionKind, PendingEconomicAdmission};
use dsm::economic::native_reserve::{
    decode_and_verify_release, era_reserve_id, release_evidence_addr, sign_release,
    EstablishedReserve, NativeReserveReleaseBody, NativeReserveState, ReleaseSource, SuccessorRead,
    WalkStop, ERA_FAUCET_PAYOUT,
};
use dsm::economic::write_set::CreditSourceFacts;
use dsm::types::device_state::{BalanceDelta, BalanceDirection};
use dsm::types::error::DsmError;
use dsm::types::operations::Operation;

use crate::sdk::core_sdk::CoreSDK;
use crate::sdk::economic_admission_flow::{
    authority_material, build_dsm_admission, finish_admission, producer_tree_and_pre_state,
    resume_pending_admission, validated_root_or_activate,
};
use crate::sdk::storage_set::canonical_set;
use crate::sdk::native_reserve::{
    memoise_release_completion, read_successor, walk_reserve, write_release,
};
use crate::sdk::route_seats::AtLeader;
use crate::storage::client_db::native_reserve as reserve_db;

fn storage_err(what: &str, e: impl core::fmt::Display) -> DsmError {
    DsmError::storage(format!("{what}: {e}"), None::<std::io::Error>)
}

/// The successful outcome: what the route reports.
pub struct ClaimOutcome {
    pub tokens_received: u64,
    pub economic_position: u64,
}

/// Attempts at winning a generation before the claim reports "retry later".
/// Each attempt is one full leader-first write at the current head; losing
/// one means the head moved under a concurrent claimant.
const MAX_ATTEMPTS: u64 = 8;

/// Run one complete claim. Idempotent under crash + retry via the frozen
/// artifacts; a pending admission from a previous run is finished first.
pub async fn claim_era_faucet(core: &CoreSDK, network_id: &[u8]) -> Result<ClaimOutcome, DsmError> {
    // The admission this flow creates is its own until it returns; the sync
    // finishes it after, if it is held for resume (owner ruling, 2026-10-30).
    let _admission_handler = core.admission_handler();
    let head = core
        .device_head()
        .ok_or_else(|| DsmError::storage("no device head".to_string(), None::<std::io::Error>))?;
    if let Some(pending) = head.pending_economic_admission().cloned() {
        // No timeout ever aborts an admission: a pending one is FINISHED
        // first — whatever operation it carries — and only then does a fresh
        // claim proceed for the NEXT position.
        resume_pending_admission(core, network_id, pending).await?;
    }

    let head = core
        .device_head()
        .ok_or_else(|| DsmError::storage("no device head".to_string(), None::<std::io::Error>))?;
    let genesis = head.genesis_digest();
    let devid = head.devid();
    let set = canonical_set(network_id)?;
    let validated = validated_root_or_activate(core)?;
    let target_position = validated.economic_position() + 1;
    let reserve_id = era_reserve_id(network_id);
    let (public_key, secret_key) = crate::sdk::signing_authority::current_keypair()
        .map_err(|e| storage_err("signing authority", e))?;
    // This device's AttA: the release binds its key to this device id
    // (`DevID = H(AK ‖ AttA)`), which the reserve cell checks from the bytes.
    let att_a = crate::sdk::signing_authority::current_att_a()
        .map_err(|e| storage_err("signing authority", e))?;
    if dsm::core::identity::genesis_v2::derive_devid(&public_key, &att_a) != devid {
        return Err(DsmError::invalid_operation(
            "faucet: this device's key and AttA do not derive its device id — local identity \
             incoherent; refusing to sign a release for it",
        ));
    }
    let runtime = tokio::runtime::Handle::current();

    // ── Win a generation of the reserve (leader first at the head) ────────
    let mut won: Option<(u64, Vec<u8>, [u8; 32])> = None; // (generation, envelope, op_digest)
    for attempt in 1..=MAX_ATTEMPTS {
        log::debug!("[faucet] attempt {attempt} at the reserve head");
        let stop = tokio::task::block_in_place(|| walk_reserve(&set, network_id, &runtime))?;
        // A release naming THIS position that the walk already established as
        // final is this claim, resumed: reuse it rather than releasing twice.
        if let Some((generation, envelope)) =
            reserve_db::release_for_recipient(&reserve_id, &genesis, &devid, target_position)
                .map_err(|e| storage_err("reserve memo", e))?
        {
            let reserve_genesis = crate::sdk::native_reserve::genesis_state(network_id)?;
            let win = crate::sdk::native_reserve::established_release_at(
                &set,
                &reserve_genesis,
                generation,
                crate::sdk::native_reserve::Checkpoint::Sealed,
            )?
            .ok_or_else(|| {
                storage_err(
                    "reserve memo",
                    format!(
                        "the release at generation {generation} is not on the head this \
                         device's walks established"
                    ),
                )
            })?;
            let parent = EstablishedReserve::of(&reserve_genesis, &win.parent, &win.parent_step)
                .map_err(|e| storage_err("reserve head", e))?;
            if !memoise_release_completion(&set, parent.state(), &envelope).await? {
                return Err(storage_err(
                    "reserve completion",
                    "the resumed release's completion proof could not be rebuilt from the \
                     seats yet — retry later",
                ));
            }
            let op = Operation::FaucetClaim {
                reserve_id,
                generation,
            };
            won = Some((generation, envelope, dsm_operation_digest(&op.to_bytes())));
            break;
        }
        // The release is built on the head the walk established (DSM
        // Amendment A15), and on nothing else.
        let parent: NativeReserveState = match stop {
            WalkStop::Head(head) => *head.state(),
            WalkStop::LeaderHeld {
                settled, release, ..
            } => {
                // The next release is decided but its chain stopped short of
                // three links. Any party MAY continue a chain along the
                // remaining route (storage spec §9 rule 8), whoever's release
                // it is; the next attempt walks past it once it is final.
                write_release(&set, settled.state(), &release.envelope_bytes).await?;
                // The members take a moment to carry the chain on: walk again after one.
                tokio::time::sleep(std::time::Duration::from_millis(250 * attempt)).await;
                continue;
            }
            WalkStop::Unavailable { .. } | WalkStop::BudgetExhausted(..) => {
                return Err(DsmError::storage(
                    "the reserve head could not be read — retry later".to_string(),
                    None::<std::io::Error>,
                ))
            }
            WalkStop::Refused { last, refusal } => {
                return Err(DsmError::invalid_operation(format!(
                    "faucet: the release final after reserve generation {} does not extend \
                     the established head: {refusal}",
                    last.head().generation()
                )))
            }
        };
        // At exhaustion the claim is refused here, before anything is signed,
        // frozen or written (SoFi Amendment S11): no release the claim policy
        // allows succeeds a reserve that holds less than one payout.
        dsm::economic::native_reserve::faucet_claim_admissible(&parent)
            .map_err(|refusal| DsmError::invalid_operation(format!("faucet: {refusal}")))?;
        let generation = parent.generation() + 1;
        let op = Operation::FaucetClaim {
            reserve_id,
            generation,
        };
        let op_digest = dsm_operation_digest(&op.to_bytes());

        // Frozen-or-sign-once per parent root and target position, BEFORE any
        // member write. A release frozen at this parent for an earlier
        // position (its write never reached the leader, and the device has
        // admitted at that position since) names a position this claim cannot
        // credit: reusing it registered a root claim that failed its own
        // provenance check and fenced the wallet for good (SA-70). This
        // claim's release takes its place.
        let parent_root = parent.root();
        let frozen = match reserve_db::get_frozen_release(&reserve_id, &parent_root)
            .map_err(|e| storage_err("load frozen release", e))?
        {
            Some(bytes) => {
                let named = decode_and_verify_release(&bytes)
                    .map_err(|e| storage_err("frozen release", e))?
                    .body
                    .recipient_economic_position;
                (named == target_position).then_some(bytes)
            }
            None => None,
        };
        let envelope = match frozen {
            Some(bytes) => bytes,
            None => {
                let body = NativeReserveReleaseBody {
                    reserve_id,
                    parent_root,
                    generation,
                    amount: ERA_FAUCET_PAYOUT,
                    recipient_genesis: genesis,
                    recipient_devid: devid,
                    recipient_economic_position: target_position,
                    recipient_operation_digest: op_digest,
                    storage_set_id: set.id(),
                    source: ReleaseSource::FaucetClaimant {
                        claimant_public_key: public_key.clone(),
                        claimant_att_a: att_a,
                        // This device's own signed directory entry, which it
                        // published at boot: its bytes decide its entitlement
                        // at the cell (SA-63).
                        claimant_directory_entry:
                            crate::storage::client_db::own_directory_entry::load()
                                .map_err(|e| storage_err("own directory entry", e))?
                                .ok_or_else(|| {
                                    DsmError::invalid_operation(
                                    "faucet claim: this device has no directory entry of its own \
                                     yet; it publishes one when it starts",
                                )
                                })?,
                    },
                };
                let bytes =
                    sign_release(&body, &secret_key).map_err(|e| storage_err("sign release", e))?;
                reserve_db::freeze_release(&reserve_id, &parent_root, &bytes)
                    .map_err(|e| storage_err("freeze release", e))?;
                // Read BACK rather than trusting the in-memory copy: a silent
                // retention failure must surface before anything goes out.
                reserve_db::get_frozen_release(&reserve_id, &parent_root)
                    .map_err(|e| storage_err("re-read frozen release", e))?
                    .ok_or_else(|| {
                        DsmError::storage(
                            "frozen release did not persist".to_string(),
                            None::<std::io::Error>,
                        )
                    })?
            }
        };

        let write = write_release(&set, &parent, &envelope).await?;
        match write.leader() {
            AtLeader::Link => {}
            // Another release is first at the reserve cell's leader: it won
            // this generation and the head moved. The next attempt walks to
            // the new head and releases there.
            AtLeader::Taken => {
                log::info!("[faucet] another release won generation {generation}");
                continue;
            }
            AtLeader::Unanswered => {
                return Err(DsmError::storage(
                    "the reserve cell's leader is unreachable — no member stands in; retry with \
                     the same bytes"
                        .to_string(),
                    None::<std::io::Error>,
                ))
            }
        }
        match read_successor(&set, &parent).await? {
            SuccessorRead::Final { release, .. } if release.envelope_bytes == envelope => {
                if !memoise_release_completion(&set, &parent, &envelope).await? {
                    return Err(storage_err(
                        "reserve completion",
                        "the release read final but its completion proof could not be built \
                         from the seats — retry with the same bytes",
                    ));
                }
                // The walk that found `parent` memoised every final release
                // up to it; this one is final too and is memoised with the
                // reads that show it, so the memo now reaches `child`, and
                // the verifier asking for this generation reads it there
                // rather than walking the reserve again.
                won = Some((generation, envelope, op_digest));
                break;
            }
            SuccessorRead::LeaderHeld { release, .. } if release.envelope_bytes == envelope => {
                // This claim's release holds the reserve cell's leader link and its
                // chain stopped short of three links. Continue the chain along the
                // remaining route (storage spec §9 rule 8), exactly as the walk does
                // for a release found there, give the members a moment, and walk
                // again: the next attempt finds the release final and keeps it as
                // this claim's, rather than handing the caller a retry.
                write_release(&set, &parent, &envelope).await?;
                tokio::time::sleep(std::time::Duration::from_millis(250 * attempt)).await;
                continue;
            }
            // Another release got to the leader first: the head moved.
            SuccessorRead::Final { .. } | SuccessorRead::LeaderHeld { .. } => continue,
            SuccessorRead::Open | SuccessorRead::Unavailable(..) => {
                return Err(DsmError::storage(
                    "the reserve cell could not be read back — retry with the same bytes"
                        .to_string(),
                    None::<std::io::Error>,
                ))
            }
        }
    }
    let Some((generation, envelope, op_digest)) = won else {
        return Err(DsmError::storage(
            format!("no reserve generation won in {MAX_ATTEMPTS} attempts — retry later"),
            None::<std::io::Error>,
        ));
    };

    // ── Prepare-first, through the ONE generalized producer ────────────────
    // The witness is built by the SAME write-set table the verifier checks;
    // the claim contributes only its facts (the release's evidence address)
    // and its extra frozen artifact (the exact final release).
    let (mut tree, pre_state) = producer_tree_and_pre_state(&validated)?;
    let pre_root = validated.economic_root();
    let op = Operation::FaucetClaim {
        reserve_id,
        generation,
    };
    let prepared = PendingEconomicAdmission::prepared(
        PendingAdmissionKind::DsmBacked,
        target_position,
        pre_root,
        op_digest,
    );
    let delta = BalanceDelta {
        policy_commit: dsm::core::token::token_state_manager::era_policy_commit(),
        direction: BalanceDirection::Credit,
        amount: ERA_FAUCET_PAYOUT,
    };
    let authority = authority_material(network_id, &genesis)?;
    let facts = CreditSourceFacts::NativeReserveRelease {
        release_evidence_addr: release_evidence_addr(&envelope),
    };
    let extra = vec![(
        crate::sdk::economic_registers::immutable_object_key(
            dsm::common::domain_tags::TAG_DSM_NATIVE_RESERVE_RELEASE,
            &envelope,
        ),
        envelope.clone(),
        "native-reserve-release",
    )];
    let mut built = None;
    let pending = core
        .faucet_claim_advance(
            op.clone(),
            &delta,
            prepared,
            |chain_state| {
                let parts = build_dsm_admission(
                    &genesis,
                    &devid,
                    chain_state,
                    &op,
                    &pre_state,
                    &mut tree,
                    &facts,
                    &authority,
                    extra,
                )?;
                let coords = parts.coords;
                let artifacts = parts.artifacts.clone();
                built = Some(parts);
                Ok((coords, artifacts))
            },
            &set.id(),
            None,
        )?
        .1;
    let parts = built.ok_or_else(|| {
        DsmError::storage(
            "advance committed without building the witness".to_string(),
            None::<std::io::Error>,
        )
    })?;

    // ── Publish evidence, register the root, verify, admit ────────────────
    let admitted = finish_admission(
        core,
        network_id,
        &set,
        &validated,
        parts.witness,
        parts.manifest,
        crate::sdk::economic_admission_flow::AdmittedSubstrate::Dsm,
        pending,
        Vec::new(),
    )
    .await?;
    record_claim_history_row(
        &genesis,
        &devid,
        &reserve_id,
        generation,
        &op_digest,
        admitted.economic_position,
    );

    Ok(ClaimOutcome {
        tokens_received: ERA_FAUCET_PAYOUT,
        economic_position: admitted.economic_position,
    })
}

/// The wallet's history row for an admitted claim: ERA released to this
/// device from the native reserve. It names no sender device — its source is
/// the reserve — and carries the release's operation digest as its hash, so
/// a claim resumed on the same release upserts the same row. The credit is
/// final before this runs; a row that fails to persist is kept in the history
/// repair queue for the startup sweep, never reported as a failed claim.
fn record_claim_history_row(
    genesis: &[u8; 32],
    devid: &[u8; 32],
    reserve_id: &[u8; 32],
    generation: u64,
    op_digest: &[u8; 32],
    economic_position: u64,
) {
    use crate::util::text_id::encode_base32_crockford as b32;
    let mut metadata = std::collections::HashMap::new();
    metadata.insert("token_id".to_string(), b"ERA".to_vec());
    metadata.insert("reserve_id".to_string(), b32(reserve_id).into_bytes());
    metadata.insert(
        "generation".to_string(),
        generation.to_string().into_bytes(),
    );
    metadata.insert(
        "economic_position".to_string(),
        economic_position.to_string().into_bytes(),
    );
    metadata.insert("recipient_genesis".to_string(), b32(genesis).into_bytes());
    let row = crate::storage::client_db::TransactionRecord {
        tx_id: format!("faucet_{}", b32(op_digest)),
        tx_hash: b32(op_digest),
        from_device: String::new(),
        to_device: b32(devid),
        amount: ERA_FAUCET_PAYOUT,
        tx_type: "faucet".to_string(),
        status: "confirmed".to_string(),
        commitment_hash: None,
        proof_data: None,
        metadata,
    };
    if let Err(e) = crate::storage::client_db::store_transaction(&row) {
        log::error!("[faucet] the claim stands; its history row failed to persist: {e}");
        if let Err(q) = crate::storage::client_db::enqueue_history_repair(
            &row,
            &format!("faucet history row failed: {e}"),
        ) {
            log::error!("[faucet] could not queue the history repair: {q}");
        }
    }
}
