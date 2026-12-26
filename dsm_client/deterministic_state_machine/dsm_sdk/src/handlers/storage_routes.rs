// SPDX-License-Identifier: MIT OR Apache-2.0
//! Storage route handlers for AppRouterImpl.
//!
//! Handles `storage.status` and `storage.sync` query paths.

use dsm::types::proto as generated;
use prost::Message;

use crate::bridge::{AppInvoke, AppQuery, AppResult};
use super::app_router_impl::AppRouterImpl;
use super::response_helpers::{pack_envelope_ok, err};
use super::app_router_impl::{collect_tagged_inbox_addresses, RouteFreshness};

fn emit_authoritative_wallet_refresh() {
    crate::host::post_event("dsm-wallet-refresh", &[]);
}

/// Block the relationship with `device_id` until it is reconciled online.
fn mark_contact_needs_online_reconcile_and_refresh(device_id: &[u8]) -> Result<(), String> {
    crate::storage::client_db::mark_contact_needs_online_reconcile(device_id)
        .map_err(|e| format!("failed to mark a relationship blocked for reconcile: {e}"))?;
    emit_authoritative_wallet_refresh();
    Ok(())
}

/// The received transfer's history row, written from the VERIFIED operation
/// and named by the transfer's recomputed submission id.
///
/// Derived from accepted state rather than written once as a side effect: a
/// pass that deferred after the apply (convergence, the economic admission, a
/// failed write) leaves the row to the next pass, which writes it before the
/// pair is released. None of it is protocol state; the balance is already
/// materialized by the apply.
fn ensure_received_history(
    wallet: &crate::sdk::wallet_sdk::WalletSDK,
    v: &crate::handlers::recipient_accept::VerifiedTransfer,
    sender_b32: &str,
    self_b32: &str,
) -> Result<(), String> {
    use crate::storage::codecs::hash_blake3_bytes;

    let name = v.transfer_name();
    // A relationship step (Amendment A33) moves nothing: the contact's state
    // shows it, the history does not.
    let Some(opened) = v.opened_terms() else {
        return Ok(());
    };
    if crate::storage::client_db::transaction_exists(&name)
        .map_err(|e| format!("{name}: history unreadable: {e}"))?
    {
        return Ok(());
    }
    let terms = crate::handlers::recipient_accept::transfer_terms(&v.signed_op, opened)?;
    let mut meta: std::collections::HashMap<String, Vec<u8>> = std::collections::HashMap::new();
    // The operation the receipt's tip binds, so the history can check the
    // receipt again and read the figures from it — the token among them, as
    // the policy the operation commits to — and the terms that open it. The
    // ticker the sender wrote in the terms is not kept as the row's token.
    meta.insert(
        crate::storage::client_db::HISTORY_OPERATION_KEY.to_string(),
        v.signed_op.to_bytes(),
    );
    meta.insert(
        crate::storage::client_db::HISTORY_TERMS_KEY.to_string(),
        opened.to_bytes(),
    );
    let proof_data = v
        .receipt
        .to_full_protobuf()
        .map_err(|e| format!("{name}: the receipt does not encode: {e}"))?;
    let rec = crate::storage::client_db::TransactionRecord {
        tx_hash: crate::util::text_id::encode_base32_crockford(&hash_blake3_bytes(name.as_bytes())),
        tx_id: name.clone(),
        from_device: sender_b32.to_string(),
        to_device: self_b32.to_string(),
        amount: terms.amount,
        tx_type: "online".to_string(),
        status: "confirmed".to_string(),
        commitment_hash: None,
        proof_data: Some(proof_data),
        metadata: meta,
    };
    // The row and its notice together: the count on the app icon is of
    // transfers verified and applied here, and of nothing else.
    crate::storage::client_db::money_received::store_received_transfer(&rec)
        .map_err(|e| format!("{name}: history row not stored: {e}"))?;
    wallet
        .reload_balance_cache_for_self()
        .map_err(|e| format!("{name}: balance cache not reloaded: {e}"))?;
    emit_authoritative_wallet_refresh();
    crate::sdk::money_waiting::publish();
    Ok(())
}

/// Resolve the SPHINCS+ key an inbound half is verified against.
///
/// TRUST ROOT: the sender's AK comes from the LOCALLY STORED contact, never
/// from the wire. A half names a contact (its envelope header, or its receipt's
/// `devid_a`); that name only chooses which stored key is tried, and the
/// signature decides whether the half is that contact's. Ordinary transfer
/// verification never bootstraps trust from the message it authenticates;
/// establishing an AK for an unknown sender needs its own authenticated
/// identity rule.
pub(crate) fn resolve_trusted_sender_ak(sender_device_id: &str) -> Result<Vec<u8>, String> {
    stored_sender_ak(sender_device_id)?
        .ok_or_else(|| format!("no locally trusted sender AK for {sender_device_id}"))
}

/// The key this device stored for `sender_device_id`: `None` when it holds no
/// such contact — a fact about the name, not a failure — and `Err` only when
/// the store cannot be read.
pub(crate) fn stored_sender_ak(sender_device_id: &str) -> Result<Option<Vec<u8>>, String> {
    crate::storage::client_db::get_contact_public_key_by_device_id(sender_device_id)
        .map_err(|e| format!("the trusted sender AK for {sender_device_id} is unreadable: {e}"))
}

/// Verify an inbound stitched receipt's sender authorization (`sig_a`) the way
/// the sender actually produces it (§11.1 per-step EK).
///
/// The online send path signs `sig_a` with a freshly-derived per-step EK
/// (`receipt.ek_pk_a`, cert-chained to the sender's AK via `ek_cert_a`) over
/// the receipt challenge-response target — NOT with the sender's static signing
/// key over the raw commitment. The genesis cert-chain root is the sender's
/// AK_pk (`ak_pk_genesis` here), the key this device stored for the contact.
/// `session_binding` for the online path is the receipt commitment itself.
///
/// VERIFY ONLY — this does NOT mutate the Counterparty cert-chain head. The head
/// is advanced by the acceptance fold's completion phase (CAS) only after
/// the transition is durably applied and the acceptance marker is written, so a
/// receipt that verifies but fails to apply never advances the receiver's chain
/// (lockstep: a failed acceptance leaves both chains where they were).
///
/// Two kinds of answer: the outer `Err` is this device unable to decide (the
/// counterparty's cert-chain head could not be read); the inner `Err` is the
/// verdict that `sig_a` does not verify.
pub(crate) fn verify_inbound_receipt_sig_a(
    receipt: &dsm::types::receipt_types::StitchedReceiptV2,
    commitment: &[u8; 32],
    ak_pk_genesis: &[u8],
) -> Result<Result<(), String>, String> {
    let rel_key = dsm::core::bilateral_transaction_manager::compute_smt_key(
        &receipt.devid_a,
        &receipt.devid_b,
    );
    let expected_prev_pk = counterparty_ek_predecessor(&rel_key, ak_pk_genesis)?;
    Ok(
        dsm::verification::receipt_verification::verify_per_step_ek_signing(
            receipt,
            dsm::verification::receipt_verification::BilateralSide::A,
            &expected_prev_pk,
            &receipt.parent_tip,
            commitment,
        )
        .map_err(|e| e.to_string()),
    )
}

/// The key the counterparty's next `ek_cert` must chain to on `rel_key`:
/// Core's [`per_step_ek_predecessor`](dsm::verification::receipt_verification::per_step_ek_predecessor)
/// of the Counterparty cert-chain head this device stored and the
/// counterparty's AK. A head that could not be READ is not "no head": the
/// check cannot be made, and the caller retries rather than judging the chain
/// against the root AK.
pub(crate) fn counterparty_ek_predecessor(
    rel_key: &[u8; 32],
    counterparty_ak: &[u8],
) -> Result<Vec<u8>, String> {
    use crate::storage::client_db::{load_cert_chain_head_pubkey, CertChainSide};

    let head = load_cert_chain_head_pubkey(rel_key, CertChainSide::Counterparty)
        .map_err(|e| format!("the counterparty's cert-chain head could not be read: {e}"))?;
    Ok(
        dsm::verification::receipt_verification::per_step_ek_predecessor(
            head.as_deref(),
            counterparty_ak,
        )
        .key()
        .to_vec(),
    )
}

/// Why the key of a step `counterparty` took from `parent` cannot be judged on
/// this device yet, if it cannot. Each step's key is certified by the key of
/// the step before it, so it is checked against the head this device holds for
/// the counterparty, and only a step from that head can be: one from another
/// head follows a step not taken in here yet, and one read while the last
/// step's acceptance is still being completed meets a key head that has not
/// moved past it. A sender is final at delivery and does not wait, so its next
/// steps can be read together with the one they follow (owner, 2026-12-21:
/// "Missing evidence means pending, not invalid.").
pub(crate) fn waits_for_an_earlier_step(
    rel_key: &[u8; 32],
    this_device: &[u8; 32],
    counterparty: &[u8; 32],
    parent: &[u8; 32],
) -> Result<Option<String>, String> {
    let (resync, _epoch) = crate::storage::client_db::cert_resync_status(rel_key)
        .map_err(|e| format!("the relationship's key restart state is unreadable: {e}"))?;
    if resync != crate::storage::client_db::RESYNC_CLEAR {
        return Ok(Some(
            "this device lost its record of the counterparty's keys and is restarting them"
                .to_string(),
        ));
    }
    let pinned = match crate::storage::client_db::pinned_counterparty_a_head(rel_key)
        .map_err(|e| format!("the counterparty's pinned head is unreadable: {e}"))?
    {
        Some(pinned) => pinned,
        // No row is a fresh relationship: its one tip both sides derive.
        None => dsm::core::bilateral_transaction_manager::initial_chain_tip_from_device_ids(
            this_device,
            counterparty,
        ),
    };
    if pinned != *parent {
        return Ok(Some(format!(
            "it steps from {}.., and this device has taken the counterparty's steps up to {}..",
            crate::util::text_id::encode_base32_crockford(&parent[..4]),
            crate::util::text_id::encode_base32_crockford(&pinned[..4]),
        )));
    }
    let completing = crate::storage::client_db::get_incomplete_acceptance_journals()
        .map_err(|e| format!("the acceptance journal is unreadable: {e}"))?
        .iter()
        .any(|journal| journal.relationship_key == *rel_key);
    Ok(completing.then(|| "the step before it is still being completed here".to_string()))
}

/// What one B-side countersign delta did on the sender. Every arm is a
/// distinct, testable fact — "nothing changed" is never the whole answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CountersignOutcome {
    /// The body is not a canonical `ReceiptCountersignB` (a whole receipt on
    /// this method lands here: "unknown field 7").
    WireRejected(String),
    /// No proposal for that commitment — not ours; nothing written.
    NoProposal,
    /// Already recorded — idempotent no-op.
    AlreadyRecorded,
    /// The proposal has NO frozen evidence_a row. On a clean install this
    /// cannot happen (the artifact commits with the proposal); it is an
    /// invariant violation, not a transient, and the step cannot finalize.
    NoRetainedEvidence,
    /// The sender's own retained A bytes are unusable (digest mismatch with
    /// their stored digest, or not an A-side receipt). Nothing written.
    LocalEvidenceCorrupt(String),
    /// The delta names A bytes other than the ones this sender retained; the
    /// step is parked awaiting a valid replacement, like a verifier rejection.
    DigestMismatch(String),
    /// Local identity / recipient AK unavailable; nothing written.
    Unverifiable(String),
    /// The reconstructed receipt failed the acceptance verifier; parked.
    Rejected(String),
    /// It cannot be judged yet: the recipient's step it accepts with follows
    /// one this device has not taken in. Nothing written; read again.
    Waits(String),
    /// Verified, and the recipient's heads recorded atomically.
    Recorded,
    /// Verified, but the atomic commit failed; read again on the next poll.
    RecordFailed(String),
}

/// The recipient's ADR 0003 B-side countersign delta, taken in whenever it
/// arrives. It finalizes nothing: the send was final when it reached the
/// recipient's inbox. It tells this device the recipient's EK and canonical
/// heads, which it needs only to check the recipient's NEXT step to it.
///
/// The recipient never ships the whole countersigned receipt (218 KB, over the
/// node cap). It ships `ReceiptCountersignB`; this overlays it onto the A-side
/// receipt the sender froze at send time and runs Core's acceptance verifier.
/// That reconstruction is the load-bearing binding — B material is only ever
/// judged against the A side the sender itself authored.
pub(crate) async fn finalize_from_countersign_delta(
    delta: &crate::sdk::b0x_sdk::CountersignDelta,
) -> CountersignOutcome {
    use crate::handlers::online_finalize::{
        bind_countersign_delta, load_retained_evidence_a, DeltaBinding,
    };
    use crate::storage::client_db::sender_outbox::SenderOutboxArtifact;
    use dsm::crypto::spool_address::ArtifactRole;
    use crate::storage::client_db::sender_proposal::get_sender_proposal_by_commitment;

    let wire = match dsm::types::receipt_types::decode_receipt_countersign_b_wire(&delta.body) {
        Ok(w) => w,
        Err(e) => {
            log::warn!(
                "[storage.sync] ADR 0003 countersign delta {} refused at the wire: {e}",
                delta.message_id
            );
            return CountersignOutcome::WireRejected(e.to_string());
        }
    };
    let commitment: [u8; 32] = match wire.commitment.as_slice().try_into() {
        Ok(c) => c,
        Err(_) => {
            return CountersignOutcome::WireRejected("commitment is not 32 bytes".to_string())
        }
    };
    let short = crate::util::text_id::encode_base32_crockford(&commitment[..4]);

    let proposal = match get_sender_proposal_by_commitment(&commitment) {
        Ok(Some(p)) => p,
        Ok(None) => {
            log::warn!(
                "[storage.sync] ADR 0003 countersign delta ignored: no proposal for commitment \
                 {short}.. (not ours) — gate retained"
            );
            return CountersignOutcome::NoProposal;
        }
        Err(e) => {
            log::warn!(
                "[storage.sync] ADR 0003 countersign delta lookup failed for {short}..: {e}"
            );
            return CountersignOutcome::Unverifiable(format!("proposal lookup: {e}"));
        }
    };

    match crate::storage::client_db::load_sender_outbox_artifacts(
        &proposal.relationship_key,
        &proposal.canonical_parent,
        &proposal.nonce_hash,
    ) {
        Ok(artifacts)
            if artifacts
                .iter()
                .any(|a| a.role == ArtifactRole::CountersignB) =>
        {
            log::info!(
                "[storage.sync] ADR 0003 countersign delta {short}.. already recorded — \
                 idempotent no-op"
            );
            return CountersignOutcome::AlreadyRecorded;
        }
        Ok(_) => {}
        Err(e) => {
            return CountersignOutcome::Unverifiable(format!("artifact lookup: {e}"));
        }
    }

    let retained = match load_retained_evidence_a(&proposal) {
        Ok(Some(r)) => r,
        Ok(None) => {
            log::error!(
                "[storage.sync] ADR 0003 countersign delta {short}..: proposal has NO retained \
                 evidence_a artifact — invariant violated (the artifact commits with the \
                 proposal); this step cannot finalize"
            );
            return CountersignOutcome::NoRetainedEvidence;
        }
        Err(e) => {
            log::error!(
                "[storage.sync] ADR 0003 countersign delta {short}..: retained evidence_a \
                 unusable: {e}"
            );
            return CountersignOutcome::LocalEvidenceCorrupt(e.to_string());
        }
    };

    // Reconstruct the countersigned receipt from OUR A bytes + the delta.
    let bound = match bind_countersign_delta(&retained, &wire) {
        Ok(DeltaBinding::Bound(b)) => *b,
        Ok(DeltaBinding::Rejected { reason }) => {
            log_refused_artifact(&short, &reason);
            return CountersignOutcome::DigestMismatch(reason);
        }
        Err(e) => {
            log::error!(
                "[storage.sync] ADR 0003 countersign delta {short}..: retained evidence_a \
                 unusable: {e}"
            );
            return CountersignOutcome::LocalEvidenceCorrupt(e.to_string());
        }
    };

    let self_device_id: [u8; 32] = match crate::sdk::app_state::AppState::get_device_id()
        .and_then(|d| <[u8; 32]>::try_from(d.as_slice()).ok())
    {
        Some(d) => d,
        None => {
            log::warn!(
                "[storage.sync] ADR 0003 countersign delta {short}..: local device_id unavailable"
            );
            return CountersignOutcome::Unverifiable("local device_id unavailable".to_string());
        }
    };

    // The recipient's AK from the STORED contact — the cert-chain genesis root.
    // Never taken from the wire.
    let recipient_ak_pk = match crate::storage::client_db::get_contact_public_key_by_device_id(
        &crate::util::text_id::encode_base32_crockford(&proposal.counterparty_device_id),
    ) {
        Ok(Some(pk)) => pk,
        Ok(None) => {
            log::warn!(
                "[storage.sync] ADR 0003 countersign delta {short}..: the recipient is not a \
                 contact — cannot verify sig_b, gate retained"
            );
            return CountersignOutcome::Unverifiable("the recipient is not a contact".to_string());
        }
        Err(e) => {
            return CountersignOutcome::Unverifiable(format!(
                "the recipient's stored AK is unreadable: {e}"
            ));
        }
    };

    // The recipient's chain as this device holds it: its EK head, or at the
    // relationship's first step its AK. A head that could not be read is no
    // verdict; the delta is read again.
    //
    // A step this device already recorded in the recipient's chain is checked
    // against the key before it there, not the head: a key restart takes in
    // the recipient's steps up to its latest, and their acceptances follow.
    let recorded_b = match crate::storage::client_db::economic_lineage::recorded_ek_step(
        &proposal.relationship_key,
        &proposal.counterparty_device_id,
        &bound.receipt.ek_pk_b,
    ) {
        Ok(recorded) => recorded,
        Err(e) => return CountersignOutcome::Unverifiable(format!("ek step chain (B): {e}")),
    };
    let predecessor = match &recorded_b {
        Some((_, Some(before))) => Ok(before.clone()),
        Some((_, None)) => Ok(recipient_ak_pk.clone()),
        None => counterparty_ek_predecessor(&proposal.relationship_key, &recipient_ak_pk),
    };
    let expected_prev_pk_b = match predecessor {
        Ok(key) => key,
        Err(e) => {
            log::error!(
                "[storage.sync] ADR 0003 countersign delta {short}.. verification errored: {e}"
            );
            return CountersignOutcome::Unverifiable(format!("verification errored: {e}"));
        }
    };

    let receipt = &bound.receipt;
    match dsm::verification::receipt_verification::verify_acceptance_receipt(
        &self_device_id,
        &proposal.counterparty_device_id,
        receipt,
        (proposal.canonical_parent, proposal.canonical_child),
        &proposal.commitment,
        &expected_prev_pk_b,
        bound.b_pair(),
    ) {
        Ok(dsm::verification::receipt_verification::ReceiptVerifyOutcome::Verified { .. }) => {}
        Ok(dsm::verification::receipt_verification::ReceiptVerifyOutcome::Rejected { reason }) => {
            // The gate is retained (correct — this artifact proved nothing), but
            // the step must NOT be left stranded at `submitted` with no exit.
            // Receipt fields 12-20 are outside every signature, so a middlebox or
            // a single malicious replica can produce a delta that passes the
            // strict decode yet trips a check here. Without this transition, one
            // such artifact pins the proposal at `submitted` forever: `finalized`
            // is the only other reachable state and it needs the very reply that
            // was just refused.
            //
            // This is NOT a rollback. The recipient may already have applied and
            // credited the transfer, so nothing is un-spent or reverted; the step
            // is simply marked as awaiting a VALID replacement artifact for the
            // same commitment, which can still finalize it.
            match waits_for_an_earlier_step(
                &proposal.relationship_key,
                &self_device_id,
                &proposal.counterparty_device_id,
                &bound.b_parent_tip,
            ) {
                Ok(Some(why)) => return CountersignOutcome::Waits(why),
                Ok(None) => {}
                Err(e) => return CountersignOutcome::Unverifiable(e),
            }
            log_refused_artifact(&short, &reason);
            return CountersignOutcome::Rejected(reason);
        }
        Err(e) => {
            log::error!(
                "[storage.sync] ADR 0003 countersign delta {short}.. verification errored: {e}"
            );
            return CountersignOutcome::Unverifiable(format!("verification errored: {e}"));
        }
    }

    // Verified. What it records is the recipient's own heads, in ONE
    // transaction: its EK head, its canonical head, the delta as the
    // countersign_b artifact, and both signers' EK steps. The sender's own
    // finality was decided when the send reached the recipient's inbox.
    let expected_counterparty_head = match crate::storage::client_db::load_cert_chain_head_pubkey(
        &proposal.relationship_key,
        crate::storage::client_db::CertChainSide::Counterparty,
    ) {
        Ok(head) => head,
        Err(e) => {
            log::error!(
                "[storage.sync] §16.6 could not read counterparty head for {short}.. — \
                 refusing to finalize (retry from the durable outbox): {e}"
            );
            return CountersignOutcome::RecordFailed(format!("counterparty head read: {e}"));
        }
    };

    // Pre-tx sanity on the peer's canonical head: the delta's `b_parent_tip`
    // must be the head this sender pins for the recipient (the genesis seed
    // when nothing has been learned yet). A mismatch means the recipient
    // applied this step under a lineage this sender does not know — the
    // artifact proves nothing for THIS relationship state; park it. The
    // in-tx CAS below stays authoritative for the race.
    let genesis_seed = dsm::core::bilateral_transaction_manager::initial_chain_tip_from_device_ids(
        &self_device_id,
        &proposal.counterparty_device_id,
    );
    match crate::storage::client_db::load_counterparty_canonical_head(&proposal.relationship_key) {
        Ok(pinned) => {
            let pinned = pinned.unwrap_or(genesis_seed);
            if pinned != bound.b_parent_tip {
                let reason = format!(
                    "peer canonical head mismatch: delta parent {}.. but this sender pins {}..",
                    crate::util::text_id::encode_base32_crockford(&bound.b_parent_tip[..4]),
                    crate::util::text_id::encode_base32_crockford(&pinned[..4]),
                );
                log_refused_artifact(&short, &reason);
                return CountersignOutcome::Rejected(reason);
            }
        }
        Err(e) => {
            log::error!(
                "[storage.sync] §16.6 could not read the peer canonical head for {short}.. — \
                 refusing to finalize (retry from the durable outbox): {e}"
            );
            return CountersignOutcome::RecordFailed(format!("peer canonical head read: {e}"));
        }
    }

    let content_digest = ArtifactRole::CountersignB.content_digest(&delta.body);
    let countersign_artifact = SenderOutboxArtifact {
        relationship_key: proposal.relationship_key,
        canonical_parent: proposal.canonical_parent,
        proposal_nonce: proposal.nonce_hash,
        role: ArtifactRole::CountersignB,
        submission_id: dsm::crypto::spool_address::artifact_submission_id(&content_digest),
        envelope_bytes: delta.envelope_bytes.clone(),
        content_digest,
        routing_address: None,
    };

    // Both signers' EK step objects for THIS step (3.5b PR4) — byte-identical
    // to the recipient's derivation (same deterministic inputs), so both
    // devices' tracking tables converge on the same content addresses. The
    // recipient freezes and publishes the objects with its admission; the
    // sender only needs the rows.
    let ek_steps = {
        use prost::Message as _;
        let a_prior = match crate::storage::client_db::economic_lineage::latest_ek_step(
            &proposal.relationship_key,
            &self_device_id,
        ) {
            Ok(v) => v.map(|(_, addr, _)| addr),
            Err(e) => {
                return CountersignOutcome::RecordFailed(format!("ek step chain (A): {e}"));
            }
        };
        let b_prior = match crate::storage::client_db::economic_lineage::latest_ek_step(
            &proposal.relationship_key,
            &proposal.counterparty_device_id,
        ) {
            Ok(v) => v.map(|(_, addr, _)| addr),
            Err(e) => {
                return CountersignOutcome::RecordFailed(format!("ek step chain (B): {e}"));
            }
        };
        let a_step_bytes = dsm::types::proto::EkCertStepV1 {
            ek_pk: receipt.ek_pk_a.clone(),
            authority: Some(dsm::types::proto::ek_cert_step_v1::Authority::EkCert(
                receipt.ek_cert_a.clone(),
            )),
            h_n: receipt.parent_tip.to_vec(),
            prior_step_addr: a_prior.map(|a| a.to_vec()),
        }
        .encode_to_vec();
        let b_step_bytes = dsm::types::proto::EkCertStepV1 {
            ek_pk: receipt.ek_pk_b.clone(),
            authority: Some(dsm::types::proto::ek_cert_step_v1::Authority::EkCert(
                receipt.ek_cert_b.clone(),
            )),
            h_n: receipt.parent_tip.to_vec(),
            prior_step_addr: b_prior.map(|a| a.to_vec()),
        }
        .encode_to_vec();
        // This send's own step object, when this device already recorded it:
        // it countersigned a transfer that crossed this send, and recorded the
        // send's step then, on the chain as it stood before the send (owner
        // ruling, 2026-10-29: "both settle"). Taken as built, never rebuilt
        // on the chain as it stands now.
        let a_step_addr = match crate::storage::client_db::economic_lineage::recorded_ek_step_addr(
            &proposal.relationship_key,
            &self_device_id,
            &receipt.ek_pk_a,
        ) {
            Ok(Some(addr)) => addr,
            Ok(None) => dsm::economic::peer_acceptance::ek_cert_step_addr(&a_step_bytes),
            Err(e) => {
                return CountersignOutcome::RecordFailed(format!("ek step chain (A): {e}"));
            }
        };
        vec![
            (
                self_device_id,
                a_step_addr,
                receipt.ek_pk_a.clone(),
                a_step_bytes,
            ),
            (
                proposal.counterparty_device_id,
                match &recorded_b {
                    Some((addr, _)) => *addr,
                    None => dsm::economic::peer_acceptance::ek_cert_step_addr(&b_step_bytes),
                },
                receipt.ek_pk_b.clone(),
                b_step_bytes,
            ),
        ]
    };

    match crate::storage::client_db::record_countersign_atomically(
        &crate::storage::client_db::CountersignRecord {
            relationship_key: &proposal.relationship_key,
            counterparty_device_id: &proposal.counterparty_device_id,
            commitment: &proposal.commitment,
            expected_counterparty_head: expected_counterparty_head.as_deref(),
            // A step recorded already is behind the head or at it: the head stays.
            new_counterparty_head: match (&recorded_b, &expected_counterparty_head) {
                (Some(_), Some(head)) => head,
                _ => &receipt.ek_pk_b,
            },
            peer_pair: bound.b_pair(),
            genesis_seed,
            countersign_b: &countersign_artifact,
            ek_steps: &ek_steps,
        },
    ) {
        Ok(()) => {
            log::info!(
                "[storage.sync] countersign recorded: commitment={short}.. tx={} (the \
                 recipient's EK and canonical heads pinned for its next step)",
                proposal.tx_id
            );
            // A relationship step's countersignature is the other side's
            // signature on it (Amendment A33): the relationship is established,
            // or ended, on both sides from here.
            if proposal.is_lifecycle_step() {
                if let Err(e) = crate::handlers::relationship_lifecycle::record_step_countersigned(
                    &proposal.counterparty_device_id,
                ) {
                    log::error!(
                        "[storage.sync] the relationship step finalized but its state did not \
                         move: {e}"
                    );
                }
            }
            CountersignOutcome::Recorded
        }
        Err(e) => {
            log::error!(
                "[storage.sync] countersign record failed for {short}.. — nothing \
                 committed, read again on the next sync: {e}"
            );
            CountersignOutcome::RecordFailed(e.to_string())
        }
    }
}

/// A delta that proved nothing records nothing (MR-DSM-0018): the step stays
/// `submitted`, so a valid artifact for the same commitment still finalizes it,
/// and the refused bytes are raw material, never a verdict on the transfer.
fn log_refused_artifact(short: &str, reason: &str) {
    log::error!(
        "[storage.sync] ADR 0003 countersign delta {short}.. REFUSED: {reason} — nothing \
         recorded; the step stays submitted for a valid artifact"
    );
}

/// Deliver this device's held acceptance replies of one kind (`which`).
///
/// A relationship step's reply goes out from the sync sweep, addressed to the
/// tip the step's sender polls (the projection parent captured at PREPARE). A
/// payment's acceptance comes here only when such a reply follows it, and goes
/// to that reply's tip, or before a request to restart this device's keys, and
/// goes to that request's (`at_tip`); otherwise it rides this device's next
/// step to that payer, by reference (`sdk::payment_adjacency`). Nothing about the payment waits on it (owner,
/// 2026-12-21: "It doesn't need to be done to finalize or at all during the
/// end of the current transaction. It's done at the beginning and the setup
/// of the one coming up.").
///
/// The sender's identity comes from the STORED contact (genesis + device id),
/// never from wire material. Returns how many were delivered; the first
/// failure is returned as an error, the reply left unmarked for the next try.
pub(crate) async fn deliver_acceptance_replies(
    storage_endpoints: &[String],
    core_sdk: std::sync::Arc<crate::sdk::core_sdk::CoreSDK>,
    which: crate::storage::client_db::RepliesOf,
    at_tip: Option<&[u8; 32]>,
) -> Result<usize, String> {
    use crate::storage::client_db::{mark_reply_submitted, pending_outbound_replies};

    let pending = pending_outbound_replies(which).map_err(|e| e.to_string())?;
    if pending.is_empty() {
        return Ok(0);
    }
    let local_device_b32 = match crate::sdk::app_state::AppState::get_device_id() {
        Some(d) if d.len() == 32 => crate::util::text_id::encode_base32_crockford(&d),
        _ => return Err("local device_id unavailable for reply delivery".to_string()),
    };
    let mut b0x =
        crate::sdk::b0x_sdk::B0xSDK::new(local_device_b32, core_sdk, storage_endpoints.to_vec())
            .map_err(|e| format!("B0xSDK init for replies: {e}"))?;
    let mut delivered = 0usize;
    for (i, reply) in pending.iter().enumerate() {
        let short = crate::util::text_id::encode_base32_crockford(&reply.commitment[..4]);
        let contact =
            crate::storage::client_db::get_contact_by_device_id(&reply.counterparty_device_id)
                .map_err(|e| format!("reply {short}..: contact unreadable: {e}"))?
                .ok_or_else(|| format!("reply {short}..: its sender is not a contact"))?;
        let sender_genesis = <[u8; 32]>::try_from(contact.genesis_hash.as_slice())
            .map_err(|e| format!("reply {short}..: contact genesis is not 32 bytes: {e}"))?;
        let step = pending[i..]
            .iter()
            .find(|r| !r.moves_value && r.counterparty_device_id == reply.counterparty_device_id);
        let tip = match (at_tip, step) {
            (Some(tip), _) => *tip,
            (None, Some(step)) => step.projection_parent_tip,
            (None, None) => reply.projection_parent_tip,
        };
        // The stored row keeps the FULL countersigned receipt; only the B-side
        // delta derived from it goes on the wire (ADR 0003).
        let msg_id = b0x
            .submit_acceptance_reply(
                &sender_genesis,
                &reply.counterparty_device_id,
                &tip,
                &reply.commitment,
                &reply.receipt_bytes,
                (reply.applied_parent_tip_b, reply.applied_child_tip_b),
            )
            .await
            .map_err(|e| format!("reply {short}.. not delivered: {e}"))?;
        mark_reply_submitted(&reply.commitment).map_err(|e| e.to_string())?;
        delivered += 1;
        log::info!(
            "[storage.sync] acceptance delivered msg={}.. commitment={short}..",
            &msg_id[..8.min(msg_id.len())],
        );
    }
    Ok(delivered)
}

/// Upper bound on frozen sends re-driven per poll, so a dead network cannot pin
/// the poller for minutes replaying a backlog. Anything past the bound waits for
/// the next poll; ordering by `created_at` keeps cross-transfer causality.
const OUTBOX_RESUBMIT_ROWS_PER_POLL: usize = 8;

/// Whose path a sync runs on: any caller's, or a payment's own
/// ([`AppRouterImpl::run_payment_path_sync_request`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncPath {
    Ordinary,
    Payment,
}

impl AppRouterImpl {
    /// liveness — replay every unsettled frozen send through the shared
    /// delivery primitive. Returns how many logical sends reached full quorum
    /// on this pass.
    ///
    /// Selection is `unsettled_sender_outbox()`: `pending_submit`, `submitting`
    /// and `submission_uncertain`. All three mean "may or may not have entered
    /// the network"; replay is idempotent by id, so they are treated alike. Rows
    /// this process is already delivering (first attempt still on the wire) are
    /// skipped — that is traffic suppression, not a correctness guard.
    ///
    /// Per row: load the frozen artifacts, deliver the whole set, and only on
    /// complete success CAS the row to `submitted`. A partial or failed delivery
    /// leaves the row exactly as it was; the next sweep replays the whole
    /// frozen set again. There is deliberately no half-delivered state.
    pub(crate) async fn resubmit_unsettled_sender_outbox(
        &self,
        device_id_b32: &str,
        storage_endpoints: &[String],
    ) -> Result<u32, String> {
        use crate::storage::client_db::{
            bind_sender_outbox_message_ids, load_sender_outbox_artifacts,
            mark_sender_proposal_submitted_if_proposed, unsettled_sender_outbox, DeliveryInFlight,
        };

        let rows =
            unsettled_sender_outbox().map_err(|e| format!("unsettled_sender_outbox: {e}"))?;
        if rows.is_empty() {
            return Ok(0);
        }
        if storage_endpoints.is_empty() {
            return Err("no storage endpoints configured; cannot resubmit".to_string());
        }

        let mut b0x = crate::sdk::b0x_sdk::B0xSDK::new(
            device_id_b32.to_string(),
            self.core_sdk.clone(),
            storage_endpoints.to_vec(),
        )
        .map_err(|e| format!("B0xSDK init for resubmit: {e}"))?;
        let retry = crate::sdk::b0x_sdk::B0xRetryConfig::default();

        let mut delivered = 0u32;
        let total = rows.len();
        for row in rows.into_iter().take(OUTBOX_RESUBMIT_ROWS_PER_POLL) {
            let Some(_slot) = DeliveryInFlight::claim(
                &row.relationship_key,
                &row.canonical_parent,
                &row.proposal_nonce,
            ) else {
                log::debug!(
                    "[storage.sync] outbox resubmit: {} in flight in this process; skipping",
                    row.submission_id
                );
                continue;
            };

            // Only the INITIAL-send artifacts are replayed here (the A-side
            // evidence); a received delta is never re-sent. An unsettled row cannot
            // hold either yet, but the resubmit sweep can race a finalize — so
            // it must never see non-initial roles.
            let artifacts: Vec<_> = match load_sender_outbox_artifacts(
                &row.relationship_key,
                &row.canonical_parent,
                &row.proposal_nonce,
            ) {
                Ok(a) => a
                    .into_iter()
                    .filter(|a| crate::storage::client_db::is_initial_send_artifact(a.role))
                    .collect(),
                Err(e) => {
                    log::warn!(
                        "[storage.sync] outbox resubmit: {} artifacts unreadable; leaving \
                         {} for the next sweep: {e}",
                        row.submission_id,
                        row.status
                    );
                    continue;
                }
            };

            log::info!(
                "[storage.sync] outbox resubmit: replaying {} ({} bytes, {} artifact(s), \
                 was {}) to frozen route {}..",
                row.submission_id,
                row.envelope_bytes.len(),
                artifacts.len(),
                row.status,
                &row.routing_address[..row.routing_address.len().min(12)]
            );

            // The acceptances this step opens with, to quorum, then the step
            // whose key chains to the newest of them, as on its first attempt.
            let mut opened_with = Vec::new();
            let delivery = match crate::sdk::payment_adjacency::publish_for(&row, &artifacts).await
            {
                Ok(published) => {
                    opened_with = published;
                    b0x.deliver_frozen_logical_send(&row, &artifacts, &retry)
                        .await
                }
                Err(e) => Err(dsm::types::error::DsmError::network(
                    format!("the acceptances this step opens with: {e}"),
                    None::<std::io::Error>,
                )),
            };
            match delivery {
                Ok(_) => {
                    crate::sdk::payment_adjacency::mark_delivered(&opened_with);
                    // Metadata binds. Guarded / non-authoritative; failure here
                    // never un-delivers anything.
                    if let Err(e) = mark_sender_proposal_submitted_if_proposed(
                        &row.relationship_key,
                        &row.canonical_parent,
                        &row.submission_id,
                    ) {
                        log::warn!(
                            "[storage.sync] outbox resubmit: {} proposal bind skipped: {e}",
                            row.submission_id
                        );
                    }
                    if row.message_ids.is_none() {
                        if let Err(e) = bind_sender_outbox_message_ids(
                            &row.relationship_key,
                            &row.canonical_parent,
                            &row.proposal_nonce,
                            &row.submission_id,
                        ) {
                            log::warn!(
                                "[storage.sync] outbox resubmit: {} message-id bind failed \
                                 (spool cleanup metadata only): {e}",
                                row.submission_id
                            );
                        }
                    }
                    // A storage quorum took it into the recipient's inbox:
                    // the send is final here.
                    match crate::storage::client_db::finalize_on_delivery_atomically(&row) {
                        Ok(crate::storage::client_db::DeliveryFinality::Finalized) => {
                            delivered += 1;
                            log::info!(
                                "[storage.sync] ✅ outbox resubmit: {} delivered and final",
                                row.submission_id
                            );
                            emit_authoritative_wallet_refresh();
                        }
                        Ok(crate::storage::client_db::DeliveryFinality::AlreadyFinal) => {
                            log::info!(
                                "[storage.sync] outbox resubmit: {} delivered but the row already \
                             progressed past the unsettled states; leaving it",
                                row.submission_id
                            )
                        }
                        Err(e) => log::warn!(
                            "[storage.sync] outbox resubmit: {} delivered but its finalization \
                             failed; the next sweep replays it: {e}",
                            row.submission_id
                        ),
                    }
                }
                Err(e) => {
                    // Not proof of non-delivery. Row stays exactly as it was —
                    // no status write at all — and the whole frozen set is
                    // replayed on the next sweep.
                    log::warn!(
                        "[storage.sync] outbox resubmit: {} not fully delivered (row unchanged, \
                         will retry): {e}",
                        row.submission_id
                    );
                }
            }
        }

        if total > OUTBOX_RESUBMIT_ROWS_PER_POLL {
            log::info!(
                "[storage.sync] outbox resubmit: {} of {} unsettled rows attempted this poll; \
                 remainder next poll",
                OUTBOX_RESUBMIT_ROWS_PER_POLL,
                total
            );
        }
        Ok(delivered)
    }

    /// ADR 0003 — drive every staged pair still in flight.
    ///
    /// Selection is `pairs_in_flight()`, read from the store every poll, so a
    /// process that died anywhere between binding and release is driven forward
    /// by what the store durably holds. A BOUND pair goes through the acceptance
    /// sequence, unchanged in order:
    ///
    ///   PREPARE (persist the exact B countersignature, BEFORE apply)
    ///   → APPLY (one atomic full-state tx, lookup-before-execute; the pair is
    ///     marked accepted inside that transaction)
    ///   → CONVERGE (projection sync, CAS both heads, enqueue reply)
    ///   → FINISH the economic admission
    ///
    /// PREPARE runs INSIDE the apply closure, so it is guaranteed to precede
    /// apply; `recover_incomplete_acceptances` iterates journals only.
    ///
    /// Every ACCEPTED pair — accepted in this pass or an earlier one — is then
    /// finished: its history row is written from the verified operation if it
    /// is not there yet, and the observed id of every copy of both halves is
    /// returned to be marked consumed. The pair is released only once those
    /// markers land.
    ///
    /// The tip a staged step from `sender` was composed on
    /// ([`tip_composed_on`]).
    ///
    /// [`tip_composed_on`]: crate::handlers::app_router_impl::tip_composed_on
    pub(crate) async fn staged_step_parent(
        &self,
        pair: &crate::storage::client_db::recipient_staging::StagedPair,
        sender: &[u8; 32],
    ) -> Result<[u8; 32], String> {
        let contact = crate::storage::client_db::get_contact_by_device_id(sender)
            .map_err(|e| format!("the sender contact is unreadable: {e}"))?
            .ok_or_else(|| "the sender is not a contact".to_string())?;
        let genesis = self
            .core_sdk
            .local_genesis_hash()
            .await
            .map_err(|e| format!("local genesis unavailable: {e}"))?;
        let genesis = <[u8; 32]>::try_from(genesis.as_slice())
            .map_err(|e| format!("local genesis is not 32 bytes: {e}"))?;
        let read_on = crate::storage::client_db::recipient_staging::observed_ids_of_pair(pair)
            .map_err(|e| format!("where its copies were read: {e}"))?;
        crate::handlers::app_router_impl::tip_composed_on(
            (&self.device_id_bytes, &genesis),
            &contact,
            &read_on,
        )
    }

    /// Returns the `(address, message_id)` pairs to mark consumed, the pairs to
    /// release once they are, and every failure the pass met.
    pub(crate) async fn complete_staged_pairs(
        &self,
    ) -> (
        Vec<(String, String)>,
        Vec<crate::storage::client_db::recipient_staging::StagedPair>,
        Vec<String>,
    ) {
        use crate::handlers::recipient_accept::{accept_bound_pair, verified_pair, VerifiedStep};
        use crate::handlers::recipient_receipt as rr;
        use crate::storage::client_db::recipient_staging::{self, PairState, StagedPair};

        let mut consumed: Vec<(String, String)> = Vec::new();
        let mut release: Vec<StagedPair> = Vec::new();
        let mut failures: Vec<String> = Vec::new();

        let pairs = match recipient_staging::pairs_in_flight() {
            Ok(p) => p,
            Err(e) => {
                failures.push(format!("split-transfer staging is unreadable: {e}"));
                return (consumed, release, failures);
            }
        };
        if pairs.is_empty() {
            return (consumed, release, failures);
        }

        let self_device = match crate::handlers::recipient_dispatch::this_device() {
            Ok(d) => d,
            Err(e) => {
                failures.push(format!("split-transfer completion: {e}"));
                return (consumed, release, failures);
            }
        };
        let self_device_b32 = crate::util::text_id::encode_base32_crockford(&self_device);

        // Another handler is creating or finishing this device's admission:
        // it is that handler's until it returns, and every apply would be
        // fenced behind it, so the whole pass is held (pairs stay bound,
        // retried next poll). Otherwise every admission this pass creates,
        // and the one Step 0 resumes, is this pass's until it returns (owner
        // ruling, 2026-10-30).
        if self.core_sdk.admission_handler_running() {
            failures.push(
                "an economic admission's handler is running; every pair is held for the next \
                 pass"
                    .to_string(),
            );
            return (consumed, release, failures);
        }
        let _admission_handler = self.core_sdk.admission_handler();

        // ── Step 0 (3.5b PR4): a pending economic admission is DEVICE-global
        // — resume it before any pair. Still pending afterwards means our own
        // quorum is unreachable; every apply would be fenced, so hold the
        // whole pass (pairs stay bound, retried next poll).
        if let Some(pending) = self
            .core_sdk
            .device_head()
            .and_then(|h| h.pending_economic_admission().cloned())
        {
            let resumed = match crate::sdk::economic_admission_flow::committed_network_id() {
                Ok(net) => crate::sdk::economic_admission_flow::resume_pending_admission(
                    &self.core_sdk,
                    &net,
                    pending,
                )
                .await
                .map(|_| ()),
                Err(e) => Err(e),
            };
            if let Err(e) = resumed {
                failures.push(format!(
                    "a pending economic admission could not be finished ({e}); every pair is \
                     held for resume"
                ));
                return (consumed, release, failures);
            }
        }

        for mut pair in pairs {
            // Everything below reads the pair's meaning from the staged
            // signed material, re-derived now — never from a copy's wrapper.
            let v = match verified_pair(&pair) {
                Ok(v) => v,
                Err(e) => {
                    failures.push(format!("split transfer: {e}"));
                    continue;
                }
            };
            let name = v.transfer_name();
            let sender_device: [u8; 32] = v.sender;
            let sender_b32 = crate::util::text_id::encode_base32_crockford(&sender_device);
            let rel_key = dsm::core::bilateral_transaction_manager::compute_smt_key(
                &sender_device,
                &self_device,
            );

            // A relationship's lifecycle step (Amendment A33) is applied
            // with nothing economic: no policy, no prevalidation, no
            // admission, no release. Accepted, it is converged and answered
            // as a transfer is.
            if pair.state == PairState::Bound {
                if let Some(step) = v.lifecycle_step() {
                    match self.complete_lifecycle_pair(&v, step).await {
                        Ok(stored) => pair = stored,
                        Err(e) => {
                            failures.push(format!("relationship step {name}: {e}"));
                            continue;
                        }
                    }
                }
            }
            if pair.state == PairState::Bound {
                let sender_ak = match resolve_trusted_sender_ak(&sender_b32) {
                    Ok(k) => k,
                    Err(e) => {
                        failures.push(format!("split transfer {name}: {e}"));
                        continue;
                    }
                };
                let (ak_pk, ak_sk) = match self.wallet.ak_keypair_for_cert_chain() {
                    Ok(p) => p,
                    Err(e) => {
                        failures.push(format!(
                            "split transfer {name}: AK keypair unavailable: {e}"
                        ));
                        continue;
                    }
                };
                let (sender_kyber_pk, sender_genesis) =
                    match crate::storage::client_db::get_contact_by_device_id(&sender_device) {
                        Ok(Some(c)) => {
                            let genesis: [u8; 32] = match c.genesis_hash.as_slice().try_into() {
                                Ok(g) => g,
                                Err(e) => {
                                    failures.push(format!(
                                        "split transfer {name}: the sender contact's genesis is \
                                         not 32 bytes: {e}"
                                    ));
                                    continue;
                                }
                            };
                            (c.kyber_public_key.clone(), genesis)
                        }
                        Ok(None) => {
                            failures.push(format!(
                                "split transfer {name}: the sender is no longer a contact"
                            ));
                            continue;
                        }
                        Err(e) => {
                            failures.push(format!(
                                "split transfer {name}: sender contact unreadable: {e}"
                            ));
                            continue;
                        }
                    };

                // ── IN HAND, BEFORE ANY READ (MR-DSM-0029, G13) ──────────────
                // The token's committed policy is state this device holds, so a
                // transfer the policy does not permit is refused here, before
                // prevalidation reads the sender's register. The apply checks it
                // again, under the state-machine lock.
                if let Err(e) = self.core_sdk.enforce_policy_for_operation(&v.signed_op) {
                    failures.push(format!("split transfer {name}: {e}"));
                    continue;
                }
                // The sender's A-side head this device pinned is state it holds,
                // so a signed parent that is not that head (the genesis seed
                // before any step) is refused here too, before prevalidation
                // reads the sender's register. A pinned head that is already
                // the signed child is a pair this device applied: the apply
                // reports it as a duplicate. The apply pins the parent again,
                // under the state-machine lock.
                let pinned_head = match crate::storage::client_db::pinned_counterparty_a_head(
                    &rel_key,
                ) {
                    Ok(Some(pinned)) => pinned,
                    // No row is a fresh relationship: its one tip both sides
                    // derive is the genesis seed.
                    Ok(None) => {
                        dsm::core::bilateral_transaction_manager::initial_chain_tip_from_device_ids(
                            &self_device,
                            &sender_device,
                        )
                    }
                    Err(e) => {
                        failures.push(format!(
                            "split transfer {name}: the sender's pinned head is unreadable: {e}"
                        ));
                        continue;
                    }
                };
                if v.receipt.parent_tip != pinned_head && v.receipt.child_tip != pinned_head {
                    failures.push(format!(
                        "split transfer {name}: the signed parent is not the sender's head this \
                         device pinned"
                    ));
                    continue;
                }

                // ── PREVALIDATION (3.5b PR4, corrections 3+5+8): every foreign
                // dependency that CAN be established before local acceptance IS
                // established here — the sender's validated debit, the binding
                // of the signed bytes to it, EK portability, and the Stored
                // evidence closure — async, BEFORE the relationship lock,
                // before any durable econ state. The debit is located by the
                // hints the copies carried; a hint that does not resolve is not
                // a verdict on the transfer, and another copy's hint may.
                let hints = match recipient_staging::locator_hints(&pair.op_id) {
                    Ok(h) => h,
                    Err(e) => {
                        failures.push(format!("split transfer {name}: locator hints: {e}"));
                        continue;
                    }
                };
                // Every locator's refusal, reported if none resolves: a hint
                // that does not resolve is no verdict while another may.
                let mut resolved = None;
                let mut refused = Vec::new();
                for hint in hints {
                    let incoming = crate::sdk::economic_admission_flow::IncomingTransfer {
                        canonical_operation_bytes: &v.canonical_operation_bytes,
                        signature: &v.signature,
                        hint,
                        evidence_bytes: &v.evidence_bytes,
                    };
                    match crate::sdk::economic_admission_flow::prevalidate_incoming_transfer_admission(
                        &self.core_sdk,
                        &sender_genesis,
                        &sender_device,
                        &sender_ak,
                        &incoming,
                        &rel_key,
                    )
                    .await
                    {
                        Ok(p) => {
                            resolved = Some((p, hint));
                            break;
                        }
                        Err(refusal) => {
                            use crate::sdk::economic_admission_flow::PrevalidationRefusal as PR;
                            refused.push(match &refusal {
                                PR::Terminal(m) | PR::Quarantined(m) => format!(
                                    "not admissible at locator {hint:?}: economic \
                                     prevalidation: {m}"
                                ),
                                PR::Incomplete(m) => format!("held at locator {hint:?}: {m}"),
                            });
                        }
                    }
                }
                let Some((prereqs, admitted_hint)) = resolved else {
                    let why = if refused.is_empty() {
                        "held: no copy names a locator for the sender's debit".to_string()
                    } else {
                        refused.join("; ")
                    };
                    failures.push(format!("split transfer {name}: {why}"));
                    continue;
                };
                let wrap_key = match crate::init::current_chain_head_at_rest_key() {
                    Ok(k) => k,
                    Err(e) => {
                        failures.push(format!("split transfer {name}: wrap key unavailable: {e}"));
                        continue;
                    }
                };
                let core_sdk = self.core_sdk.clone();
                let (econ_genesis, econ_devid) = match core_sdk.device_head() {
                    Some(h) => (h.genesis_digest(), h.devid()),
                    None => {
                        failures.push(format!("split transfer {name}: no device head"));
                        continue;
                    }
                };
                let mut prereqs = prereqs;
                let econ_tree = std::cell::RefCell::new(std::mem::replace(
                    &mut prereqs.tree,
                    dsm::economic::tree::EconomicSmt::new(),
                ));
                let admission_build: std::cell::RefCell<
                    Option<crate::sdk::economic_admission_flow::RecipientAdmissionBuild>,
                > = std::cell::RefCell::new(None);
                let mut accepted_admission: Option<
                    dsm::economic::admission::PendingEconomicAdmission,
                > = None;

                // Relationship exclusion across prepare → apply → converge.
                let rel_lock = rr::relationship_lock(&rel_key);
                let _rel_guard = rel_lock.lock_owned().await;
                // The tip this transfer steps from: the one it was composed on.
                let projection_parent = match self.staged_step_parent(&pair, &sender_device).await {
                    Ok(tip) => tip,
                    Err(e) => {
                        failures.push(format!("split transfer {name}: {e}"));
                        continue;
                    }
                };

                let sender_b32_for_apply = sender_b32.clone();
                let decision = accept_bound_pair(&v, |v| {
                    // The verified transfer must be byte-identical to what
                    // prevalidation validated.
                    if v.canonical_operation_bytes != prereqs.pinned_canonical_bytes {
                        return Err(
                            "verified transfer differs from the prevalidated bytes".to_string()
                        );
                    }
                    // Everything derives from the VERIFIED transfer. The
                    // transition entropy is the receipt's canonical field 21 —
                    // the one value Core derived inside the sender's advance
                    // (Part VII step 3) — and it is what BOTH receipt hashes
                    // take here; the transfer nonce stays inside the
                    // operation bytes.
                    let signed_parent = v.receipt.parent_tip;
                    let signed_child = v.receipt.child_tip;
                    let transition_entropy = v.receipt.transition_entropy;
                    let signed_sigma = dsm::core::bilateral_transaction_manager::compute_precommit(
                        &signed_parent,
                        &v.canonical_operation_bytes,
                        &transition_entropy,
                    )
                    .map_err(|e| format!("the signed step's C_pre: {e}"))?;
                    // The signed pair alone decides the apply (AWYPCNK8); the
                    // projection steps from `projection_parent`, above.
                    let projection_target = crate::sdk::relationship_slot::reached(
                        &projection_parent,
                        &v.canonical_operation_bytes,
                        &transition_entropy,
                    )
                    .map_err(|e| format!("the tip the step reaches: {e}"))?;

                    // APPLY — the one production canonical apply, STAGED: the
                    // B artifacts are generated in the pre-write window from the
                    // exact AdvanceOutcome (its relationship pair is what sig_b
                    // authenticates); the journal, the EK steps and the pair's
                    // acceptance are written INSIDE the apply transaction with
                    // the nonce and the canonical record.
                    let tx_id = crate::types::identifiers::TransactionId::new(v.transfer_name());
                    let receipt = &v.receipt;
                    let op_id = v.pair.op_id;
                    let VerifiedStep::Transfer(terms) = &v.step else {
                        return Err("a relationship step is not applied as a transfer".to_string());
                    };
                    core_sdk
                        .apply_incoming_transfer_staged(
                            v.signed_op.clone(),
                            terms,
                            &tx_id,
                            &sender_b32_for_apply,
                            &v.canonical_operation_bytes,
                            signed_parent,
                            signed_child,
                            transition_entropy,
                            |outcome, b_pair| {
                                let b_art = rr::generate_b_artifacts_from_inbound(
                                    receipt,
                                    &signed_sigma,
                                    &sender_kyber_pk,
                                    &ak_pk,
                                    &ak_sk,
                                    &wrap_key,
                                    b_pair,
                                )
                                .map_err(|e| {
                                    dsm::types::error::DsmError::invalid_operation(format!(
                                        "B-side acceptance artifacts: {e}"
                                    ))
                                })?;
                                // The recipient's admission, from the EXACT
                                // prepared successor: countersign wire bytes →
                                // EK steps → acceptance bundle → PeerDebit
                                // facts (the addr an OUTPUT) → witness/manifest
                                // → the signed release. All frozen with the
                                // accept transaction below.
                                let built =
                                    crate::sdk::economic_admission_flow::build_recipient_admission(
                                        &prereqs,
                                        &mut econ_tree.borrow_mut(),
                                        &econ_genesis,
                                        &econ_devid,
                                        &outcome.new_chain_state,
                                        &v.signed_op,
                                        &b_art,
                                        &crate::sdk::economic_admission_flow::IncomingTransfer {
                                            canonical_operation_bytes: &v.canonical_operation_bytes,
                                            signature: &v.signature,
                                            hint: admitted_hint,
                                            evidence_bytes: &v.evidence_bytes,
                                        },
                                        &rel_key,
                                    )?;
                                *admission_build.borrow_mut() = Some(built);
                                Ok(b_art)
                            },
                            |tx, _outcome, artifacts| {
                                let build_ref = admission_build.borrow();
                                let built = build_ref.as_ref().ok_or_else(|| {
                                    dsm::types::error::DsmError::internal(
                                        "recipient admission missing at write",
                                        None::<std::convert::Infallible>,
                                    )
                                })?;
                                crate::storage::client_db::insert_prepared_acceptance_journal_with_conn(
                                    tx,
                                    &rr::journal_row(
                                        artifacts,
                                        rel_key,
                                        signed_parent,
                                        (projection_parent, projection_target),
                                        rr::AcceptedStep::Transfer,
                                    ),
                                )
                                .map_err(|e| {
                                    dsm::types::error::DsmError::internal(
                                        format!("in-tx acceptance journal insert failed: {e}"),
                                        None::<std::convert::Infallible>,
                                    )
                                })?;
                                // The signer-chain steps become part of the SAME
                                // atomic acceptance — without them the NEXT
                                // acceptance bundle's ancestry is unwalkable.
                                for (signer, addr, pk) in &built.ek_step_rows {
                                    crate::storage::client_db::economic_lineage::append_ek_step_with_conn(
                                        tx, &rel_key, signer, addr, pk,
                                    )
                                    .map_err(|e| {
                                        dsm::types::error::DsmError::internal(
                                            format!("in-tx EK step append failed: {e}"),
                                            None::<std::convert::Infallible>,
                                        )
                                    })?;
                                }
                                // The pair is accepted in the SAME transaction:
                                // the apply and its acceptance commit together,
                                // so no crash leaves an applied pair unaccepted.
                                recipient_staging::mark_pair_accepted_with_conn(tx, &op_id)
                                    .map_err(|e| {
                                        dsm::types::error::DsmError::internal(
                                            format!("in-tx pair acceptance failed: {e}"),
                                            None::<std::convert::Infallible>,
                                        )
                                    })?;
                                Ok(())
                            },
                            Some(crate::sdk::core_sdk::AdmissionPlan {
                                prepared: prereqs.prepared.clone(),
                                storage_set_id: prereqs.set.id(),
                                build: Box::new(|_o| {
                                    let built = admission_build.borrow();
                                    let built = built.as_ref().ok_or_else(|| {
                                        dsm::types::error::DsmError::internal(
                                            "admission parts missing at commit",
                                            None::<std::convert::Infallible>,
                                        )
                                    })?;
                                    Ok((built.parts.coords, built.parts.artifacts.clone()))
                                }),
                                accepted_out: &mut accepted_admission,
                                commit: crate::sdk::core_sdk::AdmissionCommit::WithAdvance,
                            }),
                        )
                        .map_err(|e| format!("apply failed: {e}"))
                });

                let acceptance = match decision {
                    Ok((acceptance, stored)) => {
                        pair = stored;
                        acceptance
                    }
                    Err(e) => {
                        failures.push(format!("split transfer {name}: {e}"));
                        continue;
                    }
                };
                log::info!("[storage.sync] ADR 0003 completion: {name} {acceptance:?}");
                // The credit is applied and accepted durably: the page shows it
                // now, not after this device's own admission and release that
                // follow, which held the receiver's screen ~3.7 s on the rig
                // phones (2026-11-21). The sync's end refreshes it again.
                match acceptance {
                    crate::handlers::recipient_accept::Acceptance::AcceptedFresh => {
                        crate::host::post_event("dsm-wallet-refresh", &[]);
                    }
                    crate::handlers::recipient_accept::Acceptance::AcceptedDuplicate => {}
                }
                // CONVERGE from durable state — tip sync, CAS both heads,
                // enqueue the B reply. Idempotent when already complete. On
                // failure the pair stays accepted and
                // `recover_incomplete_acceptances` converges it next poll from
                // the journal + apply record.
                let parent = v.receipt.parent_tip;
                let converged = match (
                    crate::storage::client_db::get_acceptance_journal(&rel_key, &parent),
                    crate::storage::client_db::get_canonical_apply_identity(&rel_key, &parent),
                ) {
                    (Ok(Some(journal)), Ok(Some(record))) => {
                        rr::converge_accepted_locked(&journal, &record, &wrap_key)
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    }
                    (journal, record) => Err(format!(
                        "journal/apply-record missing after accept (journal {}, record {})",
                        presence(&journal),
                        presence(&record)
                    )),
                };
                if let Err(e) = converged {
                    failures.push(format!(
                        "split transfer {name}: accepted; convergence deferred: {e}"
                    ));
                    if let Err(e) = mark_contact_needs_online_reconcile_and_refresh(&sender_device)
                    {
                        failures.push(e);
                    }
                    continue;
                }
                // The history shows the credit from here, as the balance does,
                // and not only once this device's own admission is finished
                // below (2026-12-25: an account's receiving screen, which reads
                // the history, showed goods 6 s after they were credited). A row
                // that could not be stored is stored before the release.
                if let Err(e) =
                    ensure_received_history(&self.wallet, &v, &sender_b32, &self_device_b32)
                {
                    failures.push(format!("split transfer {name} history: {e}"));
                }
                // ── FINISH the admission (3.5b PR4): publish → register →
                // validate → admit. Runs with the relationship lock still held
                // but needs no lock semantics of its own; the terminal admission
                // transaction promotes the HELD reply (the release) to
                // deliverable. On failure: accepted-but-held; the poll-level
                // resume (Step 0) finishes the SAME admission next pass.
                if let Some(pending) = accepted_admission.take() {
                    let Some(built) = admission_build.borrow_mut().take() else {
                        failures.push(format!(
                            "split transfer {name}: admission accepted with no build \
                             (invariant violated); held for resume"
                        ));
                        continue;
                    };
                    if let Err(e) = crate::sdk::economic_admission_flow::finish_admission(
                        &self.core_sdk,
                        &prereqs.network_id,
                        &prereqs.set,
                        &prereqs.validated,
                        built.parts.witness,
                        built.parts.manifest,
                        crate::sdk::economic_admission_flow::AdmittedSubstrate::Dsm,
                        pending,
                        Vec::new(),
                    )
                    .await
                    {
                        // Nothing diverged: the projection has converged above.
                        // The pending admission holds this device's applies and
                        // sends until Step 0 finishes it on a later pass, which
                        // delivers the release.
                        failures.push(format!(
                            "split transfer {name}: accepted; economic admission held for \
                             resume ({e}); release undelivered"
                        ));
                        continue;
                    }
                }
            }

            // ACCEPTED — in this pass or an earlier one. The history row, from
            // the verified operation, before anything is released: already there
            // unless an earlier pass stopped before it.
            if let Err(e) = ensure_received_history(&self.wallet, &v, &sender_b32, &self_device_b32)
            {
                failures.push(format!("split transfer {name} history: {e}"));
                continue;
            }
            // Only the ids an honest sender spools this pair's halves under
            // are consumed, recomputed here from the halves themselves: the
            // transfer's from its receipt's commitment, the evidence's from
            // its own bytes. A copy of this pair observed under any other id
            // was re-posted under an id its content does not name, and
            // consuming that id would hide whatever honest message holds it.
            // That copy is read once more, decided, and passed over by its
            // content.
            let evidence_name = dsm::crypto::spool_address::artifact_submission_id(
                &dsm::crypto::spool_address::ArtifactRole::EvidenceA
                    .content_digest(&v.evidence_bytes),
            );
            match recipient_staging::observed_ids_of_pair(&pair) {
                Ok(ids) => consumed.extend(
                    ids.into_iter()
                        .filter(|(_, id)| *id == name || *id == evidence_name),
                ),
                Err(e) => {
                    failures.push(format!(
                        "split transfer {name}: observations unreadable: {e}"
                    ));
                    continue;
                }
            }
            release.push(pair);
        }

        (consumed, release, failures)
    }

    /// A sync on a payment's path (`wallet.send`'s preflight and its wait for
    /// the recipient's certificate): the same pull, processing and push as any
    /// sync, but the backlog sweeps are left to the next sync off the path:
    /// they are this device's standing debts, never the payment's.
    pub(crate) async fn run_payment_path_sync_request(
        &self,
        req: generated::StorageSyncRequest,
    ) -> Result<generated::StorageSyncResponse, String> {
        self.run_sync_request_on(req, SyncPath::Payment).await
    }

    pub(crate) async fn run_storage_sync_request(
        &self,
        req: generated::StorageSyncRequest,
    ) -> Result<generated::StorageSyncResponse, String> {
        self.run_sync_request_on(req, SyncPath::Ordinary).await
    }

    async fn run_sync_request_on(
        &self,
        req: generated::StorageSyncRequest,
        path: SyncPath,
    ) -> Result<generated::StorageSyncResponse, String> {
        let pack = generated::ArgPack {
            codec: generated::Codec::Proto as i32,
            body: req.encode_to_vec(),
            ..Default::default()
        };

        let result = self
            .storage_sync_route_on(&pack.encode_to_vec(), path)
            .await;

        if !result.success {
            return Err(result
                .error_message
                .unwrap_or_else(|| "storage.sync failed".to_string()));
        }

        let env = super::response_helpers::decode_local_envelope(&result.data)
            .map_err(|e| format!("storage.sync answer: {e}"))?;
        match env.payload {
            Some(generated::envelope::Payload::StorageSyncResponse(resp)) => Ok(resp),
            Some(generated::envelope::Payload::Error(err_payload)) => Err(err_payload.message),
            _ => Err("storage.sync returned unexpected payload".to_string()),
        }
    }

    /// Dispatch handler for the `storage.status` query route.
    pub(crate) async fn handle_storage_query(&self, q: AppQuery) -> AppResult {
        match q.path.as_str() {
            "storage.status" => {
                if let Err(e) = decode_proto_request::<generated::StorageStatusRequest>(
                    &q.params,
                    "storage.status",
                ) {
                    return err(e);
                }
                match storage_status().await {
                    Ok(resp) => {
                        pack_envelope_ok(generated::envelope::Payload::StorageStatusResponse(resp))
                    }
                    Err(e) => err(format!("storage.status: {e}")),
                }
            }

            other => err(format!("unknown storage query: {other}")),
        }
    }

    /// Dispatch handler for the `storage.sync` invoke route: it pulls the
    /// inbox, applies what it pulled and pushes what is owed, so it changes
    /// state and is never a query.
    pub(crate) async fn handle_storage_invoke(&self, i: AppInvoke) -> AppResult {
        match i.method.as_str() {
            "storage.sync" => self.storage_sync_route(&i.args).await,
            other => err(format!("unknown storage invoke: {other}")),
        }
    }

    /// `storage.sync`, its `StorageSyncRequest` in a PROTO `ArgPack`.
    async fn storage_sync_route(&self, args: &[u8]) -> AppResult {
        self.storage_sync_route_on(args, SyncPath::Ordinary).await
    }

    async fn storage_sync_route_on(&self, args: &[u8], path: SyncPath) -> AppResult {
        let request = match decode_storage_sync_request(args) {
            Ok(request) => request,
            Err(e) => return err(e),
        };
        let response = match self.storage_sync(request, path).await {
            Ok(report) => generated::StorageSyncResponse {
                success: true,
                pulled: report.pulled,
                processed: report.processed,
                pushed: report.pushed,
                errors: report.errors,
                more_pending: report.more_pending,
            },
            Err(failure) => generated::StorageSyncResponse {
                success: false,
                pulled: failure.report.pulled,
                processed: failure.report.processed,
                pushed: failure.report.pushed,
                errors: failure.report.errors,
                more_pending: failure.report.more_pending,
            },
        };
        pack_envelope_ok(generated::envelope::Payload::StorageSyncResponse(response))
    }
}

/// `StorageSyncRequest.limit` when the request leaves it 0 (the wire
/// contract's default): the most entries one sync reads from each route.
const STORAGE_SYNC_DEFAULT_LIMIT: usize = 100;
/// The largest per-route budget a request may ask for.
const STORAGE_SYNC_MAX_LIMIT: u32 = 200;

/// How many routes a sync reads at once. Each member's part of one route's
/// read is held to one spool page at its largest
/// (`B0xSDK::retrieve_bytes_per_node`), so a sync holds at most this many
/// routes' reads of every member at once, however many routes it has
/// (SA-97).
const ROUTES_READ_AT_ONCE: usize = 4;

/// A decoded `storage.sync` request.
struct StorageSyncRequestV {
    pull_inbox: bool,
    push_pending: bool,
    limit: usize,
}

fn decode_storage_sync_request(params: &[u8]) -> Result<StorageSyncRequestV, String> {
    let pack = generated::ArgPack::decode(params)
        .map_err(|e| format!("storage.sync: decode ArgPack failed: {e}"))?;
    if pack.codec != generated::Codec::Proto as i32 {
        return Err("storage.sync: ArgPack.codec must be PROTO".to_string());
    }
    let request = generated::StorageSyncRequest::decode(&*pack.body)
        .map_err(|e| format!("storage.sync: decode StorageSyncRequest failed: {e}"))?;
    let limit = match request.limit {
        0 => STORAGE_SYNC_DEFAULT_LIMIT,
        n if n <= STORAGE_SYNC_MAX_LIMIT => n as usize,
        n => {
            return Err(format!(
                "storage.sync: limit {n} exceeds {STORAGE_SYNC_MAX_LIMIT}"
            ))
        }
    };
    Ok(StorageSyncRequestV {
        pull_inbox: request.pull_inbox,
        push_pending: request.push_pending,
        limit,
    })
}

/// What one sync did: items pulled from the spool, items processed to a
/// durable outcome (transfers completed, deltas finalized on, checkpoints
/// applied), objects pushed, and what failed along the way.
struct StorageSyncReport {
    pulled: u32,
    processed: u32,
    pushed: u32,
    errors: Vec<String>,
    /// Why the inbox read did not cover every delivery, if it did not: a
    /// route no member answered for, or one read from too few members. What
    /// was read is processed; the run is not complete (storage spec §4).
    inbox_incomplete: Option<String>,
    /// The routes holding more than this sync took: a read that stopped at
    /// its page cap, or more entries than the route's budget. A status, never
    /// an error; the next sync resumes each where it stopped.
    more_pending: Vec<String>,
}

/// A sync that could not run to its end, with what it did before it stopped.
struct StorageSyncFailure {
    report: StorageSyncReport,
}

impl StorageSyncReport {
    fn stop(mut self, why: String) -> StorageSyncFailure {
        self.errors.push(why);
        StorageSyncFailure { report: self }
    }
}

fn short_route(route: &str) -> &str {
    &route[..route.len().min(12)]
}

/// What the ingestion boundary made of one copy: ingested on a current route,
/// or classified on a previous-tip route.
enum StaleOrIngested {
    Ingested(crate::handlers::recipient_dispatch::IngestOutcome),
    Stale(crate::handlers::recipient_dispatch::StaleCopy),
}

/// What a sync records about the copies it read, by route: the ids of what
/// this device verified and took in under them consumed, and copies that
/// never will be anything this device can take passed over by their content.
#[derive(Default)]
struct CopiesTaken {
    consume: std::collections::BTreeMap<String, Vec<String>>,
    pass_over: std::collections::BTreeMap<String, Vec<String>>,
}

impl CopiesTaken {
    fn consume(&mut self, address: &str, message_id: &str) {
        self.consume
            .entry(address.to_string())
            .or_default()
            .push(message_id.to_string());
    }

    fn pass_over(&mut self, address: &str, copy_key: &str) {
        self.pass_over
            .entry(address.to_string())
            .or_default()
            .push(copy_key.to_string());
    }
}

/// Act on what the boundary made of one copy read at `address` under
/// `message_id`, whose content key is `copy_key`. A copy of an object the
/// canonical apply has decided, and a copy that is not recognized, are each
/// passed over by their content; neither consumes the id it was read under.
fn take_in_copy(
    copy: Result<StaleOrIngested, String>,
    address: &str,
    message_id: &str,
    copy_key: &str,
    taken: &mut CopiesTaken,
    report: &mut StorageSyncReport,
) {
    use crate::handlers::recipient_dispatch::{Ingested, StaleCopy};
    let ingested = match copy {
        Ok(StaleOrIngested::Ingested(outcome)) => {
            for unreadable in outcome.unreadable_candidates {
                report.errors.push(format!(
                    "a staged object could not be read back while ingesting {message_id}: \
                     {unreadable}"
                ));
            }
            for unbound in outcome.unbound {
                report.errors.push(match unbound {
                    crate::handlers::recipient_dispatch::Unbound::Refused(why) => {
                        format!("a receipt did not bind while ingesting {message_id}: {why}")
                    }
                    crate::handlers::recipient_dispatch::Unbound::Pending(why) => {
                        format!("a transfer waits while ingesting {message_id}: {why}")
                    }
                });
            }
            outcome.ingested
        }
        Ok(StaleOrIngested::Stale(StaleCopy::Decided)) => Ingested::Decided,
        Ok(StaleOrIngested::Stale(StaleCopy::Undecided)) => {
            log::info!(
                "[storage.sync] §5.2: previous-tip copy {message_id} is not decided; left in place"
            );
            return;
        }
        Ok(StaleOrIngested::Stale(StaleCopy::NotRecognized(why))) => Ingested::NotRecognized(why),
        Err(e) => {
            report.errors.push(format!(
                "copy {message_id} on {}..: {e}",
                short_route(address)
            ));
            return;
        }
    };
    match ingested {
        Ingested::Staged => {}
        // That its step is decided is a fact about the object, and for a
        // receipt whose commitment this device already accepted it is read
        // before any signature is checked. The id the copy was read under is
        // not a fact about the object: no class's id is recomputed from its
        // content here, and whoever seals a copy chooses the id it travels
        // under. Consuming that id hid, on every member and for good, the
        // honest copy another message holds under it (SA-66; storage spec §8:
        // the recipient takes a payload's content only on the signature that
        // content carries). So the copy is passed over by its content, as a
        // countersign delta reached unverified is.
        Ingested::Decided => taken.pass_over(address, copy_key),
        // Its sender's backlog is full (SA-100), or the step before it is not
        // taken in yet: neither consumed nor passed over, so it is taken on a
        // later sync.
        Ingested::Held(why) => log::info!(
            "[storage.sync] copy {message_id} on {}.. is held: {why}",
            short_route(address)
        ),
        // Not being recognized is a fact about the copy's own bytes against
        // the keys this device pins for the contact; what this device cannot
        // decide yet is an `Err` or a staged copy, never this. So the copy
        // never will be taken here, and it is passed over (owner ruling,
        // 2026-10-01, pre-audit item 11: junk classified terminally is not
        // charged forever). By its content, never its id: anyone can spool a
        // copy under an honest message's id, and the honest copy is still
        // read. The spool keeps it as raw material (Amendment A1); nothing is
        // recorded about it beyond this device's read.
        Ingested::NotRecognized(why) => {
            log::info!(
                "[storage.sync] copy {message_id} on {}.. is not recognized: {why}",
                short_route(address)
            );
            taken.pass_over(address, copy_key);
        }
    }
}

/// Act on what became of one countersign delta read at `address`. A delta the
/// acceptance verifier verified and recorded consumes its message id. One
/// already recorded was reached with nothing verified, so it is
/// passed over by its content rather than consuming an id another message may
/// hold (SA-66).
fn take_in_countersign_delta(
    outcome: CountersignOutcome,
    address: &str,
    delta: &crate::sdk::b0x_sdk::CountersignDelta,
    taken: &mut CopiesTaken,
    report: &mut StorageSyncReport,
) {
    match outcome {
        CountersignOutcome::Recorded => {
            report.processed += 1;
            taken.consume(address, &delta.message_id);
        }
        CountersignOutcome::AlreadyRecorded => taken.pass_over(address, &delta.copy_key),
        // A body that is not a countersign delta, or a delta for no proposal
        // of this device's, never will be one it finalizes on: passed over by
        // its content after this read, never read and refused again.
        CountersignOutcome::WireRejected(why) => {
            log::info!(
                "[storage.sync] countersign delta {} is not a delta: {why}",
                delta.message_id
            );
            taken.pass_over(address, &delta.copy_key);
        }
        CountersignOutcome::NoProposal => {
            log::info!(
                "[storage.sync] countersign delta {} names no proposal of this device's",
                delta.message_id
            );
            taken.pass_over(address, &delta.copy_key);
        }
        CountersignOutcome::Waits(why) => log::info!(
            "[storage.sync] countersign delta {} waits: {why}",
            delta.message_id
        ),
        other => report
            .errors
            .push(format!("countersign delta {}: {other:?}", delta.message_id)),
    }
}

/// Record what a pass over spooled artifacts decided: ids consumed, copies
/// passed over by their content.
async fn record_copies_taken(
    b0x_sdk: &mut crate::sdk::b0x_sdk::B0xSDK,
    taken: CopiesTaken,
    report: &mut StorageSyncReport,
) {
    for (route, ids) in taken.consume {
        if let Err(e) = b0x_sdk.record_consumed_b0x(&route, ids).await {
            report.errors.push(format!(
                "consume spooled artifacts on {}..: {e}",
                short_route(&route)
            ));
        }
    }
    for (route, copy_keys) in taken.pass_over {
        if let Err(e) =
            crate::storage::client_db::b0x_consumed::record_passed_over(&route, &copy_keys)
        {
            report.errors.push(format!(
                "pass over spooled artifacts on {}..: {e}",
                short_route(&route)
            ));
        }
    }
}

/// Act on what became of one cert-resync message read at `address`. One this
/// device verified and handled is taken in, and one its own bytes say never
/// will be taken is passed over: each by its content, so it is not read,
/// handled or refused again on every sync. A cert-resync message carries no
/// id of its own at this end; its content is what names it. One that could
/// not be taken now is read again.
fn take_in_cert_resync(
    outcome: Result<(), super::cert_resync_flow::CertResyncRefusal>,
    address: &str,
    message: &crate::sdk::b0x_sdk::CertResyncMessage,
    taken: &mut CopiesTaken,
    errors: &mut Vec<String>,
) {
    use super::cert_resync_flow::CertResyncRefusal;
    match outcome {
        Ok(()) => taken.pass_over(address, &message.copy_key),
        Err(CertResyncRefusal::NotRecognized(e)) => {
            errors.push(format!("cert resync {}: {e}; passed over", message.method));
            taken.pass_over(address, &message.copy_key);
        }
        Err(CertResyncRefusal::Failed(e)) => {
            errors.push(format!("cert resync {}: {e}", message.method));
        }
    }
}

/// Check what this sync read of its contacts' offline boundary notices (DSM
/// Amendment A30). In position order for each sender: a boundary continues the
/// account the one before it left, so one not established leaves that sender's
/// later ones for the next sync, unread. A notice checked, or one that never will
/// be anything, is passed over by its content.
async fn take_in_offline_boundary_notices(
    mut notices: Vec<(String, crate::sdk::b0x_sdk::OfflineBoundaryNotice)>,
    taken: &mut CopiesTaken,
    errors: &mut Vec<String>,
) {
    use super::offline_boundary_notices::{check_offline_boundary_notice, NoticeChecked};
    // A position's body is big-endian, so its bytes sort as the number does.
    notices.sort_by(|(_, x), (_, y)| (&x.sender, &x.body).cmp(&(&y.sender, &y.body)));
    let mut waiting = std::collections::BTreeSet::<Vec<u8>>::new();
    for (address, notice) in notices {
        if waiting.contains(&notice.sender) {
            continue;
        }
        match check_offline_boundary_notice(&notice).await {
            NoticeChecked::Done => taken.pass_over(&address, &notice.copy_key),
            NoticeChecked::NotEstablished(why) => {
                errors.push(format!("offline boundary notice: {why}"));
                waiting.insert(notice.sender);
            }
            NoticeChecked::Refused(why) => {
                errors.push(format!("offline boundary notice: {why}; passed over"));
                taken.pass_over(&address, &notice.copy_key);
            }
        }
    }
}

/// Whether a durable row was found, for a message: present, absent, or why it
/// could not be read.
fn presence<T, E: std::fmt::Display>(read: &Result<Option<T>, E>) -> String {
    match read {
        Ok(Some(_)) => "present".to_string(),
        Ok(None) => "absent".to_string(),
        Err(e) => format!("unreadable: {e}"),
    }
}

impl AppRouterImpl {
    /// One `storage.sync`: pull and process the inbox, then push what is
    /// owed. A completed run is counted. What it takes in is other devices'
    /// operations, never bound to a connected application's request, even
    /// when the request's own payment runs the sync (SA-126).
    async fn storage_sync(
        &self,
        request: StorageSyncRequestV,
        path: SyncPath,
    ) -> Result<StorageSyncReport, StorageSyncFailure> {
        crate::sdk::connect::operations::taking_in(self.pull_process_push(request, path)).await
    }

    async fn pull_process_push(
        &self,
        request: StorageSyncRequestV,
        path: SyncPath,
    ) -> Result<StorageSyncReport, StorageSyncFailure> {
        let mut report = StorageSyncReport {
            pulled: 0,
            processed: 0,
            pushed: 0,
            errors: Vec::new(),
            inbox_incomplete: None,
            more_pending: Vec::new(),
        };
        let storage_endpoints = match crate::sdk::storage_set::pinned_endpoints() {
            Ok(endpoints) => endpoints,
            Err(e) => return Err(report.stop(format!("no pinned storage set: {e}"))),
        };
        let device_id_b32 = crate::util::text_id::encode_base32_crockford(&self.device_id_bytes);
        if request.pull_inbox {
            report = self
                .pull_and_process_inbox(report, &storage_endpoints, &device_id_b32, request.limit)
                .await?;
        }
        if request.push_pending {
            self.push_owed(&mut report, &storage_endpoints, &device_id_b32, path)
                .await;
            if path == SyncPath::Ordinary {
                self.follow_relationship_order(&mut report).await;
            }
            // The head's carry job, when the process stopped before one ran for it.
            #[cfg(feature = "econ-proof")]
            crate::sdk::econ_proof::resume_head(&self.core_sdk);
        }
        if let Some(why) = report.inbox_incomplete.take() {
            return Err(report.stop(why));
        }
        if let Err(e) = crate::storage::client_db::storage_sync_runs::record_completed() {
            return Err(report.stop(format!("could not count the completed sync: {e}")));
        }
        Ok(report)
    }

    /// Pull every rotated inbox route, process what arrived, and drive the
    /// durable completion passes that do not depend on this pull.
    ///
    /// `limit` is each route's budget (owner ruling, 2026-10-01, pre-audit
    /// item 11): a route reads at most `limit` entries per sync, and one
    /// whose budget runs out with entries left is reported `more_pending`, a
    /// status and not an error; the next sync resumes it. No route can spend
    /// another's budget, so junk on one route never keeps another unread. A
    /// read resumes where the last one stopped (`retrieve_resuming`), so
    /// repeated syncs work through a route however much waits on it. A copy
    /// classified terminally (one that opens to none of the spooled payloads,
    /// a request that is not what its method names, or a copy this device can
    /// never take) is passed over by its content, so it is charged once and
    /// never again, and an honest copy spooled under the same id is still read.
    async fn pull_and_process_inbox(
        &self,
        mut report: StorageSyncReport,
        storage_endpoints: &[String],
        device_id_b32: &str,
        limit: usize,
    ) -> Result<StorageSyncReport, StorageSyncFailure> {
        let mut b0x_sdk = match crate::sdk::b0x_sdk::B0xSDK::new(
            device_id_b32.to_string(),
            self.core_sdk.clone(),
            storage_endpoints.to_vec(),
        ) {
            Ok(sdk) => sdk,
            Err(e) => return Err(report.stop(format!("b0x init failed: {e}"))),
        };
        // A held transfer whose payer's carry has just been published waits for
        // nothing the inbox could add: it is settled before the inbox is read.
        if crate::sdk::payer_carries::take_announced() > 0 {
            self.complete_split_transfers(&mut b0x_sdk, &mut report)
                .await;
        }
        // the per-contact rotated routes, tagged current or previous tip.
        let my_genesis = match self.core_sdk.local_genesis_hash().await {
            Ok(genesis) => match <[u8; 32]>::try_from(genesis.as_slice()) {
                Ok(genesis) => genesis,
                Err(e) => return Err(report.stop(format!("local genesis is not 32 bytes: {e}"))),
            },
            Err(e) => return Err(report.stop(format!("local genesis unavailable: {e}"))),
        };
        let contacts = match crate::storage::client_db::get_all_contacts() {
            Ok(contacts) => contacts,
            Err(e) => return Err(report.stop(format!("load contacts failed: {e}"))),
        };
        let tagged_addresses =
            match collect_tagged_inbox_addresses(my_genesis, self.device_id_bytes, &contacts) {
                Ok(addresses) => addresses,
                Err(e) => return Err(report.stop(e)),
            };

        // Copies whose object the canonical apply has already decided, by the
        // address and message id they were read under: consumed directly.
        // Copies that never will be anything this device can take, by their
        // content: passed over.
        let mut taken = CopiesTaken::default();
        let mut resyncs_answered = std::collections::BTreeSet::<[u8; 32]>::new();
        let mut boundary_notices = Vec::new();
        let mut write_authorizations = Vec::new();
        let mut pulled = 0usize;
        // Routes read to full coverage, routes read partially, and routes no
        // member answered for. Only the first kind says "nothing more there".
        let (mut routes_read, mut routes_partial, mut routes_unread) = (0usize, 0usize, 0usize);
        // The routes are read a window at a time, every route in a window at
        // once, each by a reader of its own: a window costs its slowest
        // route's reads, not the sum of every route's, and what is held at
        // once is a window's reads, never every route's (SA-97). What each
        // read is then processed route by route, in the order it always
        // was; a route's processing never depends on another route's read.
        let mut routes = tagged_addresses.into_iter().peekable();
        while routes.peek().is_some() {
            let window: Vec<_> = routes.by_ref().take(ROUTES_READ_AT_ONCE).collect();
            let mut readers = Vec::with_capacity(window.len());
            for _ in &window {
                match crate::sdk::b0x_sdk::B0xSDK::new(
                    device_id_b32.to_string(),
                    self.core_sdk.clone(),
                    storage_endpoints.to_vec(),
                ) {
                    Ok(reader) => readers.push(reader),
                    Err(e) => return Err(report.stop(format!("b0x init failed: {e}"))),
                }
            }
            let retrievals = futures::future::join_all(
                readers
                    .iter_mut()
                    .zip(&window)
                    .map(|(reader, tagged)| reader.retrieve_resuming(&tagged.address)),
            )
            .await;
            for ((tagged, mut route_sdk), retrieved) in
                window.into_iter().zip(readers).zip(retrievals)
            {
                // Replies ride the same spool as forward transfers, as distinct
                // payloads; they are drained before this route's transfers, so a
                // recipient's next step that follows its countersign finds the
                // heads the countersign records already pinned.
                self.process_countersign_deltas(&mut route_sdk, &tagged.address, &mut report)
                    .await;
                // §5.2: the route fixes the tip an item was composed on — the
                // inbox address hashes the relationship's tip (storage node spec
                // §8). Every item on a previous-tip route steps from a tip this
                // device has already advanced past: nothing on it is staged. A copy
                // of an object the canonical apply has decided is passed over by
                // its content; any other is left where it is.
                let stale = tagged.freshness == RouteFreshness::PreviousTip;
                for artifact in route_sdk.take_evidence_artifacts() {
                    let copy = if stale {
                        crate::handlers::recipient_dispatch::classify_stale_receipt_copy(
                            &artifact.evidence.full_receipt_bytes,
                        )
                        .map(StaleOrIngested::Stale)
                    } else {
                        // The acceptances the payment opens with first, by the
                        // addresses it names: its key chains to the newest.
                        use crate::sdk::payment_adjacency::TakenIn;
                        match crate::sdk::payment_adjacency::take_in(
                            &artifact.evidence.adjacency_addrs,
                        )
                        .await
                        {
                            TakenIn::Ready => {
                                crate::handlers::recipient_dispatch::ingest_evidence_half(
                                    &artifact.evidence.full_receipt_bytes,
                                    &tagged.address,
                                    &artifact.message_id,
                                )
                            }
                            TakenIn::Pending(why) => {
                                Ok(crate::handlers::recipient_dispatch::IngestOutcome::only(
                                    crate::handlers::recipient_dispatch::Ingested::Held(why),
                                ))
                            }
                            TakenIn::Invalid(why) => {
                                Ok(crate::handlers::recipient_dispatch::IngestOutcome::only(
                                    crate::handlers::recipient_dispatch::Ingested::NotRecognized(
                                        why,
                                    ),
                                ))
                            }
                        }
                        .map(StaleOrIngested::Ingested)
                    };
                    take_in_copy(
                        copy,
                        &tagged.address,
                        &artifact.message_id,
                        &artifact.copy_key,
                        &mut taken,
                        &mut report,
                    );
                }
                for message in route_sdk.take_cert_resync_messages() {
                    use crate::storage::client_db::{
                        CERT_RESYNC_CONFIRM_METHOD, CERT_RESYNC_DONE_METHOD,
                        CERT_RESYNC_OFFER_METHOD, CERT_RESYNC_REQUEST_METHOD,
                    };
                    let endpoints = storage_endpoints.to_vec();
                    let outcome = match message.method.as_str() {
                        CERT_RESYNC_REQUEST_METHOD => {
                            self.handle_cert_resync_request(&message.body, endpoints)
                                .await
                        }
                        CERT_RESYNC_OFFER_METHOD => {
                            self.handle_cert_resync_offer(&message.body, endpoints)
                                .await
                        }
                        CERT_RESYNC_CONFIRM_METHOD => {
                            self.handle_cert_resync_confirm(&message.body, endpoints)
                                .await
                        }
                        CERT_RESYNC_DONE_METHOD => {
                            self.handle_cert_resync_done(&message.body).await
                        }
                        other => Err(
                            crate::handlers::cert_resync_flow::CertResyncRefusal::NotRecognized(
                                dsm::types::error::DsmError::invalid_operation(format!(
                                    "cert resync: no leg answers the method {other}"
                                )),
                            ),
                        ),
                    };
                    // An offer this device answered with its restart step is
                    // a resync in progress: it is not asked again this sync.
                    if let (CERT_RESYNC_OFFER_METHOD, Ok(())) = (message.method.as_str(), &outcome)
                    {
                        if let Some(rel) = message.body.first_chunk::<32>() {
                            resyncs_answered.insert(*rel);
                        }
                    }
                    take_in_cert_resync(
                        outcome,
                        &tagged.address,
                        &message,
                        &mut taken,
                        &mut report.errors,
                    );
                }
                boundary_notices.extend(
                    route_sdk
                        .take_offline_boundary_notices()
                        .into_iter()
                        .map(|notice| (tagged.address.clone(), notice)),
                );
                write_authorizations.extend(
                    route_sdk
                        .take_write_authorizations()
                        .into_iter()
                        .map(|message| (tagged.address.clone(), message)),
                );

                let (polled, read_on) = match retrieved {
                    Ok(outcome) => {
                        if let crate::sdk::b0x_sdk::SpoolCoverage::Partial { responded, needed } =
                            outcome.coverage
                        {
                            routes_partial += 1;
                            report.errors.push(format!(
                                "inbox read partial on {}..: {responded} of {} members answered, \
                                 {needed} needed to meet every delivery",
                                short_route(&tagged.address),
                                outcome.members
                            ));
                        } else {
                            routes_read += 1;
                        }
                        // Opened, and none of the payloads a device spools: never
                        // will be.
                        for copy_key in &outcome.unknown {
                            taken.pass_over(&tagged.address, copy_key);
                        }
                        (outcome.entries, outcome.more)
                    }
                    Err(e) => {
                        routes_unread += 1;
                        report.errors.push(format!(
                            "inbox pull failed on {}..: {e}",
                            short_route(&tagged.address)
                        ));
                        continue;
                    }
                };
                // More on this route than this sync takes: a read that stopped at
                // its page cap, or more entries than the route's budget. The next
                // sync resumes it.
                if read_on || polled.len() > limit {
                    report
                        .more_pending
                        .push(format!("{}..", short_route(&tagged.address)));
                }
                for entry in polled.into_iter().take(limit) {
                    pulled += 1;
                    // Only transfers are the transfer pipeline's business; the
                    // boundary reads every value-bearing field from the signed
                    // operation it verifies itself. A request whose body is not
                    // what its method names never will be: passed over by its
                    // content, so it is not charged to this route's budget again.
                    if !matches!(
                        entry.kind,
                        crate::sdk::b0x_sdk::B0xEntryKind::Transfer
                            | crate::sdk::b0x_sdk::B0xEntryKind::LifecycleStep
                    ) {
                        taken.pass_over(&tagged.address, &entry.copy_key);
                        continue;
                    }
                    let copy = if stale {
                        crate::handlers::recipient_dispatch::classify_stale_transfer_copy(
                            &entry.transfer_wire_bytes,
                            &entry.sender_device_id,
                        )
                        .map(StaleOrIngested::Stale)
                    } else {
                        crate::handlers::recipient_dispatch::ingest_transfer_half(
                            &entry.transfer_wire_bytes,
                            &entry.sender_device_id,
                            &entry.inbox_key,
                            &entry.transaction_id,
                        )
                        .map(StaleOrIngested::Ingested)
                    };
                    take_in_copy(
                        copy,
                        &entry.inbox_key,
                        &entry.transaction_id,
                        &entry.copy_key,
                        &mut taken,
                        &mut report,
                    );
                }
            }
        }
        // A resync this device owes starts, or starts again, once per sync and
        // only after every route was read: an ack waiting on any route meets
        // the epoch it answers, not one this sync raised while reading.
        self.initiate_required_cert_resyncs(storage_endpoints, &resyncs_answered, &mut report)
            .await;

        // What the contacts told this device of their offline boundaries, in
        // order, whichever route each came on: recorded before anything below
        // settles against those records.
        take_in_offline_boundary_notices(boundary_notices, &mut taken, &mut report.errors).await;

        // At most `limit` per route, which the request bounds by
        // STORAGE_SYNC_MAX_LIMIT, over the few routes this device's contacts
        // give it: far below u32::MAX.
        report.pulled = pulled as u32;
        for (route, ids) in taken.consume {
            if let Err(e) = b0x_sdk.record_consumed_b0x(&route, ids).await {
                report.errors.push(format!(
                    "consume taken copies on {}..: {e}",
                    short_route(&route)
                ));
            }
        }
        for (route, copy_keys) in taken.pass_over {
            if let Err(e) =
                crate::storage::client_db::b0x_consumed::record_passed_over(&route, &copy_keys)
            {
                report.errors.push(format!(
                    "pass over copies on {}..: {e}",
                    short_route(&route)
                ));
            }
        }

        self.complete_split_transfers(&mut b0x_sdk, &mut report)
            .await;

        // A relationship's write keys and grants (DSM Amendment A34), read
        // after the steps: an ESTABLISH applied or finalized in this sync has
        // made its instance, so the offer or grant read with it is answered
        // in the same pass.
        self.take_in_write_authorizations(write_authorizations, &mut report)
            .await;

        // Payments received offline wait in the offline balance for their unload
        // (`wallet.unloadReceived`, owner 2026-11-07): the sync moves none of them.

        // on-access acceptance recovery, from the durable apply record.
        match crate::init::current_chain_head_at_rest_key() {
            Ok(wrap_key) => {
                if let Err(e) =
                    crate::handlers::recipient_receipt::recover_incomplete_acceptances(&wrap_key)
                        .await
                {
                    report.errors.push(format!("acceptance recovery: {e}"));
                }
            }
            Err(locked) => log::info!(
                "[storage.sync] §16.6 acceptance recovery waits for the wallet: {locked}"
            ),
        }
        // A relationship step's acceptance, persisted but not yet delivered to
        // its sender. A payment's goes with this device's next step to it.
        if let Err(e) = deliver_acceptance_replies(
            storage_endpoints,
            self.core_sdk.clone(),
            crate::storage::client_db::RepliesOf::RelationshipSteps,
            None,
        )
        .await
        {
            report
                .errors
                .push(format!("acceptance reply delivery: {e}"));
        }
        // §5.4: a row reaches gc_pending once a storage quorum took it into the
        // recipient's inbox; nothing is asked of a node.
        match crate::storage::client_db::gc_pending_sender_outbox() {
            Ok(collectable) => {
                for row in &collectable {
                    if let Err(e) = crate::storage::client_db::set_sender_outbox_status(
                        &row.relationship_key,
                        &row.canonical_parent,
                        &row.proposal_nonce,
                        crate::storage::client_db::OUTBOX_COMPLETE,
                    ) {
                        report.errors.push(format!(
                            "outbox row {} not marked complete: {e}",
                            row.submission_id
                        ));
                    }
                }
            }
            Err(e) => report.errors.push(format!("outbox collection: {e}")),
        }
        if routes_partial > 0 || routes_unread > 0 {
            report.inbox_incomplete = Some(format!(
                "inbox read incomplete: {routes_read} route(s) fully read, {routes_partial} \
                 partially, {routes_unread} not at all; what was read is processed, and nothing \
                 unread is reported as absent"
            ));
        }
        Ok(report)
    }

    /// The write-key offers and write grants this sync read (DSM Amendment
    /// A34). One answered or recorded is passed over by its content; one not
    /// yet answerable, on a relationship not established here, is left on
    /// its route and read again; one that never will be is passed over.
    async fn take_in_write_authorizations(
        &self,
        messages: Vec<(String, crate::sdk::b0x_sdk::WriteAuthorizationMessage)>,
        report: &mut StorageSyncReport,
    ) {
        use crate::handlers::relationship_write_authorization::WriteAuthorizationChecked;
        let mut passed_over: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for (address, message) in messages {
            let checked =
                if message.method == crate::sdk::b0x_sdk::RELATIONSHIP_WRITE_KEY_OFFER_METHOD {
                    self.take_in_write_key_offer(&message.body).await
                } else {
                    self.take_in_write_grant(&message.body)
                };
            match checked {
                WriteAuthorizationChecked::Done => passed_over
                    .entry(address)
                    .or_default()
                    .push(message.copy_key),
                // Not yet, and nothing wrong: read again on the next sync.
                WriteAuthorizationChecked::NotEstablished(why) => {
                    log::info!("[storage.sync] {} not answered yet: {why}", message.method);
                }
                WriteAuthorizationChecked::Refused(why) => {
                    report
                        .errors
                        .push(format!("{} refused: {why}; passed over", message.method));
                    passed_over
                        .entry(address)
                        .or_default()
                        .push(message.copy_key);
                }
            }
        }
        for (route, copy_keys) in passed_over {
            if let Err(e) =
                crate::storage::client_db::b0x_consumed::record_passed_over(&route, &copy_keys)
            {
                report.errors.push(format!(
                    "pass over copies on {}..: {e}",
                    short_route(&route)
                ));
            }
        }
    }

    /// sender finalization from the countersign deltas this poll
    /// decoded. A delta finalized on (now or earlier) is consumed.
    async fn process_countersign_deltas(
        &self,
        b0x_sdk: &mut crate::sdk::b0x_sdk::B0xSDK,
        route: &str,
        report: &mut StorageSyncReport,
    ) {
        let mut taken = CopiesTaken::default();
        for delta in b0x_sdk.take_countersign_deltas() {
            let outcome = finalize_from_countersign_delta(&delta).await;
            log::info!(
                "[storage.sync] ADR 0003 countersign delta {} -> {:?}",
                delta.message_id,
                outcome
            );
            take_in_countersign_delta(outcome, route, &delta, &mut taken, report);
        }
        record_copies_taken(b0x_sdk, taken, report).await;
    }

    /// Every relationship the send gate marked REQUIRED gets its resync
    /// request sent (which moves it to PENDING), and every PENDING one is
    /// asked again under a later epoch, recovering a message lost on the way;
    /// except those `answered` this sync, whose restart step is on its way.
    async fn initiate_required_cert_resyncs(
        &self,
        storage_endpoints: &[String],
        answered: &std::collections::BTreeSet<[u8; 32]>,
        report: &mut StorageSyncReport,
    ) {
        let relationships = match crate::storage::client_db::relationships_requiring_resync() {
            Ok(relationships) => relationships,
            Err(e) => {
                report.errors.push(format!("cert resync lookup: {e}"));
                return;
            }
        };
        for relationship in relationships.iter().filter(|r| !answered.contains(*r)) {
            match crate::handlers::cert_resync_flow::peer_device_for_relationship(
                &self.device_id_bytes,
                relationship,
            ) {
                Ok(Some(peer)) => {
                    if let Err(e) = self
                        .initiate_cert_resync(peer, storage_endpoints.to_vec())
                        .await
                    {
                        report.errors.push(format!("cert resync initiate: {e}"));
                    }
                }
                Ok(None) => report
                    .errors
                    .push("a relationship requiring resync has no resolvable peer".to_string()),
                Err(e) => report.errors.push(format!("cert resync peer lookup: {e}")),
            }
        }
    }

    /// ADR 0003 split-transfer completion, every sync, from the durable staged
    /// pairs. Every copy of both halves of an accepted pair is marked consumed
    /// under the id the spool holds it by, and the pair is released only once
    /// every marker of the pass landed.
    async fn complete_split_transfers(
        &self,
        b0x_sdk: &mut crate::sdk::b0x_sdk::B0xSDK,
        report: &mut StorageSyncReport,
    ) {
        let (observed, release, failures) = self.complete_staged_pairs().await;
        report.errors.extend(failures);
        let mut groups: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for (address, id) in observed {
            groups.entry(address).or_default().push(id);
        }
        let mut unconsumed = 0usize;
        for (address, ids) in groups {
            if let Err(e) = b0x_sdk.record_consumed_b0x(&address, ids).await {
                unconsumed += 1;
                report.errors.push(format!(
                    "ADR 0003 consume on {}.. failed (pairs kept): {e}",
                    short_route(&address)
                ));
            }
        }
        if unconsumed > 0 {
            return;
        }
        for pair in release {
            match crate::storage::client_db::recipient_staging::release_pair(&pair) {
                // Each released pair is one transfer this device finished.
                Ok(()) => report.processed += 1,
                Err(e) => report
                    .errors
                    .push(format!("ADR 0003 release of a finished pair failed: {e}")),
            }
        }
    }

    /// Move each relationship past the contact's step that holds its next slot
    /// (`relationship_slot::follow`): a step first in the order whose delivery
    /// never came does not hide the ones after it.
    async fn follow_relationship_order(&self, report: &mut StorageSyncReport) {
        let set = crate::sdk::economic_admission_flow::committed_network_id()
            .and_then(|network| crate::sdk::storage_set::canonical_set(&network));
        match (set, crate::storage::client_db::get_all_contacts()) {
            (Ok(set), Ok(contacts)) => report
                .errors
                .extend(crate::sdk::relationship_slot::follow(&set, &contacts).await),
            (Err(e), _) => report.errors.push(format!("the order of steps: {e}")),
            (_, Err(e)) => report.errors.push(format!("the order of steps: {e}")),
        }
    }

    /// The liveness sweeps: resubmit uncertain sends, replay frozen
    /// certificates and publication artifacts, and finish an economic
    /// admission held for resume that no running handler holds.
    async fn push_owed(
        &self,
        report: &mut StorageSyncReport,
        storage_endpoints: &[String],
        device_id_b32: &str,
        path: SyncPath,
    ) {
        match self
            .resubmit_unsettled_sender_outbox(device_id_b32, storage_endpoints)
            .await
        {
            Ok(n) => report.pushed += n,
            Err(e) => report
                .errors
                .push(format!("outbox resubmit sweep failed: {e}")),
        }
        // DSM Amendment A30: what this device's contacts are owed of its offline
        // boundaries, a failed delivery and a contact added since alike.
        report.errors.extend(
            self.tell_contacts_of_offline_boundaries(storage_endpoints)
                .await,
        );
        // DSM Amendment A34: the offers and grants this device froze and has
        // not delivered.
        report.errors.extend(
            self.deliver_owed_write_authorizations(storage_endpoints, None)
                .await,
        );
        // The two backlog sweeps: the frozen artifacts still owed the set and
        // the route writes still short of their route's end (a wallet
        // backup's, for one) are this device's standing debts, none of them
        // the payment's, so a sync on a payment's path leaves them to the
        // next sync. A payment publishes its own evidence and writes its
        // own claim itself. On the rig phones (2026-11-21) continuing a
        // backup's route write held a send's pre-send sync 1.1 s.
        if path == SyncPath::Payment {
            log::info!("[storage.sync] backlog sweeps left to the next sync: this one is on a payment's path");
        } else {
            match crate::handlers::artifact_republish::republish_unpublished_artifacts().await {
                Ok(n) => report.pushed += n,
                Err(e) => report
                    .errors
                    .push(format!("artifact republish sweep failed: {e}")),
            }
            if let Err(e) = crate::handlers::artifact_republish::continue_route_writes().await {
                report.errors.push(e);
            }
            // The tokens this device has added, stated for its contacts: a
            // list is written only when it has added one its last list does
            // not state, so a sync that finds nothing new reads its own
            // database and nothing else.
            match crate::sdk::economic_admission_flow::committed_network_id()
                .and_then(|network| crate::sdk::storage_set::canonical_set(&network))
            {
                Ok(set) => {
                    if let Err(e) =
                        crate::sdk::contact_tokens::publish_own_token_list(&self.core_sdk, &set)
                            .await
                    {
                        report.errors.push(format!("own token list: {e}"));
                    }
                }
                Err(e) => report
                    .errors
                    .push(format!("own token list: no committed set: {e}")),
            }
        }
        // A pending admission no running handler holds: its handler returned
        // with it held for resume, or a restart restored it (owner ruling,
        // 2026-10-30). While its handler runs, it is the handler's.
        let held = self
            .core_sdk
            .device_head()
            .and_then(|head| head.pending_economic_admission().cloned())
            .filter(|_| !self.core_sdk.admission_handler_running());
        if let Some(pending) = held {
            let position = pending.economic_position;
            let resumed = match crate::sdk::economic_admission_flow::committed_network_id() {
                Ok(network) => {
                    crate::sdk::economic_admission_flow::resume_pending_admission(
                        &self.core_sdk,
                        &network,
                        pending,
                    )
                    .await
                }
                Err(e) => Err(e),
            };
            match resumed {
                Ok(..) => report.pushed += 1,
                Err(e) => report.errors.push(format!(
                    "held admission at position {position} not finished: {e}"
                )),
            }
        }
    }
}

/// Decode a proto request carried in a PROTO ArgPack.
fn decode_proto_request<M: Message + Default>(params: &[u8], route: &str) -> Result<M, String> {
    let pack = generated::ArgPack::decode(params)
        .map_err(|e| format!("{route}: decode ArgPack failed: {e}"))?;
    if pack.codec != generated::Codec::Proto as i32 {
        return Err(format!("{route}: ArgPack.codec must be PROTO"));
    }
    M::decode(&*pack.body).map_err(|e| format!("{route}: decode request failed: {e}"))
}

/// `storage.status`: the pinned set of this device's committed network, what
/// each member answered for its latest ByteCommit, and this device's own sync
/// count and database size. A member's answer is an observation, never a
/// verdict (storage spec §4).
async fn storage_status() -> Result<generated::StorageStatusResponse, String> {
    let network = crate::sdk::economic_admission_flow::committed_network_id()
        .map_err(|e| format!("no committed network: {e}"))?;
    let set = crate::sdk::storage_set::canonical_set(&network)
        .map_err(|e| format!("no pinned storage set: {e}"))?;
    let client = crate::sdk::storage_node_sdk::SetClient::new(&set)
        .map_err(|e| format!("storage client: {e}"))?;
    let reads = futures::future::join_all(
        client
            .members()
            .iter()
            .map(|member| member.latest_bytecommit()),
    )
    .await;
    let members = set
        .members()
        .iter()
        .zip(reads)
        .map(|(member, read)| member_status(member, read))
        .collect();
    let completed_syncs = crate::storage::client_db::storage_sync_runs::completed()
        .map_err(|e| format!("sync count: {e}"))?;
    let database_bytes =
        crate::storage::client_db::get_db_size().map_err(|e| format!("database size: {e}"))?;
    Ok(generated::StorageStatusResponse {
        network_id: String::from_utf8(network)
            .map_err(|e| format!("the committed network id is not text: {e}"))?,
        storage_set_id: set.id().to_vec(),
        members,
        completed_syncs,
        database_bytes,
    })
}

/// One member of the pinned set and its answer, as `storage.status` reports
/// them.
fn member_status(
    member: &crate::sdk::storage_set::StorageMember,
    read: crate::sdk::storage_node_sdk::LatestByteCommitRead,
) -> generated::StorageMemberStatus {
    use crate::sdk::storage_node_sdk::LatestByteCommit;
    use generated::storage_member_status::Answer;
    let answer = match read.answer {
        LatestByteCommit::Stated(commit) => Answer::Latest(generated::StorageMemberByteCommit {
            digest: commit.digest().to_vec(),
            commit: Some(commit.to_proto()),
        }),
        LatestByteCommit::NoCycle => Answer::NoCycle(generated::StorageMemberNoCycle {}),
        LatestByteCommit::Unanswered(why) => Answer::Unanswered(why),
    };
    generated::StorageMemberStatus {
        member_id: member.member_id.as_bytes().to_vec(),
        register_incarnation_id: member.register_incarnation_id.to_vec(),
        endpoint: member.endpoint.clone(),
        answer: Some(answer),
        answered_as: read.answered_as,
    }
}

#[cfg(test)]
mod tests {
    use super::{finalize_from_countersign_delta, CountersignOutcome};

    /// SA-53. A cert-resync message whose own bytes say it never will be
    /// taken — a body that does not decode, a cosignature that does not
    /// verify — is passed over by its content; it used to be read again, and
    /// refused (or, before its framing was checked, panicked on) on every
    /// sync. One that could not be taken now is read again.
    /// MUTATION CONTROL: not passing over the unrecognized message turns this
    /// red.
    #[test]
    fn an_unrecognized_cert_resync_message_is_passed_over() {
        use super::super::cert_resync_flow::CertResyncRefusal;
        use super::{take_in_cert_resync, CopiesTaken};
        use dsm::types::error::DsmError;
        let message = |copy_key: &str| crate::sdk::b0x_sdk::CertResyncMessage {
            method: crate::storage::client_db::CERT_RESYNC_REQUEST_METHOD.to_string(),
            body: vec![0x01, 0x02],
            copy_key: copy_key.to_string(),
        };
        let mut taken = CopiesTaken::default();
        let mut errors = Vec::new();

        take_in_cert_resync(
            Err(CertResyncRefusal::NotRecognized(
                DsmError::invalid_operation("cert resync request: malformed body"),
            )),
            "ROUTE",
            &message("JUNK"),
            &mut taken,
            &mut errors,
        );
        take_in_cert_resync(
            Err(CertResyncRefusal::Failed(DsmError::invalid_operation(
                "no matching pending resync",
            ))),
            "ROUTE",
            &message("LATER"),
            &mut taken,
            &mut errors,
        );

        assert_eq!(
            taken.pass_over.get("ROUTE").cloned(),
            Some(vec!["JUNK".to_string()])
        );
        assert!(taken.consume.is_empty());
        assert_eq!(errors.len(), 2, "{errors:?}");
    }

    /// MR-DSM-0332. A cert-resync message this device verified and handled is
    /// taken in by its content, so it is not read and handled again on every
    /// sync: a request it answered is not answered again, nor an ack it
    /// finalized on refused for want of a pending resync. A cert-resync
    /// message carries no id of its own at this end, so nothing is consumed
    /// by id.
    /// MUTATION CONTROL: leaving a handled message where it lies, as the poll
    /// did, turns this red.
    #[test]
    fn a_handled_cert_resync_message_is_taken_in_by_its_content() {
        use super::{take_in_cert_resync, CopiesTaken};
        let message = crate::sdk::b0x_sdk::CertResyncMessage {
            method: crate::storage::client_db::CERT_RESYNC_DONE_METHOD.to_string(),
            body: vec![0x03, 0x04],
            copy_key: "HANDLED".to_string(),
        };
        let mut taken = CopiesTaken::default();
        let mut errors = Vec::new();
        take_in_cert_resync(Ok(()), "ROUTE", &message, &mut taken, &mut errors);
        assert_eq!(
            taken.pass_over.get("ROUTE").cloned(),
            Some(vec!["HANDLED".to_string()])
        );
        assert!(taken.consume.is_empty());
        assert!(errors.is_empty(), "{errors:?}");
    }

    /// SA-66. A countersign delta reached with no signature checked (one
    /// this device already recorded) is passed over by its content. Only one
    /// this device verified consumes the message id it was read under: anyone
    /// can seal a delta under an honest message's id, and consuming that id
    /// hid the honest copy on every member for good.
    /// MUTATION CONTROL: consuming the id of an `AlreadyRecorded` delta turns
    /// this red.
    #[test]
    fn only_a_verified_artifact_consumes_the_id_it_was_read_under() {
        use super::{take_in_countersign_delta, CopiesTaken, StorageSyncReport};
        let delta = |id: &str, key: &str| crate::sdk::b0x_sdk::CountersignDelta {
            message_id: id.to_string(),
            envelope_bytes: vec![0x02],
            body: vec![0x03],
            copy_key: key.to_string(),
        };
        let mut taken = CopiesTaken::default();
        let mut report = StorageSyncReport {
            pulled: 0,
            processed: 0,
            pushed: 0,
            errors: Vec::new(),
            inbox_incomplete: None,
            more_pending: Vec::new(),
        };

        // A delta sealed under the id of an honest message and naming a step
        // already recorded: it verified nothing.
        take_in_countersign_delta(
            CountersignOutcome::AlreadyRecorded,
            "ROUTE",
            &delta("HONEST-REPLY-ID", "REPLAYED-DELTA"),
            &mut taken,
            &mut report,
        );
        // Junk, and a delta for no proposal of this device's.
        take_in_countersign_delta(
            CountersignOutcome::WireRejected("not a delta".to_string()),
            "ROUTE",
            &delta("HONEST-TRANSFER-ID", "JUNK-DELTA"),
            &mut taken,
            &mut report,
        );
        take_in_countersign_delta(
            CountersignOutcome::NoProposal,
            "ROUTE",
            &delta("HONEST-RECEIPT-ID", "FOREIGN-DELTA"),
            &mut taken,
            &mut report,
        );
        // What this device verified and recorded.
        take_in_countersign_delta(
            CountersignOutcome::Recorded,
            "ROUTE",
            &delta("DELTA-ID", "DELTA"),
            &mut taken,
            &mut report,
        );

        assert_eq!(
            taken.consume.get("ROUTE").cloned(),
            Some(vec!["DELTA-ID".to_string()])
        );
        assert_eq!(
            taken.pass_over.get("ROUTE").cloned(),
            Some(vec![
                "REPLAYED-DELTA".to_string(),
                "JUNK-DELTA".to_string(),
                "FOREIGN-DELTA".to_string(),
            ])
        );
        assert_eq!(report.processed, 1);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }
    use super::resolve_trusted_sender_ak;
    use crate::sdk::b0x_sdk::CountersignDelta;
    use crate::storage::client_db;
    use crate::storage::client_db::sender_proposal::{
        get_sender_proposal_by_commitment, PROPOSAL_FINALIZED,
    };
    use crate::test_support::two_device::Pair;
    use prost::Message;

    // =====================================================================
    // TRUST ROOT (issue #656): an inbound half is verified against the key
    // the contact book holds for the contact it names, never a key the wire
    // carries — the wire carries none.
    // =====================================================================

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn the_sender_ak_is_the_one_the_contact_book_holds() {
        let p = Pair::boot(0, 0).await;
        p.b.enter();
        let a_b32 = crate::util::text_id::encode_base32_crockford(&p.a.device_id);
        assert_eq!(
            resolve_trusted_sender_ak(&a_b32).expect("the stored AK resolves"),
            p.a.ak_pk,
            "the key B stored for A"
        );
        let unknown = crate::util::text_id::encode_base32_crockford(&p.b.device_id);
        let err = resolve_trusted_sender_ak(&unknown)
            .expect_err("a sender with no stored AK fails closed");
        assert!(err.contains("no locally trusted sender AK"), "{err}");
    }

    // =====================================================================
    // THE RECIPIENT'S COUNTERSIGN DELTA AT THE SENDER (#658, R5, 3.5b PR4).
    //
    // The send is final at the sender once it reaches the recipient's inbox;
    // the delta finalizes nothing. It tells the sender the recipient's heads,
    // and only a delta Core's acceptance verifier passes may record them.
    // Every step is a real send from A to B on the nodes; B's delta rides
    // with B's next step to A. B's real delta is read from the members
    // exactly as A's poll reads it; hostile variants are that delta with
    // fields a middlebox or a malicious recipient can change, handed to the
    // handler A's poll hands deltas to. Receipt fields 12-20 sit outside every
    // signature and the delta's commitment is an unsigned lookup reference,
    // so each of these is a delta that arrives.
    // =====================================================================

    /// A sends `amount` to B and B applies it, then pays A one unit, which
    /// opens with B's acceptance of A's step: B's delta for that step, read
    /// from the members, and the step's commitment.
    async fn step_with_reply(p: &Pair, amount: u64) -> (CountersignDelta, [u8; 32]) {
        let sent = p.a.send(&p.b, amount).await;
        assert!(sent.success, "{:?}", sent.error_message);
        let applied = p.b.sync().await;
        assert!(applied.success, "{:?}", applied.errors);
        let next = p.b.send(&p.a, 1).await;
        assert!(next.success, "{:?}", next.error_message);
        let delta = crate::test_support::arrivals::arrivals_for(&p.a, &p.fleet)
            .await
            .deltas
            .pop()
            .expect("B's delta is on the members");
        let commitment: [u8; 32] = wire(&delta)
            .commitment
            .as_slice()
            .try_into()
            .expect("a 32-byte commitment");
        (delta, commitment)
    }

    fn wire(delta: &CountersignDelta) -> dsm::types::proto::ReceiptCountersignB {
        dsm::types::proto::ReceiptCountersignB::decode(delta.body.as_slice())
            .expect("the delta body")
    }

    /// `delta` with its body edited.
    fn tampered(
        delta: &CountersignDelta,
        edit: impl FnOnce(&mut dsm::types::proto::ReceiptCountersignB),
    ) -> CountersignDelta {
        let mut body = wire(delta);
        edit(&mut body);
        CountersignDelta {
            message_id: delta.message_id.clone(),
            envelope_bytes: delta.envelope_bytes.clone(),
            body: body.encode_to_vec(),
            copy_key: delta.copy_key.clone(),
        }
    }

    fn status(commitment: &[u8; 32]) -> String {
        get_sender_proposal_by_commitment(commitment)
            .expect("load proposal")
            .expect("A holds the proposal")
            .status
    }

    /// Whether A recorded B's countersign for the step, and the head of B's
    /// it pins.
    fn recorded(commitment: &[u8; 32]) -> (usize, Option<[u8; 32]>) {
        let proposal = get_sender_proposal_by_commitment(commitment)
            .expect("load proposal")
            .expect("A holds the proposal");
        let kept = client_db::load_sender_outbox_artifacts(
            &proposal.relationship_key,
            &proposal.canonical_parent,
            &proposal.nonce_hash,
        )
        .expect("the step's artifacts")
        .into_iter()
        .filter(|a| a.role == dsm::crypto::spool_address::ArtifactRole::CountersignB)
        .count();
        let pinned = client_db::load_counterparty_canonical_head(&proposal.relationship_key)
            .expect("the pinned head");
        (kept, pinned)
    }

    fn outbox_column(commitment: &[u8; 32], column: &str) -> String {
        let binding = crate::storage::client_db::get_connection().expect("conn");
        let conn = binding.lock().expect("lock");
        conn.query_row(
            &format!("SELECT {column} FROM sender_outbox WHERE commitment = ?1"),
            rusqlite::params![commitment.as_slice()],
            |row| row.get(0),
        )
        .expect("the outbox row")
    }

    /// A poisoned delta — B's countersignature over a DIFFERENT recipient
    /// pair (R5), or naming A bytes this sender never retained — is refused
    /// and records nothing: no countersign kept, B's head not pinned. The
    /// send was final before any delta; the honest delta for the same step is
    /// then recorded, pinning B's head at the pair it signed, and a
    /// redelivered honest delta is an idempotent no-op.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_poisoned_delta_records_nothing_and_the_honest_delta_is_still_recorded() {
        let p = Pair::boot(100, 0).await;
        let (honest, commitment) = step_with_reply(&p, 10).await;
        p.a.enter();
        assert_eq!(
            status(&commitment),
            PROPOSAL_FINALIZED,
            "final at the sender on delivery, before any delta"
        );
        let before = recorded(&commitment);
        assert_eq!(before.0, 0, "nothing of B's recorded yet");

        // R5: the recipient pair substituted — sig_b covers the pair it
        // signed, so it cannot verify over another.
        let substituted = tampered(&honest, |w| w.b_child_tip = w.b_parent_tip.clone());
        match finalize_from_countersign_delta(&substituted).await {
            CountersignOutcome::Rejected(reason) => {
                assert!(
                    reason.contains("sig_b"),
                    "refused on the countersignature: {reason}"
                )
            }
            other => panic!("a substituted pair must be Rejected, got {other:?}"),
        }
        assert_eq!(
            recorded(&commitment),
            before,
            "a refused artifact records nothing"
        );

        // A step from a head this device does not hold for B follows one it has
        // not taken in: no verdict, and nothing recorded. (Mutation: refuse it
        // → an honest payment naming it is passed over for good.)
        let ahead = tampered(&honest, |w| w.b_parent_tip = w.b_child_tip.clone());
        assert!(matches!(
            finalize_from_countersign_delta(&ahead).await,
            CountersignOutcome::Waits(..)
        ));
        assert_eq!(recorded(&commitment), before);

        // A-bytes this sender never retained: refused before any signature
        // work.
        let foreign_digest = tampered(&honest, |w| {
            w.receipt_evidence_digest_a = dsm::crypto::spool_address::ArtifactRole::EvidenceA
                .content_digest(&w.commitment)
                .to_vec()
        });
        assert!(matches!(
            finalize_from_countersign_delta(&foreign_digest).await,
            CountersignOutcome::DigestMismatch(..)
        ));
        assert_eq!(recorded(&commitment), before);

        // The honest delta for the SAME step is recorded.
        assert_eq!(
            finalize_from_countersign_delta(&honest).await,
            CountersignOutcome::Recorded
        );
        let signed_child: [u8; 32] = wire(&honest)
            .b_child_tip
            .as_slice()
            .try_into()
            .expect("a 32-byte child tip");
        assert_eq!(
            recorded(&commitment),
            (1, Some(signed_child)),
            "the countersign kept, B's head pinned at the pair it signed"
        );
        let rel = get_sender_proposal_by_commitment(&commitment)
            .expect("load")
            .expect("present")
            .relationship_key;
        assert_eq!(
            client_db::load_cert_chain_head_pubkey(&rel, client_db::CertChainSide::Counterparty)
                .expect("B's EK head"),
            Some(wire(&honest).ek_pk_b),
            "B's EK head is the one it signed with"
        );
        assert_eq!(
            finalize_from_countersign_delta(&honest).await,
            CountersignOutcome::AlreadyRecorded,
            "a redelivered honest delta is an idempotent no-op"
        );
        assert_eq!(recorded(&commitment), (1, Some(signed_child)));
        assert_eq!(status(&commitment), PROPOSAL_FINALIZED);
    }

    /// A whole receipt carried on the countersign method is refused at the
    /// wire: the method's body is a `ReceiptCountersignB`, never a receipt.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_full_receipt_on_the_countersign_method_is_refused_at_the_wire() {
        let p = Pair::boot(100, 0).await;
        let (honest, commitment) = step_with_reply(&p, 10).await;
        p.a.enter();
        let proposal = get_sender_proposal_by_commitment(&commitment)
            .expect("load")
            .expect("A holds the proposal");
        let full_receipt = crate::handlers::online_finalize::load_retained_evidence_a(&proposal)
            .expect("load")
            .expect("A retained its evidence")
            .full_receipt_bytes;
        let whole = CountersignDelta {
            message_id: honest.message_id.clone(),
            envelope_bytes: honest.envelope_bytes.clone(),
            body: full_receipt,
            copy_key: honest.copy_key.clone(),
        };
        let before = recorded(&commitment);
        assert!(matches!(
            finalize_from_countersign_delta(&whole).await,
            CountersignOutcome::WireRejected(..)
        ));
        assert_eq!(recorded(&commitment), before, "nothing written");
        assert_eq!(before.0, 0);
    }

    /// A step whose frozen evidence_a is gone cannot have any delta recorded
    /// for it: a terminal invariant violation, reported as such, never a
    /// retry. The evidence goes the way it can go on a device — the row is
    /// lost from its database.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_delta_for_a_step_with_no_retained_evidence_is_a_terminal_invariant_violation() {
        let p = Pair::boot(100, 0).await;
        let (honest, commitment) = step_with_reply(&p, 10).await;
        p.a.enter();
        {
            let binding = client_db::get_connection().expect("conn");
            let conn = binding
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let removed = conn
                .execute(
                    "DELETE FROM sender_outbox_artifacts WHERE role = 'evidence_a'",
                    [],
                )
                .expect("lose the evidence row");
            assert_eq!(removed, 1, "the step had its evidence");
        }
        assert_eq!(
            finalize_from_countersign_delta(&honest).await,
            CountersignOutcome::NoRetainedEvidence
        );
        assert_eq!(recorded(&commitment).0, 0, "nothing recorded");
    }

    /// A settled outbox row is never resubmitted: once the generation is
    /// final on both sides, further syncs put no new copy of the transfer on
    /// any member.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn settled_outbox_rows_are_never_resubmitted() {
        let p = Pair::boot(100, 0).await;
        let commitment = step_with_reply(&p, 10).await.1;
        let finalized = p.a.sync().await;
        assert!(finalized.success, "{:?}", finalized.errors);
        p.a.enter();
        assert_eq!(status(&commitment), PROPOSAL_FINALIZED);
        let transfer_id = outbox_column(&commitment, "submission_id");
        let holders = p.holders_of(&transfer_id).await;
        let copies = |spools: Vec<Vec<crate::test_support::nodes::Spooled>>| {
            spools
                .iter()
                .flatten()
                .filter(|s| s.message_id.as_deref() == Some(transfer_id.as_str()))
                .count()
        };
        let mut before = Vec::new();
        for node in &p.nodes.nodes {
            before.push(node.spool().await);
        }
        let before = copies(before);

        for pass in 0..2 {
            let again = p.a.sync().await;
            assert!(again.success, "pass {pass}: {:?}", again.errors);
        }
        let mut after = Vec::new();
        for node in &p.nodes.nodes {
            after.push(node.spool().await);
        }
        assert_eq!(copies(after), before, "no resubmission");
        assert_eq!(p.holders_of(&transfer_id).await, holders);
    }

    /// `storage.status` through the router, as the app asks it.
    async fn storage_status_of(
        router: &crate::handlers::app_router_impl::AppRouterImpl,
    ) -> dsm::types::proto::StorageStatusResponse {
        let pack = dsm::types::proto::ArgPack {
            codec: dsm::types::proto::Codec::Proto as i32,
            body: dsm::types::proto::StorageStatusRequest {}.encode_to_vec(),
            ..Default::default()
        };
        let answer = router
            .handle_storage_query(crate::bridge::AppQuery {
                path: "storage.status".to_string(),
                params: pack.encode_to_vec(),
            })
            .await;
        assert!(answer.success, "storage.status: {:?}", answer.error_message);
        let env = crate::handlers::response_helpers::decode_local_envelope(&answer.data)
            .expect("a local envelope");
        match env.payload {
            Some(dsm::types::proto::envelope::Payload::StorageStatusResponse(status)) => status,
            other => panic!("storage.status answered {other:?}"),
        }
    }

    /// `storage.status` reports the set this device's traffic uses — its
    /// committed network's pinned set, by the id every provisioned member
    /// logged — and each member's own answer, as that member gave it: the
    /// ByteCommit it closed (with Core's digest of it), or its statement that
    /// it has closed none. A member that stops serving is reported as not
    /// answering, with the reason, while the others still answer. Real
    /// nodes, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn storage_status_reports_the_pinned_set_and_each_members_own_answer() {
        use dsm::types::proto::storage_member_status::Answer;

        let mut device = crate::test_support::one_device::Device::start(0x5A).await;
        let members = device.nodes.members();
        let first = members[0].0.clone();
        let closer = crate::sdk::storage_node_sdk::MemberClient::new(&first, &members[0].1)
            .expect("a client for the first member");
        closer
            .put_cells(&[(
                b"DSM/test/storage-status".to_vec(),
                [0x5A; 32],
                b"value".to_vec(),
            )])
            .await
            .expect("the entry is taken");
        let closed = closer.close_cycle().await.expect("the cycle closes");

        let status = storage_status_of(&device.router).await;
        let profile = dsm::economic::register::resolve_root_register_profile(b"dsm-testnet")
            .expect("the beta network is provisioned");
        assert_eq!(status.network_id, "dsm-testnet");
        assert_eq!(status.storage_set_id, profile.storage_set_id.to_vec());
        assert_eq!(status.members.len(), members.len());
        assert!(status.database_bytes > 0, "the device database exists");
        assert!(
            status
                .members
                .windows(2)
                .all(|w| w[0].member_id < w[1].member_id),
            "in the set's member order"
        );
        for reported in &status.members {
            let (member_id, endpoint, incarnation) = members
                .iter()
                .find(|(id, _, _)| id.as_bytes() == reported.member_id.as_slice())
                .expect("every reported member is a member of the set");
            assert_eq!(reported.endpoint, *endpoint);
            assert_eq!(reported.register_incarnation_id, incarnation.to_vec());
            assert_eq!(
                reported.answered_as.as_deref(),
                Some(member_id.as_bytes()),
                "{member_id} answered as itself"
            );
            match reported
                .answer
                .as_ref()
                .expect("every member has an answer")
            {
                Answer::Latest(latest) => {
                    let commit = dsm::storage_cell::ByteCommit::from_proto(
                        latest.commit.as_ref().expect("the ByteCommit"),
                    )
                    .expect("a ByteCommit");
                    assert_eq!(commit.member_id, member_id.as_bytes());
                    assert_eq!(latest.digest, commit.digest().to_vec(), "Core's digest");
                    if *member_id == first {
                        assert_eq!(commit.cycle_index, closed, "the cycle it closed");
                    }
                }
                Answer::NoCycle(_) => assert_ne!(
                    *member_id, first,
                    "the member that closed a cycle states its ByteCommit"
                ),
                Answer::Unanswered(why) => panic!("{member_id} did not answer: {why}"),
            }
        }

        let down = members[1].0.clone();
        device.nodes.take_down(std::slice::from_ref(&down)).await;
        let status = storage_status_of(&device.router).await;
        for reported in &status.members {
            let answer = reported
                .answer
                .as_ref()
                .expect("every member has an answer");
            if reported.member_id == down.as_bytes() {
                assert!(
                    matches!(answer, Answer::Unanswered(why) if why.starts_with("transport: ")),
                    "the member that stopped serving did not answer: {answer:?}"
                );
                assert_eq!(reported.answered_as, None, "no node answered for it");
            } else {
                assert!(
                    !matches!(answer, Answer::Unanswered(_)),
                    "the members still serving answer: {answer:?}"
                );
            }
        }
    }
}
