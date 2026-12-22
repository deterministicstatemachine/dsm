// SPDX-License-Identifier: Apache-2.0

//! A staged payment's send, built when its candidate is installed (DSM
//! Amendment A45; owner, 2026-12-07: "The original signed successor
//! commitment must remain unchanged. Only receipt construction and EK signing
//! move to finalization.").
//!
//! The payment's successor, its admission and that admission's evidence were
//! fixed when it was staged. Once the position is final, Core installs the
//! candidate on the head as it then stands, and the receipt proves that
//! install: its pre- and post-roots are the head's before and after it. The
//! receipt is then signed by the step's per-step EK, and the proposal, the
//! outbox row and the sealed envelopes are built from it, all before the
//! admit transaction opens and committed in it. Nothing here reaches the
//! network, writes the database or re-enters `CoreSDK`: it runs under the
//! state-machine lock, between the install and the write.

use dsm::types::device_state::AdvanceOutcome;
use dsm::types::error::DsmError;

use crate::handlers::app_router_impl::PendingEkMaterial;
use crate::storage::client_db::staged_advance::StagedPayment;

/// Everything an online send determines before anything becomes deliverable,
/// committed in full in the admit transaction. No partial combination of
/// these is a valid state.
pub(crate) struct OnlineSendArtifacts {
    pub(crate) sender_proposal: crate::storage::client_db::SenderOnlineProposal,
    pub(crate) outbox_record: crate::storage::client_db::SenderOutboxRecord,
    /// Deterministic in the receipt commitment; equals the node message id.
    pub(crate) submission_id: String,
    /// The id the relationship's send gate was recorded under at staging.
    pub(crate) gate_id: String,
    /// Per-step EK material captured during signing, written with the bundle.
    pub(crate) ek_material: PendingEkMaterial,
    /// Canonical receipt bytes, kept on the send's history row.
    pub(crate) receipt_canonical_bytes: Vec<u8>,
    /// ADR 0003: every OTHER frozen artifact this send will emit, already
    /// encoded. Persisted in the SAME transaction as everything above.
    pub(crate) extra_artifacts: Vec<crate::storage::client_db::SenderOutboxArtifact>,
}

fn invalid(why: String) -> DsmError {
    DsmError::invalid_operation(why)
}

/// The parts of a staged payment's operation its send names.
struct Payment<'a> {
    to_device_id: [u8; 32],
    amount: u64,
    signature: &'a [u8],
}

fn payment_of(staged: &StagedPayment) -> Result<Payment<'_>, DsmError> {
    match &staged.candidate.operation {
        dsm::types::operations::Operation::Transfer {
            to_device_id,
            amount,
            signature,
            ..
        } => Ok(Payment {
            to_device_id: <[u8; 32]>::try_from(to_device_id.as_slice()).map_err(|e| {
                invalid(format!("wallet.send: the staged payment's recipient: {e}"))
            })?,
            amount: amount.value(),
            signature,
        }),
        other => Err(invalid(format!(
            "wallet.send: a staged payment is a transfer, not a {}",
            other.get_operation_type()
        ))),
    }
}

/// The device a staged payment pays.
pub(crate) fn recipient_of(staged: &StagedPayment) -> Result<[u8; 32], DsmError> {
    Ok(payment_of(staged)?.to_device_id)
}

/// The checks a staged payment's send must pass at finalization that do not
/// depend on the head it is installed on, run when it is staged: a payment
/// whose admission becomes final must be one whose send can be built. Its
/// receipt over the staged outcome is built too, and dropped.
pub(crate) fn check_send_builds(
    staged_outcome: &AdvanceOutcome,
    from_device_id: [u8; 32],
    recipient: [u8; 32],
    recipient_genesis: &[u8; 32],
    projection_parent: &[u8; 32],
) -> Result<(), DsmError> {
    // The route its envelope is frozen with, which needs neither the head nor
    // the receipt (DSM Amendment A34).
    crate::sdk::spool_write::counterparty_inbox_address(
        &recipient,
        recipient_genesis,
        projection_parent,
    )?;
    match crate::storage::client_db::get_contact_by_device_id(&recipient) {
        Ok(Some(c)) if !c.kyber_public_key.is_empty() => {}
        Ok(Some(_)) => {
            return Err(invalid(
                "wallet.send: recipient contact missing Kyber public key — re-establish contact \
                 to upgrade for per-step EK signing"
                    .into(),
            ))
        }
        Ok(None) => return Err(invalid("wallet.send: the recipient is no contact".into())),
        Err(e) => {
            return Err(invalid(format!(
                "wallet.send: recipient contact lookup failed: {e}"
            )))
        }
    }
    let tree = crate::sdk::app_state::AppState::get_device_tree_commitment().ok_or_else(|| {
        invalid("wallet.send: this device holds no Device Tree commitment".into())
    })?;
    crate::sdk::receipts::build_bilateral_receipt(
        from_device_id,
        recipient,
        staged_outcome,
        None,
        &tree,
    )?;
    Ok(())
}

/// The send of `staged`, whose candidate `installed` is: its receipt over the
/// install, signed by the step's per-step EK, and the proposal, outbox row and
/// sealed envelopes built from it.
pub(crate) fn finalized_send(
    installed: &AdvanceOutcome,
    staged: &StagedPayment,
    from_device_id: [u8; 32],
) -> Result<OnlineSendArtifacts, DsmError> {
    let payment = payment_of(staged)?;
    let transfer = staged
        .transfer()
        .map_err(|e| invalid(format!("wallet.send: {e}")))?;
    let send = &transfer.send;
    let to_device_id = payment.to_device_id;
    if installed.new_chain_state.compute_chain_tip() != staged.candidate.compute_chain_tip() {
        return Err(invalid(
            "wallet.send: the installed step is not the staged candidate".into(),
        ));
    }
    // The signed operation without its signature: the preimage both sides hash.
    let signing_bytes = staged
        .candidate
        .operation
        .with_signature(Vec::new())
        .to_bytes();
    let transition_entropy = installed.transition_entropy();
    let receipt_sigma = dsm::core::bilateral_transaction_manager::compute_precommit(
        &send.projection_parent,
        &signing_bytes,
        &transition_entropy,
    )?;
    let new_chain_tip = dsm::core::bilateral_transaction_manager::compute_successor_tip(
        &send.projection_parent,
        &signing_bytes,
        &transition_entropy,
        &receipt_sigma,
    );
    if new_chain_tip != send.projection_target {
        return Err(invalid(
            "wallet.send: the installed step does not reach the target its gate was staged with"
                .into(),
        ));
    }

    // The receipt proves the install: the relationship leaf over the head as
    // it stood, with this device's own Device Tree root (R_G).
    let tree = crate::sdk::app_state::AppState::get_device_tree_commitment().ok_or_else(|| {
        invalid("wallet.send: this device holds no Device Tree commitment".into())
    })?;
    let receipt_canonical_bytes = crate::sdk::receipts::build_bilateral_receipt(
        from_device_id,
        to_device_id,
        installed,
        None,
        &tree,
    )?;
    let ak_pk = crate::sdk::signing_authority::current_public_key()?;
    let ak_sk = crate::sdk::signing_authority::current_secret_key()?;
    let (receipt_commit_bytes, ek_material) =
        sign_receipt_as_sender(&ak_pk, &ak_sk, &receipt_canonical_bytes, receipt_sigma)?;

    // §16.6 CANONICAL SENDER PROPOSAL: its canonical pair comes from the
    // signed artifact itself, its projection pair is the symmetric routing
    // lineage snapshotted when the payment was staged.
    let parsed = dsm::types::receipt_types::StitchedReceiptV2::from_canonical_protobuf(
        &receipt_commit_bytes,
    )
    .map_err(|e| {
        invalid(format!(
            "wallet.send: signed artifact reparse for proposal failed: {e}"
        ))
    })?;
    let commitment = parsed
        .compute_commitment()
        .map_err(|e| invalid(format!("wallet.send: proposal commitment failed: {e}")))?;
    let sender_proposal = crate::storage::client_db::SenderOnlineProposal {
        relationship_key: staged.candidate.rel_key,
        canonical_parent: parsed.parent_tip,
        canonical_child: parsed.child_tip,
        projection_parent: send.projection_parent,
        projection_target: new_chain_tip,
        commitment,
        operation_digest: crate::storage::client_db::canonical_apply_operation_digest(
            &signing_bytes,
        ),
        nonce_hash: crate::storage::codecs::hash_blake3_bytes(&send.nonce),
        message_id: None,
        tx_id: send.tx_id.clone(),
        counterparty_device_id: to_device_id,
        amount: payment.amount,
        token_id: send.token_id.clone(),
        status: crate::storage::client_db::PROPOSAL_PROPOSED.to_string(),
    };
    let submission_id = dsm::crypto::spool_address::submission_id(&sender_proposal.commitment);

    // DSM Amendment A34: the relationship's first inbox, or the route bound
    // to the recipient's lock this device holds the grant of.
    let routing_address = crate::sdk::spool_write::counterparty_inbox_address(
        &to_device_id,
        &send.recipient_genesis,
        &send.projection_parent,
    )?;
    let to_device_id_str = crate::util::text_id::encode_base32_crockford(&to_device_id);
    let recipient_genesis_b32 =
        crate::util::text_id::encode_base32_crockford(&send.recipient_genesis);
    let from_b32 = crate::util::text_id::encode_base32_crockford(&from_device_id);
    let b0x_params = crate::sdk::b0x_sdk::B0xSubmissionParams {
        // Deterministic, derived from the receipt commitment: identical on
        // every retry, so a resend collapses onto the same node spool row.
        submission_id: submission_id.clone(),
        recipient_device_id: to_device_id_str.clone(),
        recipient_genesis_hash: recipient_genesis_b32.clone(),
        transaction: staged.candidate.operation.clone(),
        signature: payment.signature.to_vec(),
        sender_genesis_hash: crate::util::text_id::encode_base32_crockford(&send.sender_genesis),
        routing_address: routing_address.clone(),
        canonical_operation_bytes: signing_bytes,
        sender_economic_position: staged.economic_position,
        sender_debit_mutation_index: send.debit_mutation_index,
        transfer_terms: send.transfer_terms.clone(),
    };
    // The FINAL canonical envelope, frozen as exact wire bytes and sealed for
    // the recipient once, here (DSM Amendment A7).
    let envelope = crate::sdk::b0x_sdk::B0xSDK::envelope_for_submission(&from_b32, &b0x_params)
        .map_err(|e| {
            invalid(format!(
                "wallet.send: envelope build failed (nothing sent): {e}"
            ))
        })?;
    crate::sdk::b0x_sdk::seal_for(&to_device_id, &submission_id, &envelope.bytes).map_err(|e| {
        invalid(format!(
            "wallet.send: sealing the transfer failed (nothing sent): {e}"
        ))
    })?;
    let outbox_record = crate::storage::client_db::SenderOutboxRecord {
        relationship_key: sender_proposal.relationship_key,
        canonical_parent: sender_proposal.canonical_parent,
        proposal_nonce: sender_proposal.nonce_hash,
        canonical_child: sender_proposal.canonical_child,
        commitment: sender_proposal.commitment,
        projection_parent: sender_proposal.projection_parent,
        projection_target: sender_proposal.projection_target,
        routing_address,
        submission_id: submission_id.clone(),
        envelope_bytes: envelope.bytes,
        local_expected_prev: ek_material.expected_prev.clone(),
        is_first_ek_step: ek_material.is_first_ek_step,
        // Held until the admission is ECON_ADMITTED, which promotes it in
        // the same transaction.
        status: crate::storage::client_db::OUTBOX_ECONOMIC_ADMISSION_PENDING.to_string(),
        message_ids: None,
    };

    // ADR 0003: the A-side evidence artifact, addressed by the EXACT signed
    // wire bytes the receiver verifies signatures against.
    let evidence_digest =
        dsm::crypto::spool_address::ArtifactRole::EvidenceA.content_digest(&receipt_commit_bytes);
    let evidence_submission_id =
        dsm::crypto::spool_address::artifact_submission_id(&evidence_digest);
    // The acceptances this payment opens with, named by address (owner,
    // 2026-12-21: "Attach by reference."): this payment's key chains to the
    // newest of them, and the payee records them before it checks it.
    let adjacency: Vec<[u8; 32]> = crate::sdk::payment_adjacency::owed_to(
        &to_device_id,
        &from_b32,
        &send.sender_genesis,
        &sender_proposal.projection_parent,
    )
    .map_err(|e| {
        invalid(format!(
            "wallet.send: the acceptances this payment opens with (nothing sent): {e}"
        ))
    })?
    .iter()
    .map(|a| a.addr)
    .collect();
    let evidence = crate::sdk::b0x_sdk::B0xSDK::evidence_envelope_of(
        &from_b32,
        &to_device_id_str,
        &recipient_genesis_b32,
        &evidence_submission_id,
        &evidence_digest,
        &receipt_commit_bytes,
        &adjacency,
    )
    .map_err(|e| {
        invalid(format!(
            "wallet.send: evidence envelope build failed (nothing sent): {e}"
        ))
    })?;
    crate::sdk::b0x_sdk::seal_for(&to_device_id, &evidence_submission_id, &evidence.bytes)
        .map_err(|e| {
            invalid(format!(
                "wallet.send: sealing the evidence failed (nothing sent): {e}"
            ))
        })?;
    let evidence_artifact = crate::storage::client_db::SenderOutboxArtifact {
        relationship_key: sender_proposal.relationship_key,
        canonical_parent: sender_proposal.canonical_parent,
        proposal_nonce: sender_proposal.nonce_hash,
        role: dsm::crypto::spool_address::ArtifactRole::EvidenceA,
        submission_id: evidence_submission_id,
        envelope_bytes: evidence.bytes,
        content_digest: evidence_digest,
        routing_address: None,
    };
    log::info!(
        "[wallet.send] the staged payment at position {} is finalized: pre_root={:?}.. \
         post_root={:?}..",
        staged.economic_position,
        &installed.parent_r_a[..4],
        &installed.child_r_a[..4],
    );
    Ok(OnlineSendArtifacts {
        sender_proposal,
        outbox_record,
        submission_id,
        gate_id: transfer.payment_intent_id.clone(),
        ek_material,
        receipt_canonical_bytes,
        extra_artifacts: vec![evidence_artifact],
    })
}

/// Sign a built receipt as its sender (party A): sig_a with a per-step
/// ephemeral key chained from this device's AK (`ak_pk`, `ak_sk`;
/// whitepaper §11.1), the key encapsulated for the recipient's Kyber key.
/// Returns the full receipt bytes with `sig_a`, `ek_pk_a` and `ek_cert_a`
/// stamped, and the pending EK material the durable commit stashes beside the
/// proposal. It reads the database and writes nothing: a signing that is not
/// committed leaves no trace, and the next one signs afresh.
pub(crate) fn sign_receipt_as_sender(
    ak_pk: &[u8],
    ak_sk: &[u8],
    rc_canonical: &[u8],
    c_pre: [u8; 32],
) -> Result<(Vec<u8>, PendingEkMaterial), DsmError> {
    let mut receipt =
        dsm::types::receipt_types::StitchedReceiptV2::from_canonical_protobuf(rc_canonical)
            .map_err(|e| {
                invalid(format!(
                    "wallet.send: receipt deserialization for signing failed: {e}"
                ))
            })?;
    let commitment = receipt
        .compute_commitment()
        .map_err(|e| invalid(format!("wallet.send: receipt commitment hash failed: {e}")))?;
    // The chain-head at-rest key (s0-rooted, re-derived from the unlocked
    // wallet). The per-step EK seed and ML-KEM coins re-derive Smaster inside
    // `sign_receipt_with_per_step_ek`.
    let at_rest_key = crate::init::current_chain_head_at_rest_key().map_err(|e| {
        invalid(format!(
            "wallet.send: chain-head key unavailable for cert chain (wallet locked?): {e}"
        ))
    })?;
    // §16.6 defect zero: snapshot the committed Local cert head BEFORE
    // signing. Signing runs outside the durable transaction, so this snapshot
    // is what the later CAS compares against to detect the acceptance
    // finalizer moving the head underneath it.
    let rel_key = dsm::core::bilateral_transaction_manager::compute_smt_key(
        &receipt.devid_a,
        &receipt.devid_b,
    );
    let local_head_before_signing = crate::storage::client_db::load_cert_chain_head_pubkey(
        &rel_key,
        crate::storage::client_db::CertChainSide::Local,
    )
    .map_err(|e| invalid(format!("wallet.send: the committed Local cert head: {e}")))?;
    // Per-step Kyber per whitepaper §11: encapsulate against the recipient's
    // Kyber key to derive `k_step`, from the contact record; fail closed if it
    // is missing.
    let recipient_kyber_pk =
        match crate::storage::client_db::get_contact_by_device_id(&receipt.devid_b) {
            Ok(Some(c)) if !c.kyber_public_key.is_empty() => c.kyber_public_key,
            Ok(Some(_)) => return Err(invalid(
                "wallet.send: recipient contact missing Kyber public key — re-establish contact \
                 to upgrade for per-step EK signing"
                    .into(),
            )),
            _ => {
                return Err(invalid(
                    "wallet.send: recipient contact lookup failed".into(),
                ))
            }
        };
    let signing_inputs = crate::sdk::receipts::PerStepSigningInputs {
        commitment: &commitment,
        h_n: receipt.parent_tip,
        c_pre,
        devid_sender: receipt.devid_a,
        relationship_key: rel_key,
        root_ak_keypair: Some((ak_pk, ak_sk)),
        recipient_kyber_pk: &recipient_kyber_pk,
        // §11.1 Item 7: bind the per-step EK response to the receipt
        // commitment of this transition.
        session_binding: &commitment,
    };
    let out = crate::sdk::receipts::sign_receipt_with_per_step_ek(&signing_inputs)
        .map_err(|e| invalid(format!("wallet.send: per-step EK signing failed: {e}")))?;
    log::info!(
        "[wallet.send] §11.1 per-step EK sign: used_root_ak={}",
        out.used_root_ak
    );
    receipt.set_ek_pk_a(out.ek_pk.clone());
    receipt.set_ek_cert_a(out.ek_cert);
    receipt.add_sig_a(out.sig);
    // §11.1 lockstep: the new EK head is STASHED as pending, keyed by this
    // receipt's commitment, in ONE transaction with the proposal, the gate
    // and the outbox row; it is promoted only once the receiver's acceptance
    // is observed.
    let ek_material = PendingEkMaterial {
        ek_pk: out.ek_pk,
        ek_sk: out.ek_sk,
        at_rest_key,
        is_init: out.used_root_ak,
        expected_prev: local_head_before_signing,
        is_first_ek_step: out.used_root_ak,
    };
    let full = receipt.to_full_protobuf().map_err(|e| {
        invalid(format!(
            "wallet.send: receipt full serialization failed: {e}"
        ))
    })?;
    Ok((full, ek_material))
}
