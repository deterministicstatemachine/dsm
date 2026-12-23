// SPDX-License-Identifier: MIT OR Apache-2.0

//! The acceptances a payment opens with, attached by reference.
//!
//! Owner, 2026-12-21: "Attach by reference. … Reference the existing
//! authenticated adjacency evidence by content digest. Retrieve missing
//! artifacts directly by digest, without searching or walking history.
//! Missing evidence means pending, not invalid. Cryptographically invalid
//! evidence means terminal rejection. Keep the existing backlog bound. No
//! additional proofs, signatures, countersigns or recipient liveness
//! requirements."
//!
//! A payer that accepted the payee's earlier payments to it holds, for each,
//! its B-side countersign delta (`ReceiptCountersignB`): the existing evidence
//! of the step that advanced the payer's per-step key. The payer's next payment
//! to that payee signs under a key that chains to the newest of them, so the
//! payee can check the payment only once it holds them. Each delta, in the
//! envelope it always travelled in and sealed for the payee, is published as
//! an immutable object under `DSM/receipt-evidence/B/v1`, and the payment's
//! evidence half names each by its address, oldest first. The payment and the
//! objects it names are one logical send across several storage objects; the
//! objects are put before the payment is written, and the payment is not
//! written until a storage quorum holds every one of them.
//!
//! The payee reads each named object by its address, opens it, and records it
//! through the same verifier a delta read from the inbox goes through
//! (`finalize_from_countersign_delta`), before it checks the payment. An object
//! not yet held is pending: the payment's copy is left where it is and read
//! again; so is one that follows a step of the payer's this device has not
//! taken in yet. An object that does not open for this device, or that the
//! verifier refuses, makes the payment's copy not recognized.

use dsm::types::error::DsmError;

use crate::handlers::storage_routes::CountersignOutcome;

/// The namespace the sealed deltas are published under: the B-side evidence
/// role's own tag, so an object named here can satisfy no other role.
const NAMESPACE: dsm::crypto::domain::TaggedHashDomain<'static> =
    dsm::common::domain_tags::TAG_DSM_RECEIPT_EVIDENCE_B;

/// One acceptance a payment opens with: its sealed envelope, the address that
/// names it, and the commitment of the payee's step it accepts.
pub(crate) struct Adjacent {
    pub addr: [u8; 32],
    pub sealed: Vec<u8>,
    pub commitment: [u8; 32],
}

/// The pinned storage set the objects live in.
fn object_set() -> Result<crate::sdk::storage_set::StorageSet, DsmError> {
    let network = crate::sdk::economic_admission_flow::committed_network_id()?;
    crate::sdk::storage_set::canonical_set(&network)
}

/// The acceptances this device owes `payee` of its payments, oldest first,
/// each built and sealed as it rides a step on the route of `route_tip`
/// (the projection parent of the step that opens with them). Deterministic
/// for one step: the envelope is a pure function of the stored reply, and the
/// seal is kept under the reply's message id, so a rebuild names the same
/// addresses.
pub(crate) fn owed_to(
    payee: &[u8; 32],
    local_device_b32: &str,
    local_genesis: &[u8; 32],
    route_tip: &[u8; 32],
) -> Result<Vec<Adjacent>, DsmError> {
    let replies = crate::storage::client_db::pending_outbound_replies(
        crate::storage::client_db::RepliesOf::PaymentsFrom(*payee),
    )
    .map_err(|e| DsmError::storage(format!("the acceptances owed: {e}"), None::<std::io::Error>))?;
    let mut owed = Vec::with_capacity(replies.len());
    for reply in replies {
        let built = crate::sdk::b0x_sdk::B0xSDK::countersign_reply_envelope_of(
            local_device_b32,
            local_genesis,
            route_tip,
            &reply.commitment,
            &reply.receipt_bytes,
            (reply.applied_parent_tip_b, reply.applied_child_tip_b),
        )?;
        let sealed = crate::sdk::b0x_sdk::seal_for(payee, &built.message_id_b32, &built.bytes)?;
        owed.push(Adjacent {
            addr: dsm::storage_object::immutable_addr(NAMESPACE, &sealed),
            sealed,
            commitment: reply.commitment,
        });
    }
    Ok(owed)
}

/// The addresses a frozen send's evidence half names, oldest first.
pub(crate) fn named_by(
    artifacts: &[crate::storage::client_db::SenderOutboxArtifact],
) -> Result<Vec<[u8; 32]>, DsmError> {
    use prost::Message as _;
    let mut named = Vec::new();
    for evidence in artifacts
        .iter()
        .filter(|a| a.role == dsm::crypto::spool_address::ArtifactRole::EvidenceA)
    {
        let envelope = dsm::types::proto::Envelope::decode(evidence.envelope_bytes.as_slice())
            .map_err(|e| {
                DsmError::internal(
                    format!("the frozen evidence half does not decode: {e}"),
                    None::<std::io::Error>,
                )
            })?;
        let body =
            crate::sdk::b0x_sdk::B0xSDK::decode_receipt_evidence_a(&envelope).ok_or_else(|| {
                DsmError::internal(
                    "the frozen evidence half names no receipt",
                    None::<std::io::Error>,
                )
            })?;
        for addr in &body.adjacency_addrs {
            named.push(<[u8; 32]>::try_from(addr.as_slice()).map_err(|e| {
                DsmError::internal(
                    format!("the frozen evidence half names a malformed address: {e}"),
                    None::<std::io::Error>,
                )
            })?);
        }
    }
    Ok(named)
}

/// Put every object the frozen send `outbox` names (in its evidence half,
/// `artifacts`) that this device still owes the payee its relationship names,
/// at once, and return once a storage quorum took each: the commitments of
/// those put, to be marked delivered once the step itself is. An address no
/// longer owed was put, to a quorum, before the step that named it was first
/// delivered, and is not put again.
pub(crate) async fn publish_for(
    outbox: &crate::storage::client_db::SenderOutboxRecord,
    artifacts: &[crate::storage::client_db::SenderOutboxArtifact],
) -> Result<Vec<[u8; 32]>, DsmError> {
    let named = named_by(artifacts)?;
    let mut put = Vec::new();
    if !named.is_empty() {
        let payee = crate::sdk::spool_write::counterparty_of(&outbox.relationship_key)?;
        let device = crate::sdk::app_state::AppState::get_device_id()
            .ok_or_else(|| DsmError::invalid_operation("this device's id is not loaded"))?;
        let genesis = crate::sdk::app_state::AppState::get_genesis_hash()
            .ok_or_else(|| DsmError::invalid_operation("this device's genesis is not loaded"))?;
        let genesis = <[u8; 32]>::try_from(genesis.as_slice()).map_err(|e| {
            DsmError::invalid_operation(format!("this device's genesis is malformed: {e}"))
        })?;
        let owed = owed_to(
            &payee,
            &crate::util::text_id::encode_base32_crockford(&device),
            &genesis,
            &outbox.projection_parent,
        )?;
        put = owed
            .into_iter()
            .filter(|a| named.contains(&a.addr))
            .collect();
    }
    if !put.is_empty() {
        let set = object_set()?;
        let took = futures::future::join_all(
            put.iter()
                .map(|a| crate::sdk::storage_io::put_immutable(&set, NAMESPACE, &a.sealed)),
        )
        .await;
        for (adjacent, answer) in put.iter().zip(took) {
            let (addr, members) = answer?;
            if addr != adjacent.addr {
                return Err(DsmError::internal(
                    "an acceptance was put at another address than the one its step names",
                    None::<std::io::Error>,
                ));
            }
            if (members as usize) < dsm::sofi::wire::STORAGE_FINALITY_COUNT {
                return Err(DsmError::network(
                    format!(
                        "an acceptance this step opens with reached {members} of {} members",
                        set.len()
                    ),
                    None::<std::io::Error>,
                ));
            }
        }
    }
    Ok(put.iter().map(|a| a.commitment).collect())
}

/// Mark the acceptances `published` with a step delivered: they ride no later
/// step. A failure leaves them owed, and the next step names them again; the
/// payee records each once.
pub(crate) fn mark_delivered(published: &[[u8; 32]]) {
    for commitment in published {
        if let Err(e) = crate::storage::client_db::mark_reply_submitted(commitment) {
            log::warn!("[wallet.send] an acceptance stays owed (marking failed): {e}");
        }
    }
}

/// What the acceptances a payment's copy names came to at the payee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TakenIn {
    /// Every one is recorded, or names no step of this device's: the payment
    /// can be checked.
    Ready,
    /// One is not held by a storage quorum yet, or could not be recorded for a
    /// reason of this device's own: the copy is read again.
    Pending(String),
    /// One does not open for this device, or the verifier refuses it.
    Invalid(String),
}

/// Read, open and record, in order, each acceptance `addrs` names.
pub(crate) async fn take_in(addrs: &[Vec<u8>]) -> TakenIn {
    if addrs.is_empty() {
        return TakenIn::Ready;
    }
    let set = match object_set() {
        Ok(set) => set,
        Err(e) => return TakenIn::Pending(format!("no storage set: {e}")),
    };
    let secret = match crate::sdk::b0x_sdk::local_kyber_secret() {
        Ok(secret) => secret,
        Err(e) => return TakenIn::Pending(format!("this device's Kyber secret: {e}")),
    };
    for (i, addr) in addrs.iter().enumerate() {
        let Ok(addr) = <[u8; 32]>::try_from(addr.as_slice()) else {
            return TakenIn::Invalid(format!("acceptance {i} is named by a malformed address"));
        };
        let short = crate::util::text_id::encode_base32_crockford(&addr[..4]);
        let sealed = match crate::sdk::storage_io::read_stored_bytes(&set, &addr).await {
            Ok(Some(sealed)) => sealed,
            Ok(None) => return TakenIn::Pending(format!("acceptance {short}.. is not Stored yet")),
            Err(e) => return TakenIn::Pending(format!("acceptance {short}.. unread: {e}")),
        };
        let delta = match opened(&secret, &sealed) {
            Ok(delta) => delta,
            Err(why) => return TakenIn::Invalid(format!("acceptance {short}..: {why}")),
        };
        let outcome =
            crate::handlers::storage_routes::finalize_from_countersign_delta(&delta).await;
        log::info!("[storage.sync] acceptance {short}.. named by a payment -> {outcome:?}");
        match outcome {
            CountersignOutcome::Recorded
            | CountersignOutcome::AlreadyRecorded
            | CountersignOutcome::NoProposal => {}
            CountersignOutcome::WireRejected(why)
            | CountersignOutcome::DigestMismatch(why)
            | CountersignOutcome::Rejected(why) => {
                return TakenIn::Invalid(format!("acceptance {short}.. refused: {why}"))
            }
            CountersignOutcome::Waits(why) => {
                return TakenIn::Pending(format!("acceptance {short}.. waits: {why}"))
            }
            CountersignOutcome::NoRetainedEvidence => {
                return TakenIn::Pending(format!(
                    "acceptance {short}..: this device holds no evidence half of its step"
                ))
            }
            CountersignOutcome::LocalEvidenceCorrupt(why)
            | CountersignOutcome::Unverifiable(why)
            | CountersignOutcome::RecordFailed(why) => {
                return TakenIn::Pending(format!("acceptance {short}.. not recorded: {why}"))
            }
        }
    }
    TakenIn::Ready
}

/// The acceptances `addrs` names, read and opened as [`take_in`] reads them,
/// and recorded nowhere.
#[cfg(test)]
pub(crate) async fn read_named(addrs: &[Vec<u8>]) -> Vec<crate::sdk::b0x_sdk::CountersignDelta> {
    let set = object_set().expect("the pinned set");
    let secret = crate::sdk::b0x_sdk::local_kyber_secret().expect("this device's key");
    let mut deltas = Vec::with_capacity(addrs.len());
    for addr in addrs {
        let addr = <[u8; 32]>::try_from(addr.as_slice()).expect("a 32-byte address");
        let sealed = crate::sdk::storage_io::read_stored_bytes(&set, &addr)
            .await
            .expect("the members answer")
            .expect("the acceptance is stored");
        deltas.push(opened(&secret, &sealed).expect("it opens for this device"));
    }
    deltas
}

/// The delta inside a sealed object, as the inbox would have handed it over.
fn opened(secret: &[u8], sealed: &[u8]) -> Result<crate::sdk::b0x_sdk::CountersignDelta, String> {
    use prost::Message as _;
    let outer =
        dsm::envelope::from_canonical_bytes(sealed).map_err(|e| format!("not an envelope: {e}"))?;
    let inner = crate::sdk::b0x_sdk::open_sealed(secret, &outer)
        .map_err(|e| format!("does not open for this device: {e}"))?;
    let body = crate::sdk::b0x_sdk::B0xSDK::decode_countersign_b(&inner)
        .ok_or_else(|| "is not a countersign delta".to_string())?;
    let message_id = crate::util::text_id::encode_base32_crockford(&inner.message_id);
    Ok(crate::sdk::b0x_sdk::CountersignDelta {
        copy_key: message_id.clone(),
        message_id,
        envelope_bytes: inner.encode_to_vec(),
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::two_device::Pair;
    use serial_test::serial;

    /// The payee's three answers to what a payment names, on the network's
    /// pinned set: an object no member holds is pending (the copy is read
    /// again, never passed over); an object held under the role's namespace
    /// that does not open for this device is invalid; a malformed address is
    /// invalid. (Mutation: answering a missing object Invalid passes an honest
    /// payment over for good, the loss the phones showed.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial]
    async fn a_missing_acceptance_holds_and_a_bad_one_refuses() {
        let p = Pair::boot(1_000, 0).await;
        p.a.enter();

        let never_put = dsm::storage_object::immutable_addr(NAMESPACE, b"never put");
        match take_in(&[never_put.to_vec()]).await {
            TakenIn::Pending(_) => {}
            other => panic!("a missing acceptance must hold the payment: {other:?}"),
        }

        let set = object_set().expect("the pinned set");
        let junk = b"not sealed for anyone".to_vec();
        let (addr, took) = crate::sdk::storage_io::put_immutable(&set, NAMESPACE, &junk)
            .await
            .expect("the put");
        assert!(took as usize >= dsm::sofi::wire::STORAGE_FINALITY_COUNT);
        match take_in(&[addr.to_vec()]).await {
            TakenIn::Invalid(_) => {}
            other => panic!("an acceptance that does not open must refuse: {other:?}"),
        }

        match take_in(&[vec![7u8; 31]]).await {
            TakenIn::Invalid(_) => {}
            other => panic!("a malformed address must refuse: {other:?}"),
        }
        assert_eq!(take_in(&[]).await, TakenIn::Ready);
    }
}
