// SPDX-License-Identifier: Apache-2.0

//! Recipient-side economic admission: the both-sides e2e, the refusal
//! controls (hostile coordinates refused BEFORE any durable state), the
//! same-debit-cannot-fund-twice layer, and the outage-holds-then-recovers
//! path — two devices on the network's pinned set of storage nodes, every
//! fault a node that stops serving.

use serial_test::serial;

use crate::storage::client_db;
use crate::test_support::two_device::{assert_incomplete, Pair, TestDevice};

/// ADOPTION PRECEDES RECEIPT (owner ruling 2026-09-13). A receiver that never
/// ADDED a token is not credited when that token is sent to it — the policy it
/// would validate against is not in its own committed state, and nothing may
/// fetch it on the receiver's behalf at acceptance time. After the receiver
/// adopts through the production route (the leaf lands on its head), the same
/// asset credits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_receiver_that_never_added_the_token_is_not_credited_until_it_adopts() {
    use crate::bridge::AppRouter;
    let p = Pair::boot(100, 0).await;
    // A REAL creation on A: fee burned, the whole genesis supply released to
    // A in the same admitted transition.
    p.a.enter();
    let pc = crate::economic_fixtures::create_asset(p.a.router(), "ADPT", 0, 1_000).await;
    let head_balance = |d: &TestDevice| {
        d.enter();
        d.router()
            .core_sdk
            .device_head()
            .expect("a booted device has a head")
            .balance(&pc)
    };
    assert_eq!(head_balance(&p.a), 1_000, "A holds what it issued");
    p.b.enter();
    assert!(
        !p.b.router()
            .core_sdk
            .device_head()
            .expect("B head")
            .has_adopted(&pc),
        "precondition: B never added ADPT"
    );

    // A's own wallet does not send it (owner, 2026-11-21): B has stated no
    // ADPT, so the send is refused before anything is debited.
    let unsent = p.a.send_token(&p.b, "ADPT", 100).await;
    let why = unsent
        .error_message
        .clone()
        .expect("a refused send says why");
    assert!(
        why.contains("the recipient has not added ADPT"),
        "A's wallet refuses a token B has not added: {why}"
    );
    assert_eq!(head_balance(&p.a), 1_000, "nothing was debited");
    // A wallet that does not check sends it anyway: A's holds ADPT as a token
    // B added, as a changed wallet would. What follows is B's side alone.
    p.a.enter();
    client_db::contact_tokens::keep_added(&p.b.device_id, &std::collections::BTreeSet::from([pc]))
        .expect("A keeps ADPT for B");
    let from = p.a.tip_with(&p.b);
    let sent = p.a.send_token(&p.b, "ADPT", 100).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let to = p.a.tip_with(&p.b);
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let refused_sync = p.b.sync().await;
    assert!(refused_sync.success, "{:?}", refused_sync.errors);
    assert_eq!(
        head_balance(&p.b),
        0,
        "B is not credited a token it never adopted"
    );
    // Adoption is state B holds, so the transfer is held before B reads
    // anything of A's register (Amendment A4, MR-DSM-0029).
    assert_eq!(
        p.cells_read_besides_slots(&[from, to]),
        Vec::<String>::new(),
        "a member was asked for a cell while B held a transfer of a token it never adopted"
    );

    // B adopts through the production route: the adoption leaf is committed
    // to B's head (root moves), no ERA is spent.
    p.b.enter();
    let era_before = p.b.era_balance();
    let root_before = p.b.router().core_sdk.device_head().expect("B head").root();
    let adopted =
        p.b.router()
            .invoke(crate::bridge::AppInvoke {
                method: "tokens.addByAnchor".to_string(),
                args: crate::util::text_id::encode_base32_crockford(&pc).into_bytes(),
            })
            .await;
    assert!(
        adopted.success,
        "B adopts ADPT: {:?}",
        adopted.error_message
    );
    let head = p.b.router().core_sdk.device_head().expect("B head");
    assert!(head.has_adopted(&pc), "the adoption leaf is on B's head");
    assert_ne!(head.root(), root_before, "adoption is a committed advance");
    assert_eq!(p.b.era_balance(), era_before, "adoption costs no ERA");

    // The HELD transfer now applies on B's next sync — a refusal for want of
    // adoption is an outage shape, not a wedge: nothing is resent, the same
    // frozen halves credit once the precondition holds.
    p.b.enter();
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    assert_eq!(head_balance(&p.b), 100, "credited once B adopted");
}

/// A token is sent only to a contact that has added it (owner, 2026-11-21).
/// A creates a token and sends it to B, which has not added it: A's wallet
/// refuses, and nothing is debited. B adds the token, which states it in B's
/// own signed list on the storage nodes; A's next send reads B's lists once
/// more, finds the token, and goes through; B is credited.
/// MUTATION CONTROL (run 2026-11-22): `contact_takes` answering for every
/// token turns this red at "a refused send says why"; `recipient_takes` not
/// reading the recipient's lists again, and `add_by_anchor` not publishing
/// the adopter's list, each turn it red at "A sends once B has added it".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_token_is_sent_only_to_a_contact_that_has_added_it() {
    use crate::bridge::AppRouter;
    let p = Pair::boot(100, 0).await;
    p.a.enter();
    let pc = crate::economic_fixtures::create_asset(p.a.router(), "ONLY", 0, 1_000).await;
    let held = |d: &TestDevice| {
        d.enter();
        d.router()
            .core_sdk
            .device_head()
            .expect("a booted device has a head")
            .balance(&pc)
    };

    let unsent = p.a.send_token(&p.b, "ONLY", 100).await;
    let why = unsent
        .error_message
        .clone()
        .expect("a refused send says why");
    assert!(
        why.contains("the recipient has not added ONLY"),
        "A's wallet refuses a token B has not added: {why}"
    );
    assert_eq!(held(&p.a), 1_000, "nothing was debited");
    p.a.enter();
    assert!(
        client_db::contact_tokens::added_by(&p.b.device_id)
            .expect("what A kept for B")
            .is_empty(),
        "A keeps nothing for a contact that has stated nothing"
    );

    p.b.enter();
    let adopted =
        p.b.router()
            .invoke(crate::bridge::AppInvoke {
                method: "tokens.addByAnchor".to_string(),
                args: crate::util::text_id::encode_base32_crockford(&pc).into_bytes(),
            })
            .await;
    assert!(adopted.success, "B adds ONLY: {:?}", adopted.error_message);

    let sent = p.a.send_token(&p.b, "ONLY", 100).await;
    assert!(
        sent.success,
        "A sends once B has added it: {:?}",
        sent.error_message
    );
    p.a.enter();
    assert_eq!(
        client_db::contact_tokens::added_by(&p.b.device_id).expect("what A kept for B"),
        std::collections::BTreeSet::from([pc]),
        "A keeps what B's list states"
    );
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    assert_eq!(held(&p.b), 100, "B is credited the token it added");
    assert_eq!(held(&p.a), 900, "A paid it once");
}

/// The full transfer with BOTH admissions, asserted at the economic layer:
/// the sender's debit admitted at its position, the recipient's credit
/// admitted at ITS position, and the recipient's countersign reply promoted
/// (not held) after admission, waiting to ride with its next step to the
/// sender.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_transfer_admits_on_both_sides_and_its_reply_waits_unheld() {
    let p = Pair::boot(100, 0).await;
    let rel = p.a.rel_key_with(&p.b);

    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    assert_eq!(p.b.era_balance(), 10, "credited once");

    // Recipient side: credit ADMITTED at position 1 (fresh activation),
    // unfenced, with the countersign reply promoted to deliverable.
    p.b.enter();
    let (b_pos, _root) = client_db::economic_lineage::get_admitted_coordinate()
        .unwrap()
        .expect("the recipient credit is admitted before anything is deliverable");
    assert_eq!(b_pos, 1);
    assert!(
        p.b.router()
            .core_sdk
            .device_head()
            .unwrap()
            .pending_economic_admission()
            .is_none(),
        "unfenced after admission"
    );
    let held: i64 = {
        let binding = client_db::get_connection().unwrap();
        let conn = binding.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT held FROM recipient_outbound_reply WHERE relationship_key = ?1",
            rusqlite::params![rel.as_slice()],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(held, 0, "the terminal admission promoted the held reply");
    let waiting = client_db::recipient_receipt_fold::pending_outbound_replies(
        client_db::recipient_receipt_fold::RepliesOf::PaymentsFrom(p.a.device_id),
    )
    .expect("the replies owed to the sender");
    assert_eq!(
        waiting.len(),
        1,
        "the countersign waits for B's next step to A, deliverable"
    );
    assert_eq!(waiting[0].relationship_key, rel);
    assert!(
        client_db::recipient_receipt_fold::pending_outbound_replies(
            client_db::recipient_receipt_fold::RepliesOf::RelationshipSteps,
        )
        .expect("relationship-step replies")
        .iter()
        .all(|r| r.commitment != waiting[0].commitment),
        "a payment's reply is not sent as a relationship step's"
    );

    // Sender side: final on delivery, its own debit admitted.
    p.a.enter();
    let (a_pos, _) = client_db::economic_lineage::get_admitted_coordinate()
        .unwrap()
        .expect("sender admitted");
    assert_eq!(a_pos, 2, "faucet claim (1) + debit (2)");
}

/// THE correction-3 control: hostile sender coordinates are refused BEFORE
/// any durable recipient state. A fabricated debit index (the validated
/// position exists; the named mutation is not the operation's debit) is
/// TERMINAL; a nonexistent position (no register winner) is an outage shape
/// and merely holds. Neither leaves a pending admission, a journal row, or
/// an admitted coordinate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn fabricated_sender_coordinates_are_refused_before_any_durable_state() {
    use crate::sdk::economic_admission_flow::{
        prevalidate_incoming_transfer_admission, IncomingTransfer, PrevalidationRefusal,
    };
    use crate::storage::client_db::recipient_staging::LocatorHint;
    use prost::Message;

    let p = Pair::boot(100, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    // A REAL settled generation first: A's debit is registered and walkable.
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    // The halves exactly as B's poll reads them — the signed transfer, its
    // locator hints and A's receipt, what production prevalidation consumes.
    let one = crate::test_support::arrivals::the_one_transfer(&p.b, &p.fleet).await;
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    let wire = dsm::types::proto::OnlineTransferRequest::decode(one.transfer_bytes.as_slice())
        .expect("the delivered transfer request");
    let incoming = |hint: LocatorHint| IncomingTransfer {
        canonical_operation_bytes: &wire.canonical_operation_bytes,
        signature: &wire.signature,
        hint,
        evidence_bytes: &one.evidence_bytes,
    };

    let durable_state_is_clean = |p: &Pair| {
        p.b.enter();
        assert!(
            p.b.router()
                .core_sdk
                .device_head()
                .unwrap()
                .pending_economic_admission()
                .is_none(),
            "no pending admission may exist"
        );
    };

    p.b.enter();
    let sender_ak = p.a.ak_pk.clone();

    // Fabricated debit index: TERMINAL, nothing durable. (The real transfer
    // already applied, so the admitted coordinate stays at 1 throughout.)
    let refusal = prevalidate_incoming_transfer_admission(
        &p.b.router().core_sdk,
        &p.a.genesis,
        &p.a.device_id,
        &sender_ak,
        &incoming(LocatorHint {
            economic_position: wire.sender_economic_position,
            debit_mutation_index: 7,
        }),
        &rel,
    )
    .await
    .map(|_| ())
    .expect_err("a fabricated debit index must refuse");
    assert!(
        matches!(&refusal, PrevalidationRefusal::Terminal(m) if m.contains("debit")),
        "terminal refusal naming the debit, got: {refusal}"
    );
    durable_state_is_clean(&p);

    // Nonexistent position: an outage shape — HELD, never terminal, nothing
    // durable, no permanent fence.
    p.b.enter();
    let refusal = prevalidate_incoming_transfer_admission(
        &p.b.router().core_sdk,
        &p.a.genesis,
        &p.a.device_id,
        &sender_ak,
        &incoming(LocatorHint {
            economic_position: wire.sender_economic_position + 40,
            debit_mutation_index: wire.sender_debit_mutation_index,
        }),
        &rel,
    )
    .await
    .map(|_| ())
    .expect_err("a nonexistent position cannot prevalidate");
    assert!(
        matches!(refusal, PrevalidationRefusal::Incomplete(_)),
        "absence of a register winner is indistinguishable from an outage — held, got: {refusal}"
    );
    durable_state_is_clean(&p);
}

/// The consumed-source layer: the SAME sender debit cannot fund a second
/// recipient credit. B's credited transfer — the exact signed operation B
/// staged, its sender coordinates, and the acceptance bundle B froze for it —
/// is built again at the write-set builder over B's REAL post-admission tree,
/// past the transport and nonce defenses, so the refusal proves THIS layer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn the_same_sender_debit_cannot_fund_a_second_credit() {
    use prost::Message;
    let p = Pair::boot(100, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let one = crate::test_support::arrivals::the_one_transfer(&p.b, &p.fleet).await;
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    assert_eq!(p.b.era_balance(), 10, "credited once");

    p.b.enter();
    let transfer = dsm::types::proto::OnlineTransferRequest::decode(one.transfer_bytes.as_slice())
        .expect("the delivered transfer request");
    let op = dsm::types::operations::Operation::decode_and_bind_signed(
        &transfer.canonical_operation_bytes,
        &transfer.signature,
        &p.a.ak_pk,
    )
    .expect("the staged operation is A's signed transfer");
    let bundle =
        client_db::frozen_publication_artifact::find_current_payload_with_prefix_and_purpose(
            &format!(
                "immutable::{}::",
                String::from_utf8_lossy(
                    dsm::common::domain_tags::TAG_DSM_PEER_TRANSFER_ACCEPTANCE.source_bytes()
                )
            ),
            "peer-transfer-acceptance",
        )
        .expect("frozen artifacts")
        .expect("B froze the acceptance bundle of the credit");
    let head = p.b.router().core_sdk.device_head().expect("B head");
    let econ_op_id = dsm::economic::admission::dsm_economic_operation_id(
        &p.b.genesis,
        &p.b.device_id,
        &head
            .chain_tip(&rel)
            .expect("B's relationship with A has a tip"),
    );
    let validated = {
        let admitted = client_db::economic_lineage::get_admitted()
            .expect("read admitted")
            .expect("B's credit is admitted");
        dsm::economic::lineage::ValidatedEconomicRoot::rehydrate_from_admitted_store(admitted)
            .expect("an ordinary admitted position")
    };
    let (mut tree, pre_state) =
        crate::sdk::economic_admission_flow::producer_tree_and_pre_state(&validated)
            .expect("B's producer tree");

    let err = dsm::economic::write_set::build_write_set(
        &op,
        &p.b.genesis,
        &p.b.device_id,
        &econ_op_id,
        &pre_state.as_write_set_pre_state(),
        &mut tree,
        &dsm::economic::write_set::CreditSourceFacts::PeerDebit {
            peer_genesis: p.a.genesis,
            peer_devid: p.a.device_id,
            peer_economic_position: transfer.sender_economic_position,
            peer_debit_mutation_index: transfer.sender_debit_mutation_index,
            acceptance_evidence_addr: dsm::economic::peer_acceptance::acceptance_evidence_addr(
                &bundle,
            ),
        },
    )
    .expect_err("the consumed-source leaf is already present — a second credit must refuse");
    assert_eq!(
        err,
        dsm::economic::write_set::WriteSetError::SourceAlreadyConsumed,
        "the refusal is the consumed source"
    );
}

/// An outage during prevalidation HOLDS the transfer with zero durable state
/// (no pending admission, no journal, staging not accepted), and the SAME row
/// completes when the fleet returns — an outage is never an attack and never a
/// wedge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_outage_holds_the_transfer_cleanly_and_it_recovers() {
    let mut p = Pair::boot(100, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);

    // Quorum gone: prevalidation cannot establish the Stored closure.
    let down = crate::economic_fixtures::members_to_break_quorum();
    p.nodes.take_down(&down).await;
    let held_sync = p.b.sync().await;
    assert_incomplete(&held_sync);
    assert_eq!(p.b.era_balance(), 0, "nothing credited under the outage");
    p.b.enter();
    assert!(
        p.b.router()
            .core_sdk
            .device_head()
            .unwrap()
            .pending_economic_admission()
            .is_none(),
        "no pending admission during the hold"
    );
    assert_eq!(
        {
            let binding = client_db::get_connection().unwrap();
            let conn = binding.lock().unwrap_or_else(|e| e.into_inner());
            conn.query_row(
                "SELECT COUNT(*) FROM acceptance_fold_journal WHERE relationship_key = ?1",
                rusqlite::params![rel.as_slice()],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
        },
        0,
        "no journal row during the hold"
    );

    // Fleet back: the SAME row proceeds through the full admission.
    p.nodes.bring_up(&down).await;
    let recovered = p.b.sync().await;
    assert!(recovered.success, "{:?}", recovered.errors);
    assert_eq!(p.b.era_balance(), 10, "applied once after recovery");
    p.b.enter();
    assert_eq!(
        client_db::economic_lineage::get_admitted_coordinate()
            .unwrap()
            .unwrap()
            .0,
        1,
        "the credit admitted"
    );
}

/// The verdict of the job that proved `device`'s carry at `position`, from the
/// device's own prover store.
#[cfg(feature = "econ-proof")]
fn carry_verdict(device: &TestDevice, position: u64) -> Option<String> {
    device.enter();
    let files = crate::sdk::econ_proof::store::Files::of_this_device().expect("the device's store");
    crate::sdk::econ_proof::store::at(&files, |s| s.job_verdict(position)).expect("the store reads")
}

/// REPEATED PAYMENTS, EACH THROUGH ITS CARRY (DSM Amendment A47). A pays B
/// three times. Each payment is accepted only through A's carry of it, and
/// B's credit carry extends that carry: A's carries at 2, 3 and 4 each rest on
/// the one before (its faucet claim's at 1 under the first), and B's at 1, 2
/// and 3 likewise. Every one of them is proven by the device's own prover,
/// and passes. Each payment's times are printed, from A's Send: to A's carry
/// published, to B's credit (the harness's tap-to-done), and to B's own carry
/// kept.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn repeated_payments_are_each_accepted_through_their_carry() {
    let p = Pair::boot(100, 0).await;
    let mut credited = 0;
    for (n, amount) in [(1u64, 10u64), (2, 7), (3, 5)] {
        let tap = std::time::Instant::now();
        let sent = p.a.send(&p.b, amount).await;
        assert!(sent.success, "payment {n}: {:?}", sent.error_message);
        let payer_carried = tap.elapsed().as_millis();
        let b_sync = p.b.sync_unsettled().await;
        assert!(b_sync.success, "payment {n}: {:?}", b_sync.errors);
        let done = tap.elapsed().as_millis();
        credited += amount;
        assert_eq!(p.b.era_balance(), credited, "payment {n} credited once");
        crate::test_support::two_device::carries_settled().await;
        eprintln!(
            "[tap-to-done] payment {n}: A's carry published {payer_carried} ms, \
             B credited {done} ms, B's carry kept {} ms",
            tap.elapsed().as_millis()
        );
        // A takes in B's acceptance and B the release, so the relationship
        // is ready for the next payment.
        let finalized = p.a.sync().await;
        assert!(finalized.success, "payment {n}: {:?}", finalized.errors);
        let released = p.b.sync().await;
        assert!(released.success, "payment {n}: {:?}", released.errors);
    }
    for position in 1..=4 {
        assert_eq!(
            carry_verdict(&p.a, position).as_deref(),
            Some("PASS"),
            "A's carry at {position}"
        );
    }
    for position in 1..=3 {
        assert_eq!(
            carry_verdict(&p.b, position).as_deref(),
            Some("PASS"),
            "B's carry at {position}"
        );
    }
}

/// `payee`'s credit of `one` built again at the write-set builder over the
/// payee's real tree after the credit: the refusal a second credit of the same
/// debit meets.
#[cfg(feature = "econ-proof")]
fn second_credit_of(
    payee: &TestDevice,
    payer: &TestDevice,
    one: &crate::test_support::arrivals::OneTransfer,
) -> dsm::economic::write_set::WriteSetError {
    use prost::Message;
    payee.enter();
    let rel = payee.rel_key_with(payer);
    let transfer = dsm::types::proto::OnlineTransferRequest::decode(one.transfer_bytes.as_slice())
        .expect("the delivered transfer request");
    let op = dsm::types::operations::Operation::decode_and_bind_signed(
        &transfer.canonical_operation_bytes,
        &transfer.signature,
        &payer.ak_pk,
    )
    .expect("the staged operation is the payer's signed transfer");
    let bundle =
        client_db::frozen_publication_artifact::find_current_payload_with_prefix_and_purpose(
            &format!(
                "immutable::{}::",
                String::from_utf8_lossy(
                    dsm::common::domain_tags::TAG_DSM_PEER_TRANSFER_ACCEPTANCE.source_bytes()
                )
            ),
            "peer-transfer-acceptance",
        )
        .expect("frozen artifacts")
        .expect("the payee froze the acceptance bundle of the credit");
    let head = payee
        .router()
        .core_sdk
        .device_head()
        .expect("the payee's head");
    let econ_op_id = dsm::economic::admission::dsm_economic_operation_id(
        &payee.genesis,
        &payee.device_id,
        &head.chain_tip(&rel).expect("the relationship has a tip"),
    );
    let validated = {
        let admitted = client_db::economic_lineage::get_admitted()
            .expect("read admitted")
            .expect("the credit is admitted");
        dsm::economic::lineage::ValidatedEconomicRoot::rehydrate_from_admitted_store(admitted)
            .expect("an ordinary admitted position")
    };
    let (mut tree, pre_state) =
        crate::sdk::economic_admission_flow::producer_tree_and_pre_state(&validated)
            .expect("the payee's producer tree");
    dsm::economic::write_set::build_write_set(
        &op,
        &payee.genesis,
        &payee.device_id,
        &econ_op_id,
        &pre_state.as_write_set_pre_state(),
        &mut tree,
        &dsm::economic::write_set::CreditSourceFacts::PeerDebit {
            peer_genesis: payer.genesis,
            peer_devid: payer.device_id,
            peer_economic_position: transfer.sender_economic_position,
            peer_debit_mutation_index: transfer.sender_debit_mutation_index,
            acceptance_evidence_addr: dsm::economic::peer_acceptance::acceptance_evidence_addr(
                &bundle,
            ),
        },
    )
    .expect_err("a second credit of the same debit")
}

/// `payee`'s prevalidation of `one` with its signature altered by one bit:
/// the payer's step is accepted through its carry, and the signed operation
/// then does not bind.
#[cfg(feature = "econ-proof")]
async fn prevalidated_with_a_mismatched_signature(
    payee: &TestDevice,
    payer: &TestDevice,
    one: &crate::test_support::arrivals::OneTransfer,
) -> crate::sdk::economic_admission_flow::PrevalidationRefusal {
    use crate::sdk::economic_admission_flow::{
        prevalidate_incoming_transfer_admission, IncomingTransfer,
    };
    use crate::storage::client_db::recipient_staging::LocatorHint;
    use prost::Message;
    let wire = dsm::types::proto::OnlineTransferRequest::decode(one.transfer_bytes.as_slice())
        .expect("the delivered transfer request");
    let mut signature = wire.signature.clone();
    let last = signature.len() - 1;
    signature[last] ^= 1;
    let rel = payee.rel_key_with(payer);
    payee.enter();
    prevalidate_incoming_transfer_admission(
        &payee.router().core_sdk,
        &payer.genesis,
        &payer.device_id,
        &payer.ak_pk,
        &IncomingTransfer {
            canonical_operation_bytes: &wire.canonical_operation_bytes,
            signature: &signature,
            hint: LocatorHint {
                economic_position: wire.sender_economic_position,
                debit_mutation_index: wire.sender_debit_mutation_index,
            },
            evidence_bytes: &one.evidence_bytes,
        },
        &rel,
    )
    .await
    .map(|_| ())
    .expect_err("a mismatched signature is refused")
}

/// PAYMENTS BOTH WAYS, EACH THROUGH ITS CARRIES (DSM Amendment A47; the
/// credit proof approved 2026-12-11). A pays B and B pays A, three rounds.
/// Each payee accepts the payer's debit through the payer's carry of it; each
/// payer checks its payee's release through the payee's credit carry, bound to
/// the credit and to the payer's own debit, and keeps the payee's head from it,
/// so the next payment either way is held to that head. In the first round,
/// both ways: a transfer whose signature is altered by one bit is refused
/// terminally after the payer's carry is accepted, and once the payment is
/// credited a second credit of the same debit is refused at the consumed
/// source. Every carry of both registers is proven and passes.
/// MUTATION CONTROL: a sender checking its payee's release without the payee's
/// credit carry (Core's `bind_to_credit`), or binding only debit carries,
/// leaves the first release unverified, and the second payment is never sent:
/// red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn payments_both_ways_are_each_accepted_through_their_carries() {
    use crate::sdk::economic_admission_flow::PrevalidationRefusal;
    let p = Pair::boot(100, 0).await;
    let (mut a_balance, mut b_balance) = (p.a.era_balance(), p.b.era_balance());
    for (round, (a_pays, b_pays)) in [(10u64, 4u64), (7, 3), (5, 2)].into_iter().enumerate() {
        let round = round + 1;
        for (payer, payee, amount) in [(&p.a, &p.b, a_pays), (&p.b, &p.a, b_pays)] {
            let sent = payer.send(payee, amount).await;
            assert!(
                sent.success,
                "round {round}: {} pays: {:?}",
                payer.slot, sent.error_message
            );
            let one = if round == 1 {
                let one = crate::test_support::arrivals::the_one_transfer(payee, &p.fleet).await;
                let refusal = prevalidated_with_a_mismatched_signature(payee, payer, &one).await;
                assert!(
                    matches!(&refusal, PrevalidationRefusal::Terminal(m) if m.contains("does not bind")),
                    "round {round}: a mismatched signature is refused for good, got: {refusal}"
                );
                Some(one)
            } else {
                None
            };
            let credited = payee.sync().await;
            assert!(credited.success, "round {round}: {:?}", credited.errors);
            // The payer checks the release through the payee's credit carry,
            // and keeps the payee's head from it.
            let finalized = payer.sync().await;
            assert!(finalized.success, "round {round}: {:?}", finalized.errors);
            let released = payee.sync().await;
            assert!(released.success, "round {round}: {:?}", released.errors);
            if let Some(one) = one {
                assert_eq!(
                    second_credit_of(payee, payer, &one),
                    dsm::economic::write_set::WriteSetError::SourceAlreadyConsumed,
                    "round {round}: a duplicate credit is refused at the consumed source"
                );
            }
        }
        a_balance = a_balance - a_pays + b_pays;
        b_balance = b_balance + a_pays - b_pays;
        assert_eq!(p.a.era_balance(), a_balance, "round {round}: A's balance");
        assert_eq!(p.b.era_balance(), b_balance, "round {round}: B's balance");
    }
    // A: its faucet claim, then debit and credit three times; B: credit and
    // debit three times.
    for position in 1..=7 {
        assert_eq!(
            carry_verdict(&p.a, position).as_deref(),
            Some("PASS"),
            "A's carry at {position}"
        );
    }
    for position in 1..=6 {
        assert_eq!(
            carry_verdict(&p.b, position).as_deref(),
            Some("PASS"),
            "B's carry at {position}"
        );
    }
}

/// A CARRY NO MEMBER TOOK IS PUBLISHED AGAIN UNTIL IT IS TAKEN. A pays B, and
/// the publishes of A's carry and of its debit's objects fail, as an
/// unreachable fleet's would: A keeps the carry and owes both records; its
/// prover publishes them again under the SDK's retry schedule, and once they
/// are taken B accepts the payment through the carry. Delivery only: nothing
/// is accepted before the carry is under A's locator.
/// MUTATION CONTROL: without the retry (`job::Retry`), A's carry is never
/// published, B takes nothing, and the harness waits on the owed records: red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_carry_publish_that_fails_is_published_again_until_taken() {
    let p = Pair::boot(100, 0).await;
    crate::sdk::econ_proof::job::fail_publishes(2);
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    assert_eq!(
        crate::sdk::econ_proof::job::owed_anywhere(),
        0,
        "every owed record was taken"
    );
    p.a.enter();
    let paid_at = client_db::economic_lineage::get_admitted_coordinate()
        .expect("read")
        .expect("A's debit is admitted")
        .0;
    let files = crate::sdk::econ_proof::store::Files::of_this_device().expect("A's store");
    let (_, verdict, reason) = crate::sdk::econ_proof::store::at(&files, |s| s.last_row(paid_at))
        .expect("the store reads")
        .expect("a row for A's debit");
    assert_eq!(verdict, "PASS", "the carry was kept: {reason}");
    assert!(
        reason.contains("publishing again until taken"),
        "the first publishes failed: {reason}"
    );
    let synced = p.b.sync().await;
    assert!(synced.success, "{:?}", synced.errors);
    assert_eq!(
        p.b.era_balance(),
        10,
        "B accepted the payment once A's carry was taken"
    );
}

/// The credit vector the step proof's credit arm is pinned to
/// (`research/leanvm`): A pays B through the production route, then a
/// verifier that keeps no state of either validates B's credit at its
/// position 1 with Core's own step check, at the recording fetch boundary.
/// Every immutable object that check read lands in the vector, exact bytes by
/// exact address, beside each position's claim as its device froze it: A's
/// faucet claim (1) and debit (2), B's credit (1). The cells themselves are
/// derived from the claims the way `economic_root_cell_vector.rs` derives
/// them, so they are not recorded here.
///
/// Fields (each its name's length, the name, four big-endian length bytes,
/// the bytes): `network`; `a_genesis`, `a_device`, `b_genesis`, `b_device`;
/// `a_claim_1`, `a_claim_2`, `b_claim_1` and their roots `a_root_1`,
/// `a_root_2`, `b_root_1`; `objects`, the count; and per object `i`,
/// `obj{i}_ns` (the namespace tag), `obj{i}_addr`, `obj{i}_bytes`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_credit_vector_is_what_cores_check_of_the_credit_reads() {
    let p = Pair::boot(100, 0).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    assert_eq!(p.b.era_balance(), 10, "credited once");

    let claim_at = |d: &TestDevice, q: u64| {
        d.enter();
        let (_, envelope) = client_db::economic_lineage::get_frozen_root_claim(q)
            .unwrap()
            .expect("the device froze its claim at the position");
        let root = match client_db::economic_lineage::get_admitted_at(q)
            .unwrap()
            .expect("the position is admitted")
        {
            dsm::economic::lineage::AdmittedEconomicPosition::SingleRoot {
                economic_root, ..
            } => economic_root,
            other => panic!("a transfer's position is single-root: {other:?}"),
        };
        (envelope, root)
    };
    let (a1, a_root_1) = claim_at(&p.a, 1);
    let (a2, a_root_2) = claim_at(&p.a, 2);
    let (b1, b_root_1) = claim_at(&p.b, 1);

    // A keeps no state of B: its check walks B from the activation root, and
    // B's credit walks its source, A's debit at 2, the same way.
    p.a.enter();
    let (b_genesis, b_device) = (p.b.genesis, p.b.device_id);
    let handle = tokio::runtime::Handle::current();
    let (validated, recorded) = tokio::task::spawn_blocking(move || {
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("canonical set");
        let live = crate::sdk::economic_registers::LiveRegisterResolver {
            set: &set,
            runtime: handle,
            expected_network_id: crate::economic_fixtures::NETWORK.to_vec(),
            checkpoint: crate::sdk::native_reserve::Checkpoint::Sealed,
        };
        let recorder = crate::sdk::economic_registers::RecordingResolver::new(&live);
        let sofi =
            crate::sdk::sofi_reads::VerifierContext::new(&set, None, None).expect("SoFi reads");
        let validated = recorder
            .validated_peer_step(&b_genesis, &b_device, 1, &sofi.peer_position_resolver())
            .expect("Core's check accepts B's credit");
        (validated, recorder.recorded.into_inner())
    })
    .await
    .expect("join");
    let witness = validated.witness();
    assert_eq!(
        witness.mutations.len(),
        2,
        "the consumed source and the balance"
    );
    assert_eq!(witness.credit_sources.len(), 1, "one source");
    assert_eq!(
        &witness.post_economic_root, &b_root_1,
        "the root B admitted"
    );

    // The EK steps the acceptance bundle names as each side's predecessor,
    // and every step before them back to the relationship's first (its prior
    // absent). The verifier above is a party and held them, so the check read
    // none; a proof that carries no relationship record needs them all, each
    // once, forward from the AK.
    let mut recorded = recorded;
    {
        use prost::Message;
        let bundle_tag = dsm::common::domain_tags::TAG_DSM_PEER_TRANSFER_ACCEPTANCE;
        let bundle = recorded
            .iter()
            .find(|(ns, _, _)| ns.source_bytes() == bundle_tag.source_bytes())
            .map(|(_, _, bytes)| bytes.clone())
            .expect("the check read the acceptance bundle");
        let bundle = dsm::types::proto::PeerTransferAcceptanceEvidenceV1::decode(bundle.as_slice())
            .expect("the bundle decodes");
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("canonical set");
        for prior in [bundle.a_prior_step_addr, bundle.b_prior_step_addr] {
            let mut cursor: Option<[u8; 32]> = prior.map(|p| {
                p.as_slice()
                    .try_into()
                    .expect("a prior step address is 32 bytes")
            });
            while let Some(addr) = cursor {
                let bytes = crate::sdk::storage_io::fetch_immutable(
                    &set,
                    dsm::common::domain_tags::TAG_DSM_EK_CERT_STEP,
                    &addr,
                )
                .await
                .expect("the EK step fetch")
                .expect("a member holds the EK step");
                assert_eq!(
                    dsm::economic::peer_acceptance::ek_cert_step_addr(&bytes),
                    addr,
                    "the step's bytes hash to its address"
                );
                let step = dsm::types::proto::EkCertStepV1::decode(bytes.as_slice())
                    .expect("the EK step decodes");
                cursor = step.prior_step_addr.as_ref().map(|p| {
                    p.as_slice()
                        .try_into()
                        .expect("a prior step address is 32 bytes")
                });
                recorded.push((dsm::common::domain_tags::TAG_DSM_EK_CERT_STEP, addr, bytes));
            }
        }
    }

    let mut out = Vec::new();
    let mut put = |name: &str, bytes: &[u8]| {
        out.push(u8::try_from(name.len()).expect("a short name"));
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(
            &u32::try_from(bytes.len())
                .expect("a field under 4 GiB")
                .to_be_bytes(),
        );
        out.extend_from_slice(bytes);
    };
    put("network", crate::economic_fixtures::NETWORK);
    put("a_genesis", &p.a.genesis);
    put("a_device", &p.a.device_id);
    put("b_genesis", &b_genesis);
    put("b_device", &b_device);
    put("a_claim_1", &a1);
    put("a_claim_2", &a2);
    put("b_claim_1", &b1);
    put("a_root_1", &a_root_1);
    put("a_root_2", &a_root_2);
    put("b_root_1", &b_root_1);
    put("objects", &(recorded.len() as u64).to_be_bytes());
    for (i, (ns, addr, bytes)) in recorded.iter().enumerate() {
        put(&format!("obj{i}_ns"), ns.source_bytes());
        put(&format!("obj{i}_addr"), addr);
        put(&format!("obj{i}_bytes"), bytes);
    }
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/tmp");
    std::fs::create_dir_all(dir).expect("the vector's directory");
    let path = format!("{dir}/economic_credit.bin");
    std::fs::write(&path, &out).expect("the vector written");
    eprintln!(
        "credit vector: {} objects, {} bytes at {path}",
        recorded.len(),
        out.len()
    );
}

/// Repeated payments both ways, as the production route makes them: A pays B
/// 10, B pays A 4, A pays B 3, B pays A 2, the receiver and then the payer
/// syncing after each (the payer finalizes on the receiver's release). Each credit is checked by Core's own check of the credit, by
/// the other party (which holds no state of the payee's register), and the
/// objects it read are recorded; the ESTABLISH steps the first credit's
/// bundle stands on are added once. Written to
/// `target/tmp/economic_credit_repeated.bin` as the credit vector is
/// (`a_credit_vector_is_what_cores_check_of_the_credit_reads`), with every
/// claim and root: `a_claim_{1..5}`, `a_root_{1..5}`, `b_claim_{1..4}`,
/// `b_root_{1..4}`, the objects each once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_repeated_payments_vector_is_what_cores_checks_of_the_credits_read() {
    let p = Pair::boot(100, 0).await;
    let pay = |from: &'static str, amount: u64| (from, amount);
    let rounds = [pay("a", 10), pay("b", 4), pay("a", 3), pay("b", 2)];
    let a_start = p.a.era_balance();
    for (from, amount) in rounds {
        let (payer, payee) = if from == "a" {
            (&p.a, &p.b)
        } else {
            (&p.b, &p.a)
        };
        let sent = payer.send(payee, amount).await;
        assert!(
            sent.success,
            "{from} pays {amount}: {:?}",
            sent.error_message
        );
        let synced = payee.sync().await;
        assert!(synced.success, "{:?}", synced.errors);
        // The payer finalizes on the payee's release, so the payee may pay back.
        let finalized = payer.sync().await;
        assert!(finalized.success, "{:?}", finalized.errors);
    }
    assert_eq!(
        p.a.era_balance(),
        a_start - 10 + 4 - 3 + 2,
        "A's balance after the four payments"
    );
    assert_eq!(
        p.b.era_balance(),
        10 - 4 + 3 - 2,
        "B's balance after the four payments"
    );

    let claim_at = |d: &TestDevice, q: u64| {
        d.enter();
        let (_, envelope) = client_db::economic_lineage::get_frozen_root_claim(q)
            .unwrap()
            .expect("the device froze its claim at the position");
        let root = match client_db::economic_lineage::get_admitted_at(q)
            .unwrap()
            .expect("the position is admitted")
        {
            dsm::economic::lineage::AdmittedEconomicPosition::SingleRoot {
                economic_root, ..
            } => economic_root,
            other => panic!("a transfer's position is single-root: {other:?}"),
        };
        (envelope, root)
    };
    p.a.enter();
    let (a_last, _) = client_db::economic_lineage::get_admitted_coordinate()
        .unwrap()
        .expect("A admitted");
    assert_eq!(a_last, 5, "A: faucet claim, debit, credit, debit, credit");
    p.b.enter();
    let (b_last, _) = client_db::economic_lineage::get_admitted_coordinate()
        .unwrap()
        .expect("B admitted");
    assert_eq!(b_last, 4, "B: credit, debit, credit, debit");
    let a_claims: Vec<_> = (1..=5).map(|q| claim_at(&p.a, q)).collect();
    let b_claims: Vec<_> = (1..=4).map(|q| claim_at(&p.b, q)).collect();

    // Each credit, checked by the payer side's device as Core checks it.
    let mut recorded: Vec<(
        dsm::crypto::domain::TaggedHashDomain<'static>,
        [u8; 32],
        Vec<u8>,
    )> = Vec::new();
    let mut first_read = Vec::new();
    let credits = [
        (&p.a, &p.b, 1u64),
        (&p.b, &p.a, 3),
        (&p.a, &p.b, 3),
        (&p.b, &p.a, 5),
    ];
    for (verifier, payee, q) in credits {
        verifier.enter();
        let (genesis, device) = (payee.genesis, payee.device_id);
        let handle = tokio::runtime::Handle::current();
        let (validated, read) = tokio::task::spawn_blocking(move || {
            let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
                .expect("canonical set");
            let live = crate::sdk::economic_registers::LiveRegisterResolver {
                set: &set,
                runtime: handle,
                expected_network_id: crate::economic_fixtures::NETWORK.to_vec(),
                checkpoint: crate::sdk::native_reserve::Checkpoint::Sealed,
            };
            let recorder = crate::sdk::economic_registers::RecordingResolver::new(&live);
            let sofi =
                crate::sdk::sofi_reads::VerifierContext::new(&set, None, None).expect("SoFi reads");
            let validated = recorder
                .validated_peer_step(&genesis, &device, q, &sofi.peer_position_resolver())
                .expect("Core's check accepts the credit");
            (validated, recorder.recorded.into_inner())
        })
        .await
        .expect("join");
        let witness = validated.witness();
        assert_eq!(
            witness.mutations.len(),
            2,
            "the consumed source and the balance"
        );
        assert_eq!(witness.credit_sources.len(), 1, "one source");
        if first_read.is_empty() {
            first_read = read.clone();
        }
        recorded.extend(read);
    }

    // The ESTABLISH steps the first credit's bundle names as each side's
    // predecessor (each its relationship's first, its prior absent). Later
    // bundles name the steps the payment before them appended.
    {
        use prost::Message;
        let bundle_tag = dsm::common::domain_tags::TAG_DSM_PEER_TRANSFER_ACCEPTANCE;
        let bundles: Vec<dsm::types::proto::PeerTransferAcceptanceEvidenceV1> = first_read
            .iter()
            .filter(|(ns, _, _)| ns.source_bytes() == bundle_tag.source_bytes())
            .map(|(_, _, bytes)| {
                dsm::types::proto::PeerTransferAcceptanceEvidenceV1::decode(bytes.as_slice())
                    .expect("the bundle decodes")
            })
            .collect();
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("canonical set");
        let mut establish = Vec::new();
        for bundle in &bundles {
            for prior in [&bundle.a_prior_step_addr, &bundle.b_prior_step_addr] {
                let Some(prior) = prior else { continue };
                let addr: [u8; 32] = prior
                    .as_slice()
                    .try_into()
                    .expect("a prior step address is 32 bytes");
                let bytes = crate::sdk::storage_io::fetch_immutable(
                    &set,
                    dsm::common::domain_tags::TAG_DSM_EK_CERT_STEP,
                    &addr,
                )
                .await
                .expect("the EK step fetch")
                .expect("a member holds the EK step");
                let step = dsm::types::proto::EkCertStepV1::decode(bytes.as_slice())
                    .expect("the EK step decodes");
                assert!(
                    step.prior_step_addr.is_none(),
                    "the first credit's predecessors are ESTABLISH steps"
                );
                establish.push((dsm::common::domain_tags::TAG_DSM_EK_CERT_STEP, addr, bytes));
            }
        }
        assert_eq!(
            {
                let mut a: Vec<_> = establish.iter().map(|(_, addr, _)| *addr).collect();
                a.sort();
                a.dedup();
                a.len()
            },
            2,
            "the two ESTABLISH steps, one a side"
        );
        recorded.extend(establish);
    }
    // A's faucet claim at 1, which the chain's first carry proves: its manifest, the three objects the manifest
    // names and the reserve release funding it, fetched by the addresses Core's own decoders read.
    {
        use dsm::common::domain_tags as t;
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("canonical set");
        let fetch = |ns: dsm::crypto::domain::TaggedHashDomain<'static>, addr: [u8; 32]| {
            let set = set.clone();
            async move {
                let held = crate::sdk::storage_io::fetch_immutable(&set, ns, &addr)
                    .await
                    .expect("the faucet object fetch");
                let Some(bytes) = held else {
                    panic!(
                        "no member holds the faucet object under {:?}",
                        String::from_utf8_lossy(ns.source_bytes())
                    );
                };
                (ns, addr, bytes)
            }
        };
        let claim =
            match dsm::economic::claim_envelope::decode_registered_economic_claim(&a_claims[0].0)
                .expect("A's first claim decodes")
            {
                dsm::economic::claim_envelope::RegisteredEconomicClaim::SingleRoot(c) => c,
                other => panic!("A's faucet claim is single-root: {other:?}"),
            };
        let manifest = fetch(
            t::TAG_DSM_ECONOMIC_ADMISSION_MANIFEST,
            claim.body().admission_manifest_addr,
        )
        .await;
        let m = dsm::economic::decode::decode_admission_manifest(&manifest.2)
            .expect("the manifest decodes");
        let successor = match m.substrate {
            dsm::economic::claim::AdmissionSubstrate::DsmSuccessor { evidence_addr } => {
                evidence_addr
            }
            other => panic!("A's faucet claim rests on a DSM successor: {other:?}"),
        };
        assert_eq!(
            m.provenance_evidence_addrs().len(),
            1,
            "the faucet claim is funded by one reserve release"
        );
        let release = m.provenance_evidence_addrs()[0];
        recorded.push(manifest);
        recorded.push(
            fetch(
                t::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
                m.transition_witness_addr,
            )
            .await,
        );
        recorded.push(
            fetch(
                t::TAG_DSM_ECONOMIC_AUTHORITY_EVIDENCE,
                m.authority_evidence_addr,
            )
            .await,
        );
        recorded.push(fetch(t::TAG_DSM_ECONOMIC_SUCCESSOR_EVIDENCE, successor).await);
        // The release is named by its full address (`release_evidence_addr`), the address the faucet flow stored
        // its exact bytes at, not by an inner identity.
        let served = crate::sdk::storage_node_sdk::SetClient::new(&set)
            .expect("the set's client")
            .fetch_verified(&release)
            .await;
        let Some(release_bytes) = served else {
            panic!("no member holds the reserve release");
        };
        assert_eq!(
            dsm::storage_object::immutable_addr(t::TAG_DSM_NATIVE_RESERVE_RELEASE, &release_bytes),
            release,
            "the release's bytes are at its address"
        );
        recorded.push((t::TAG_DSM_NATIVE_RESERVE_RELEASE, release, release_bytes));
    }
    let mut seen = std::collections::BTreeSet::new();
    recorded.retain(|(ns, addr, _)| seen.insert((ns.source_bytes().to_vec(), *addr)));

    let mut out = Vec::new();
    let mut put = |name: &str, bytes: &[u8]| {
        out.push(u8::try_from(name.len()).expect("a short name"));
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(
            &u32::try_from(bytes.len())
                .expect("a field under 4 GiB")
                .to_be_bytes(),
        );
        out.extend_from_slice(bytes);
    };
    put("network", crate::economic_fixtures::NETWORK);
    put("a_genesis", &p.a.genesis);
    put("a_device", &p.a.device_id);
    put("b_genesis", &p.b.genesis);
    put("b_device", &p.b.device_id);
    for (i, (claim, root)) in a_claims.iter().enumerate() {
        put(&format!("a_claim_{}", i + 1), claim);
        put(&format!("a_root_{}", i + 1), root);
    }
    for (i, (claim, root)) in b_claims.iter().enumerate() {
        put(&format!("b_claim_{}", i + 1), claim);
        put(&format!("b_root_{}", i + 1), root);
    }
    put("objects", &(recorded.len() as u64).to_be_bytes());
    for (i, (ns, addr, bytes)) in recorded.iter().enumerate() {
        put(&format!("obj{i}_ns"), ns.source_bytes());
        put(&format!("obj{i}_addr"), addr);
        put(&format!("obj{i}_bytes"), bytes);
    }
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/tmp");
    std::fs::create_dir_all(dir).expect("the vector's directory");
    let path = format!("{dir}/economic_credit_repeated.bin");
    std::fs::write(&path, &out).expect("the vector written");
    eprintln!(
        "repeated credit vector: {} objects, {} bytes at {path}",
        recorded.len(),
        out.len()
    );
}

/// How many reserve-lineage bundles the storage nodes serve for the generation of `device`'s faucet claim at
/// `position`.
#[cfg(feature = "econ-proof")]
async fn reserve_bundles_of_the_claim(device: &TestDevice, position: u64) -> usize {
    use dsm::economic::credit::CreditSource;
    device.enter();
    let own = crate::sdk::econ_proof::job::own_admitted(position).expect("the admitted claim");
    let generation = match own.witness().credit_sources.as_slice() {
        [CreditSource::NativeReserveRelease(src)] => src.generation,
        other => panic!("position {position} is a faucet claim: {other:?}"),
    };
    let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
        .expect("canonical set");
    crate::sdk::econ_proof::transport::reserve_candidates(&set, &set.id(), generation)
        .await
        .expect("the members answer")
        .bundles
        .len()
}

/// A WALLET CUT OFF WHILE IT PUBLISHES ITS FIRST PROOF CARRIES ON (found on a phone, 2026-12-24: the person left the
/// wallet, Android cut its network, no member took the reserve's bundle, and the position was a FAIL for good). A
/// claims from the faucet and every publish of that claim's job fails: the reserve's bundle first, then A's carry, its
/// witness and its rows. The claim's carry is proven and kept all the same, each record is owed until a member takes
/// it, the reserve's bundle is there for the next claimant, and A pays B from the claim.
/// MUTATION CONTROL: `faucet` stopping where no member took the reserve's bundle records a FAIL at 1: red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_wallet_cut_off_while_it_publishes_its_first_proof_carries_on() {
    use crate::sdk::econ_proof::{job, store};
    let p = Pair::boot(0, 0).await;
    job::fail_publishes(4);
    p.a.fund_admitted(100).await;
    assert_eq!(carry_verdict(&p.a, 1).as_deref(), Some("PASS"));
    let files = store::Files::of_this_device().expect("A's store");
    let (_, _, reason) = store::at(&files, |s| s.last_row(1))
        .expect("the store reads")
        .expect("a row for the claim");
    assert!(
        reason.contains("the reserve at position") && reason.contains("the carry at position 1"),
        "both were owed: {reason}"
    );
    assert_eq!(
        store::at(&files, |s| s.owed()).expect("the store reads"),
        Vec::new(),
        "every record was taken"
    );
    assert_eq!(
        reserve_bundles_of_the_claim(&p.a, 1).await,
        1,
        "the next claimant finds the reserve's bundle"
    );

    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let synced = p.b.sync().await;
    assert!(synced.success, "{:?}", synced.errors);
    assert_eq!(p.b.era_balance(), 10, "B accepted A's first payment");
}

/// The job of `position` in the store of `files` ended, whatever its records still wait for.
#[cfg(feature = "econ-proof")]
async fn job_ended(files: &crate::sdk::econ_proof::store::Files, position: u64) {
    let files = files.clone();
    tokio::task::spawn_blocking(move || {
        crate::sdk::econ_proof::job::wait_unqueued(&files, position)
    })
    .await
    .expect("the job ends");
}

/// STORAGE NOBODY COULD REACH IS NO VERDICT ON A POSITION. A's claim is admitted with no carry made, and the job
/// proving it runs while every member is down: it is let go, with nothing recorded against the position. At the next
/// sync with the members back the job is made again and passes. The wallet then ends owing its records, as one the
/// system stops in the background: the next one publishes them at its first sync, and A pays B from the claim.
/// MUTATION CONTROL: an unread reserve cell as a FAIL (`final_successor`) leaves the position failed for good: red.
/// Without `job::publish_owed` the owed records stay owed after the restart: red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn storage_nobody_could_reach_is_no_verdict_on_a_position() {
    use crate::sdk::econ_proof::{job, resume_head, store};
    let mut p = Pair::boot(0, 0).await;
    p.a.makes_no_carries();
    p.a.fund_admitted(100).await;
    assert_eq!(carry_verdict(&p.a, 1), None, "no job ran for the claim");

    // The job runs in a new process with every member down.
    job::abandon_all();
    job::read_no_more_than(1);
    crate::sdk::final_reads::forget_everything();
    let every: Vec<String> = p.nodes.nodes.iter().map(|n| n.member_id.clone()).collect();
    p.nodes.take_down(&every).await;
    p.a.enter();
    resume_head(&p.a.router().core_sdk);
    let files = store::Files::of_this_device().expect("A's store");
    assert!(job::is_queued(&files, 1), "the head's job is made");
    job_ended(&files, 1).await;
    assert_eq!(
        carry_verdict(&p.a, 1),
        None,
        "an outage says nothing of the position"
    );

    // The members are back, and take nothing the job publishes yet.
    p.nodes.bring_up(&every).await;
    p.a.enter();
    job::fail_publishes(1_000);
    resume_head(&p.a.router().core_sdk);
    job_ended(&files, 1).await;
    assert_eq!(carry_verdict(&p.a, 1).as_deref(), Some("PASS"));
    assert_ne!(
        store::at(&files, |s| s.owed()).expect("the store reads"),
        Vec::new(),
        "its records are owed"
    );

    // The process ends owing them; the next one publishes them.
    job::abandon_all();
    let synced = p.a.sync().await;
    assert!(synced.success, "{:?}", synced.errors);
    p.a.enter();
    assert_eq!(
        store::at(&files, |s| s.owed()).expect("the store reads"),
        Vec::new(),
        "every record was taken after the restart"
    );
    assert_eq!(reserve_bundles_of_the_claim(&p.a, 1).await, 1);
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let synced = p.b.sync().await;
    assert!(synced.success, "{:?}", synced.errors);
    assert_eq!(p.b.era_balance(), 10, "B accepted A's first payment");
}
