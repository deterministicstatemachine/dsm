// SPDX-License-Identifier: Apache-2.0

//! The generalized admission seam under ordinary operations: an admitted burn
//! and an admitted token creation through their routes, the multi-step
//! foreign walk, the admission serialization (correction B), and the
//! held-outbox rule (correction A).
//!
//! Every device is created as wallet creation creates it, on the network's
//! pinned set of storage nodes; every fault is a node that stops serving.

use prost::Message;
use serial_test::serial;

use crate::bridge::{AppInvoke, AppResult, AppRouter};
use crate::economic_fixtures::{self, foreign_walk, NETWORK};
use crate::handlers::app_router_impl::AppRouterImpl;
use crate::sdk::economic_admission_flow::{resume_pending_admission, verified_frozen_successor};
use crate::storage::client_db;
use crate::test_support::one_device::Device;
use crate::test_support::two_device::{assert_incomplete, Pair};

fn era() -> [u8; 32] {
    dsm::core::token::token_state_manager::era_policy_commit()
}

async fn invoke<M: Message>(router: &AppRouterImpl, method: &str, body: &M) -> AppResult {
    router
        .invoke(AppInvoke {
            method: method.into(),
            args: crate::generated::ArgPack {
                codec: crate::generated::Codec::Proto as i32,
                body: body.encode_to_vec(),
                ..Default::default()
            }
            .encode_to_vec(),
        })
        .await
}

/// A burn of `amount` base units of `token_id` (a token id, a ticker, or
/// ERA), entered as the wallet shows it: in token units at its decimals.
fn burn_request(token_id: &str, amount: u64) -> dsm::types::proto::TokenBurnRequest {
    let decimals = match client_db::token_registry::get_token(token_id).expect("registry read") {
        Some(row) => row.decimals,
        None => crate::handlers::wallet_routes::token_decimals(token_id).expect("its decimals"),
    };
    dsm::types::proto::TokenBurnRequest {
        token_id: token_id.into(),
        amount_entered: crate::handlers::wallet_routes::format_base_units_for_display(
            amount, decimals,
        ),
        message: format!("burn {amount} {token_id}"),
    }
}

pub(super) fn create_request(
    ticker: &str,
    decimals: u32,
    genesis_supply: u128,
) -> crate::generated::TokenCreateRequest {
    crate::generated::TokenCreateRequest {
        ticker: ticker.into(),
        alias: format!("{ticker} Token"),
        decimals,
        genesis_supply_entered: genesis_supply.to_string(),
        burn_enabled: true,
        transferable: true,
        threshold: 1,
        description: String::new(),
        icon_url: String::new(),
        allowlist_device_ids: Vec::new(),
    }
}

/// A token whose policy refuses every transfer.
pub(super) fn non_transferable_request(ticker: &str) -> crate::generated::TokenCreateRequest {
    let mut request = create_request(ticker, 2, 1_000);
    request.transferable = false;
    request
}

/// A token whose policy refuses every burn.
pub(super) fn non_burnable_request(ticker: &str) -> crate::generated::TokenCreateRequest {
    let mut request = create_request(ticker, 2, 1_000);
    request.burn_enabled = false;
    request
}

fn payload(result: &AppResult) -> crate::generated::envelope::Payload {
    assert!(result.success, "{:?}", result.error_message);
    crate::generated::Envelope::decode(&result.data[1..])
        .expect("envelope")
        .payload
        .expect("payload")
}

fn admitted_position() -> u64 {
    economic_fixtures::admitted_position().expect("the device is activated")
}

/// Every envelope the fleet holds in its spools, over every node.
async fn fleet_spool_count(p: &Pair) -> usize {
    let mut count = 0;
    for node in &p.nodes.nodes {
        count += node.spool().await.len();
    }
    count
}

/// A payment staged and not admitted (DSM Amendment A45; owner, 2026-12-07:
/// "Before admission: The balance remains 10000. A durable payment intent and
/// deterministic send gate exist, but no outbox row, proposal or authorized
/// transfer exists."): A's balance is `undebited`, its admission is pending
/// over the staged candidate, the one payment intent has no message id bound,
/// B's relationship gate is armed under it, and no outbox row, proposal or
/// spooled transfer exists.
async fn assert_staged_not_admitted(
    p: &Pair,
    rel: &[u8; 32],
    undebited: u64,
    spooled_before: usize,
    why: &str,
) {
    assert_eq!(
        p.a.era_balance(),
        undebited,
        "{why}: nothing is debited before admission"
    );
    p.a.enter();
    let head = p.a.router().core_sdk.device_head().expect("head");
    assert!(
        head.pending_economic_admission().is_some(),
        "{why}: the admission is pending"
    );
    let staged = client_db::staged_advance::get(&head.devid())
        .expect("read the staged payment")
        .expect("the payment is staged");
    assert_eq!(
        head.chain_tip(rel),
        Some(staged.candidate.embedded_parent),
        "{why}: the relationship stands on the candidate's parent"
    );
    assert_eq!(
        admitted_position(),
        staged.economic_position - 1,
        "{why}: nothing admitted at the staged position"
    );
    assert_eq!(
        payment_intents(),
        vec![(
            staged
                .transfer()
                .expect("a staged payment's intent")
                .payment_intent_id
                .clone(),
            None
        )],
        "{why}: one durable payment intent, no message id bound"
    );
    let gate = client_db::get_pending_online_outbox(&p.b.device_id)
        .expect("read the send gate")
        .expect("the relationship's send gate is armed");
    assert_eq!(
        (
            gate.parent_tip.as_slice(),
            gate.next_tip.as_slice(),
            gate.message_id.as_str()
        ),
        (
            staged
                .transfer()
                .expect("a staged payment's send")
                .send
                .projection_parent
                .as_slice(),
            staged
                .transfer()
                .expect("a staged payment's send")
                .send
                .projection_target
                .as_slice(),
            staged
                .transfer()
                .expect("a staged payment's intent")
                .payment_intent_id
                .as_str()
        ),
        "{why}: the gate is armed under the payment intent"
    );
    // The lock is let go before anything else takes it.
    let rows: i64 = {
        let binding = client_db::get_connection().expect("device db");
        let conn = binding.lock().expect("the device db lock");
        conn.query_row(
            "SELECT (SELECT COUNT(*) FROM sender_outbox)
                  + (SELECT COUNT(*) FROM sender_online_proposal)",
            [],
            |r| r.get(0),
        )
        .expect("count the send's rows")
    };
    assert_eq!(rows, 0, "{why}: no outbox row or proposal exists");
    assert_eq!(
        fleet_spool_count(p).await,
        spooled_before,
        "{why}: no transfer is spooled"
    );
}

/// A payment admitted (DSM Amendment A45): the debit, the receipt's message id
/// bound to the payment intent and the deliverable outbox row, written in the
/// one admit transaction, are all there, and nothing is pending or staged.
fn assert_admitted(p: &Pair, rel: &[u8; 32], debited: u64, position: u64, why: &str) {
    assert_eq!(
        p.a.era_balance(),
        debited,
        "{why}: debited once, at admission"
    );
    p.a.enter();
    let head = p.a.router().core_sdk.device_head().expect("head");
    assert!(
        head.pending_economic_admission().is_none(),
        "{why}: the admission is finished"
    );
    assert!(
        client_db::staged_advance::get(&head.devid())
            .expect("read the staged payment")
            .is_none(),
        "{why}: nothing is staged"
    );
    assert_eq!(
        admitted_position(),
        position,
        "{why}: admitted at position {position}"
    );
    assert_ne!(
        outbox_status(rel),
        client_db::OUTBOX_ECONOMIC_ADMISSION_PENDING,
        "{why}: the outbox row is written deliverable"
    );
    let intents = payment_intents();
    assert_eq!(
        intents.last().and_then(|(_, m)| m.as_deref()),
        Some(outbox_submission_id(rel).as_str()),
        "{why}: the receipt's message id is bound to the payment intent"
    );
}

fn outbox_submission_id(rel: &[u8; 32]) -> String {
    let binding = client_db::get_connection().expect("device db");
    let conn = binding.lock().expect("the device db lock");
    conn.query_row(
        "SELECT submission_id FROM sender_outbox WHERE relationship_key = ?1",
        rusqlite::params![rel.as_slice()],
        |r| r.get(0),
    )
    .expect("the outbox row")
}

/// Every payment intent on the entered device: (intent id, bound message id).
fn payment_intents() -> Vec<(String, Option<String>)> {
    let binding = client_db::get_connection().expect("device db");
    let conn = binding.lock().expect("the device db lock");
    let mut stmt = conn
        .prepare("SELECT intent_id, message_id FROM payment_intents ORDER BY sequence")
        .expect("prepare");
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query the payment intents");
    rows.collect::<Result<Vec<_>, _>>()
        .expect("read the payment intents")
}

fn outbox_status(rel: &[u8; 32]) -> String {
    let binding = client_db::get_connection().expect("device db");
    let conn = binding.lock().unwrap_or_else(|e| e.into_inner());
    conn.query_row(
        "SELECT status FROM sender_outbox WHERE relationship_key = ?1",
        rusqlite::params![rel.as_slice()],
        |r| r.get(0),
    )
    .expect("the outbox row")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_admitted_burn_advances_the_lineage_and_is_foreign_walkable() {
    // Faucet position 1 (+100.00 ERA), then an ADMITTED burn of 40 base units
    // at position 2.
    // Then the decisive check: a FOREIGN walk of positions 1..2, crossing a
    // reserve release AND a pure debit in one lineage.
    let d = Device::funded(0xC1).await;
    let burned = invoke(&d.router, "token.burn", &burn_request("ERA", 40)).await;
    match payload(&burned) {
        crate::generated::envelope::Payload::TokenBurnResponse(r) => {
            assert_eq!(r.new_balance, economic_fixtures::whole_era(100) - 40)
        }
        other => panic!("expected TokenBurnResponse, got {other:?}"),
    }
    assert_eq!(d.era_balance(), economic_fixtures::whole_era(100) - 40);
    let head = d.core().device_head().expect("head");
    assert!(head.pending_economic_admission().is_none(), "unfenced");
    let (position, admitted_root) = client_db::economic_lineage::get_admitted_coordinate()
        .expect("read admitted")
        .expect("admitted");
    assert_eq!(position, 2);

    let peer = foreign_walk(head.genesis_digest(), head.devid(), 2).await;
    assert_eq!(peer.validated_root().economic_position(), 2);
    assert_eq!(peer.validated_root().economic_root(), admitted_root);
    assert!(matches!(
        peer.verified_operation(),
        Some(dsm::types::operations::Operation::Burn { .. })
    ));
}

/// Correction B: the seam CAS-checks the admitted predecessor UNDER the lock.
/// An admission staged at position 2, overtaken by another admission that
/// took position 2 first, must refuse — never overwrite.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_stale_admission_snapshot_is_refused_not_committed() {
    let d = Device::funded(0xC2).await;
    let (op, deltas) = d
        .router
        .burn_operation(&burn_request("ERA", 1))
        .expect("the burn this device signs");
    let staged = crate::sdk::economic_admission_flow::stage_admission(
        d.core(),
        &op,
        dsm::economic::write_set::CreditSourceFacts::None,
        Vec::new(),
        None,
    )
    .await
    .expect("stage at position 2");
    assert_eq!(staged.prepared.economic_position, 2);

    // Another admission takes position 2 first.
    let overtaking = invoke(&d.router, "token.burn", &burn_request("ERA", 10)).await;
    assert!(overtaking.success, "{:?}", overtaking.error_message);
    assert_eq!(admitted_position(), 2);
    let head_before = d.core().device_head().expect("head").root();

    let err = d
        .core()
        .admitted_advance(
            op,
            &deltas,
            staged.prepared,
            |_| {
                Err(dsm::types::error::DsmError::invalid_operation(
                    "the witness of a refused admission must never be built",
                ))
            },
            &staged.set.id(),
            None,
        )
        .expect_err("a stale predecessor must refuse");
    assert!(
        err.to_string()
            .contains("does not extend the admitted coordinate"),
        "got: {err}"
    );
    assert_eq!(admitted_position(), 2, "nothing admitted");
    assert_eq!(
        d.core().device_head().expect("head").root(),
        head_before,
        "nothing advanced"
    );
    assert_eq!(
        d.era_balance(),
        economic_fixtures::whole_era(100) - 10,
        "only the overtaking burn debited"
    );
}

/// A refused advance leaves NOTHING: no head movement, no fence, no admitted
/// movement, no frozen artifact. A burn beyond the balance is refused by the
/// conservation guard inside the advance, before anything durable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_refused_advance_leaves_no_trace() {
    let d = Device::funded(0xC3).await;
    let head_root_before = d.core().device_head().expect("head").root();
    let unpublished_before =
        client_db::frozen_publication_artifact::list_unpublished_artifacts(u32::MAX)
            .expect("frozen artifacts")
            .len();

    let refused = invoke(
        &d.router,
        "token.burn",
        &burn_request("ERA", economic_fixtures::whole_era(100) + 1),
    )
    .await;
    assert!(
        !refused.success,
        "a burn beyond the balance must be refused"
    );

    let head = d.core().device_head().expect("head");
    assert_eq!(head.root(), head_root_before, "no advance survived");
    assert!(
        head.pending_economic_admission().is_none(),
        "no fence survived"
    );
    assert_eq!(admitted_position(), 1, "no admitted movement");
    assert_eq!(d.era_balance(), economic_fixtures::whole_era(100));
    assert_eq!(
        client_db::frozen_publication_artifact::list_unpublished_artifacts(u32::MAX)
            .expect("frozen artifacts")
            .len(),
        unpublished_before,
        "no artifact was frozen"
    );
}

/// Faucet claim, burn, token creation, burn of the created token — four
/// admissions, three kinds of witness content, one strictly monotonic
/// lineage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn sequential_admissions_stay_monotonic_across_operation_kinds() {
    let d = Device::funded(0xC4).await;
    let fee = dsm::core::token::TOKEN_CREATION_FEE_ERA;

    let burned = invoke(&d.router, "token.burn", &burn_request("ERA", 10)).await;
    assert!(burned.success, "{:?}", burned.error_message);
    assert_eq!(admitted_position(), 2);

    let created = invoke(&d.router, "token.create", &create_request("SEQ", 0, 500)).await;
    assert!(created.success, "{:?}", created.error_message);
    assert_eq!(admitted_position(), 3);

    let seq = client_db::token_registry::get_token_by_ticker("SEQ")
        .expect("registry read")
        .expect("SEQ registered");
    let burned = invoke(&d.router, "token.burn", &burn_request(&seq.token_id, 20)).await;
    assert!(burned.success, "{:?}", burned.error_message);
    assert_eq!(admitted_position(), 4);

    let head = d.core().device_head().expect("head");
    assert_eq!(
        head.balance(&era()),
        economic_fixtures::whole_era(100) - 10 - fee
    );
    assert_eq!(head.balance(&seq.policy_commit), 480);
}

/// A transfer names its token exactly. A request naming none is not an ERA
/// transfer, and a ticker is not case-folded into one it does not spell: both
/// are refused, and nothing moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_transfer_naming_no_token_or_a_misspelled_one_is_refused_and_nothing_moves() {
    let p = Pair::boot(100, 0).await;
    let request = |token_id: &str| crate::generated::OnlineTransferSmartRequest {
        recipient_device_id: p.b.device_id.to_vec(),
        amount: "10".to_string(),
        token_id: token_id.to_string(),
        memo: String::new(),
    };

    let unnamed = p.a.invoke("wallet.sendSmart", &request("")).await;
    assert!(!unnamed.success, "an omitted token is not ERA");
    let msg = unnamed.error_message.unwrap_or_default();
    assert!(msg.contains("names no token"), "got: {msg}");
    assert_eq!(p.a.era_balance(), economic_fixtures::whole_era(100));

    let folded = p.a.invoke("wallet.sendSmart", &request("era")).await;
    assert!(!folded.success, "`era` does not name ERA");
    assert_eq!(p.a.era_balance(), economic_fixtures::whole_era(100));
    assert_eq!(p.b.era_balance(), 0);
}

/// Every wire change owes its inverse immediately. The request a real send
/// delivers survives decode → encode byte for byte, and its signature still
/// verifies over its operation bytes under the key B holds for A. Its locator
/// hints, which the sender writes, survive the round trip with values
/// distinctive enough that a dropped field cannot alias a default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn online_transfer_request_locators_round_trip_on_the_wire() {
    let p = Pair::boot(100, 0).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let one = crate::test_support::arrivals::the_one_transfer(&p.b, &p.fleet).await;
    let delivered = crate::generated::OnlineTransferRequest::decode(one.transfer_bytes.as_slice())
        .expect("the delivered request decodes");
    assert_eq!(
        delivered.encode_to_vec(),
        one.transfer_bytes,
        "the delivered request re-encodes byte-identically"
    );
    p.b.enter();
    let ak = super::storage_routes::resolve_trusted_sender_ak(&one.header_sender)
        .expect("B holds A's key");
    dsm::types::operations::Operation::decode_and_bind_signed(
        &delivered.canonical_operation_bytes,
        &delivered.signature,
        &ak,
    )
    .expect("the decoded transfer verifies under A's key");

    let req = crate::generated::OnlineTransferRequest {
        sender_economic_position: 0x0102_0304_0506_0708,
        sender_debit_mutation_index: 0x0A0B_0C0D,
        ..delivered
    };
    let bytes = req.encode_to_vec();
    let back = crate::generated::OnlineTransferRequest::decode(bytes.as_slice())
        .expect("decode must succeed");
    assert_eq!(back, req, "every field must survive the round trip");
    assert_eq!(back.sender_economic_position, 0x0102_0304_0506_0708);
    assert_eq!(back.sender_debit_mutation_index, 0x0A0B_0C0D);
    assert_eq!(
        back.encode_to_vec(),
        bytes,
        "re-encode must be byte-identical"
    );
}

/// A burn is entered as the wallet shows the token, in token units: "2.50"
/// of a two-decimal token debits 250 base units. An amount finer than the
/// token counts is refused before anything moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_burn_is_entered_in_token_units_and_debits_its_base_units() {
    let d = Device::funded(0xC8).await;
    let created = invoke(&d.router, "token.create", &create_request("UNIT", 2, 1_000)).await;
    assert!(created.success, "{:?}", created.error_message);
    let row = client_db::token_registry::get_token_by_ticker("UNIT")
        .expect("registry read")
        .expect("UNIT registered");
    let held = || {
        d.core()
            .device_head()
            .expect("head")
            .balance(&row.policy_commit)
    };
    assert_eq!(held(), 1_000 * 100, "1,000 at two decimals");
    let entered = |text: &str| dsm::types::proto::TokenBurnRequest {
        token_id: "UNIT".into(),
        amount_entered: text.into(),
        message: String::new(),
    };

    let finer = invoke(&d.router, "token.burn", &entered("1.234")).await;
    assert!(!finer.success, "a burn finer than the token counts");
    let reason = finer.error_message.expect("a reason");
    assert!(reason.contains("exceeds 2 fractional digits"), "{reason}");
    assert_eq!(held(), 1_000 * 100, "a refused burn moves nothing");

    let burned = invoke(&d.router, "token.burn", &entered("2.50")).await;
    assert!(burned.success, "{:?}", burned.error_message);
    assert_eq!(held(), 1_000 * 100 - 250, "2.50 is 250 base units");
}

/// SoFi §54: the burn flag governs burns, and nothing else does. A token
/// created with burns disabled refuses `token.burn` as an operation its
/// policy does not permit, and nothing moves; the same route on a
/// burn-enabled created token is admitted
/// (`sequential_admissions_stay_monotonic_across_operation_kinds`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_burn_disabled_token_refuses_its_burn() {
    let d = Device::funded(0xC6).await;
    let created = invoke(&d.router, "token.create", &non_burnable_request("NOBN")).await;
    match payload(&created) {
        crate::generated::envelope::Payload::TokenCreateResponse(_) => {}
        other => panic!("expected TokenCreateResponse, got {other:?}"),
    }
    let row = client_db::token_registry::get_token_by_ticker("NOBN")
        .expect("registry read")
        .expect("registry row committed with the advance");
    // 1_000 units at two decimals: the whole supply, in base units.
    let supply = 1_000 * 100;
    let head = d.core().device_head().expect("head");
    assert_eq!(
        head.balance(&row.policy_commit),
        supply,
        "the whole supply, released"
    );
    let position = admitted_position();

    let burned = invoke(&d.router, "token.burn", &burn_request("NOBN", 25)).await;
    assert!(
        !burned.success,
        "a burn-disabled token must refuse its burn: {:?}",
        burned.error_message
    );
    let why = burned.error_message.clone().unwrap_or_default();
    assert!(
        why.contains("Operation not permitted"),
        "refused by the policy's operation restriction, not for another reason: {why}"
    );
    let head = d.core().device_head().expect("head");
    assert_eq!(head.balance(&row.policy_commit), supply, "nothing moved");
    assert_eq!(admitted_position(), position, "no position was admitted");
    assert!(
        head.pending_economic_admission().is_none(),
        "nothing left pending"
    );
}

/// SoFi §49, MR-SOFI-0312: a creation issues the whole supply to its creator,
/// and Core releases issuance only to a recipient the allowlist admits. A
/// creation whose allowlist leaves the creating device out is refused before
/// anything is signed or written; the same creation naming the device among
/// its recipients is created.
///
/// MUTATION CONTROL: dropping the `admits_issuance_to` refusal from
/// `token.create` turns this red: the advance commits and its admission is
/// refused by Core after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_creation_whose_allowlist_leaves_its_creator_out_is_refused_before_it_is_written() {
    let d = Device::funded(0xC7).await;
    let position = admitted_position();
    let mut request = create_request("LEFT", 2, 1_000);
    request.allowlist_device_ids = vec![vec![0x77; 32]];
    let refused = invoke(&d.router, "token.create", &request).await;
    assert!(
        !refused.success,
        "a creation its allowlist leaves out must be refused"
    );
    let Some(why) = refused.error_message.clone() else {
        panic!("a refusal says why");
    };
    assert!(
        why.contains("allowlist must name this device"),
        "refused by the allowlist, not for another reason: {why}"
    );
    assert!(
        client_db::token_registry::get_token_by_ticker("LEFT")
            .expect("registry read")
            .is_none(),
        "no registry row"
    );
    assert_eq!(admitted_position(), position, "no position was admitted");
    let head = d.core().device_head().expect("head");
    assert!(
        head.pending_economic_admission().is_none(),
        "nothing left pending"
    );

    request.allowlist_device_ids = vec![vec![0x77; 32], head.devid().to_vec()];
    let created = invoke(&d.router, "token.create", &request).await;
    match payload(&created) {
        crate::generated::envelope::Payload::TokenCreateResponse(_) => {}
        other => panic!("expected TokenCreateResponse, got {other:?}"),
    }
    let row = client_db::token_registry::get_token_by_ticker("LEFT")
        .expect("registry read")
        .expect("registry row committed with the advance");
    assert_eq!(
        d.core()
            .device_head()
            .expect("head")
            .balance(&row.policy_commit),
        1_000 * 100,
        "the creator the allowlist names receives the whole supply"
    );
}

/// Pre-audit item 6 (§6.63): a send pays the contact the user chose, never
/// whichever contact its alias finds. A holds two contacts named "B": B,
/// added first, and C, added under the same alias. The user pays each in
/// turn, 10 ERA to C and then 20 ERA to B, and the wallet sends the request
/// the frontend builds for each choice ([`chosen_contact_request`]). Each is
/// paid what was sent to it. Resolving by alias, in whatever order, sends
/// both payments to the same contact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_send_pays_the_contact_chosen_not_the_first_of_its_alias() {
    let p = Pair::boot(100, 0).await;
    let mut c = crate::test_support::two_device::TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    c.add_contact(&p.a).await;
    let same_alias =
        p.a.invoke(
            "contacts.addManual",
            &crate::generated::ContactManualAddRequest {
                alias: p.b.slot.to_string(),
                device_id: c.device_id.to_vec(),
                genesis_hash: c.genesis.to_vec(),
                signing_public_key: c.ak_pk.clone(),
                profile: None,
            },
        )
        .await;
    assert!(
        same_alias.success,
        "A adds C under B's alias: {:?}",
        same_alias.error_message
    );
    // Both have added each other: the relationship's establishment completes
    // (Amendment A33) before A pays C.
    c.add_and_establish(&p.a).await;

    for (chosen, amount) in [(&c, "10"), (&p.b, "20")] {
        let sent =
            p.a.invoke(
                "wallet.sendSmart",
                &chosen_contact_request(&p.a, chosen, amount),
            )
            .await;
        assert!(
            sent.success,
            "the send to {}: {:?}",
            chosen.slot, sent.error_message
        );
        // The Send route answers once the debit is committed: what it
        // delivers beside the answer ends before the next device is entered.
        crate::test_support::two_device::background_deliveries_settled().await;
    }
    c.sync().await;
    p.b.sync().await;
    assert_eq!(
        c.era_balance(),
        economic_fixtures::whole_era(10),
        "C is paid what was sent to C"
    );
    assert_eq!(
        p.b.era_balance(),
        economic_fixtures::whole_era(20),
        "B is paid what was sent to B"
    );
}

/// The request the frontend builds when the user chooses `contact` in the
/// send screen (`SendTab.tsx` → `dsm/transactions.ts`): ERA, the amount as
/// typed, and the recipient by the chosen contact's device id, the key the
/// send screen selects it by.
fn chosen_contact_request(
    sender: &crate::test_support::two_device::TestDevice,
    contact: &crate::test_support::two_device::TestDevice,
    amount: &str,
) -> crate::generated::OnlineTransferSmartRequest {
    sender.enter();
    let chosen = client_db::get_contact_by_device_id(&contact.device_id)
        .expect("A's contacts")
        .expect("the chosen contact");
    crate::generated::OnlineTransferSmartRequest {
        recipient_device_id: chosen.device_id,
        amount: amount.to_string(),
        token_id: "ERA".to_string(),
        memo: String::new(),
    }
}

/// MR-DSM-0074, Amendment A3: a device sends only over relationships it
/// has pre-added. A device A never added as a contact cannot be sent to:
/// `wallet.sendSmart` refuses it, nothing is debited, no position is
/// admitted and nothing is left pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_send_to_a_device_that_is_not_a_contact_moves_nothing() {
    let p = Pair::boot(100, 0).await;
    let stranger = crate::test_support::two_device::TestDevice::create("C", 0x0C);
    p.a.enter();
    assert!(
        client_db::get_contact_by_device_id(&stranger.device_id)
            .expect("A's contacts")
            .is_none(),
        "C is not A's contact"
    );
    let position = admitted_position();

    let sent = p.a.send(&stranger, 10).await;
    assert!(
        !sent.success,
        "a device that is not a contact cannot be sent to: {:?}",
        sent.error_message
    );
    let Some(why) = sent.error_message.clone() else {
        panic!("a refused send names its reason")
    };
    assert!(
        why.contains("must be an added contact"),
        "refused because C is not a contact, not for another reason: {why}"
    );
    p.a.enter();
    assert_eq!(
        p.a.era_balance(),
        economic_fixtures::whole_era(100),
        "nothing was debited"
    );
    assert_eq!(admitted_position(), position, "no position was admitted");
    let head = p.a.router().core_sdk.device_head().expect("head");
    assert!(
        head.pending_economic_admission().is_none(),
        "nothing left pending"
    );
}

/// SoFi §49: `transferable` governs every transfer. A token created
/// non-transferable refuses `wallet.send` as an operation its policy does not
/// permit, and nothing moves; a transferable created token moves through the
/// same handler (`token_adoption_tests::an_adopted_token_resolves_on_the_receiving_device`).
/// The receiving device refuses it too, whatever its sender checked: B's
/// canonical apply of a transfer A signed, with B's pinned head for A as its
/// parent, runs the token's committed policy before any acceptance is built
/// (G7: the policy is honoured on every transfer, at both ends).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_non_transferable_token_refuses_its_transfer() {
    let p = Pair::boot(100, 0).await;
    let created = invoke(
        p.a.router(),
        "token.create",
        &non_transferable_request("NOTX"),
    )
    .await;
    match payload(&created) {
        crate::generated::envelope::Payload::TokenCreateResponse(_) => {}
        other => panic!("expected TokenCreateResponse, got {other:?}"),
    }
    p.a.enter();
    let row = client_db::token_registry::get_token_by_ticker("NOTX")
        .expect("registry read")
        .expect("registry row committed with the advance");
    let supply = 1_000 * 100;
    let head = p.a.router().core_sdk.device_head().expect("head");
    assert_eq!(
        head.balance(&row.policy_commit),
        supply,
        "the whole supply, released"
    );
    let position = admitted_position();

    // B has added NOTX: A's wallet sends a contact only a token it has added,
    // so what refuses this transfer is the token's own policy.
    p.b.enter();
    let adopted = p
        .b
        .router()
        .invoke(crate::bridge::AppInvoke {
            method: "tokens.addByAnchor".to_string(),
            args: crate::util::text_id::encode_base32_crockford(&row.policy_commit).into_bytes(),
        })
        .await;
    assert!(
        adopted.success,
        "B adopts NOTX: {:?}",
        adopted.error_message
    );

    let sent = p.a.send_token(&p.b, "NOTX", 25).await;
    assert!(
        !sent.success,
        "a non-transferable token must refuse its transfer: {:?}",
        sent.error_message
    );
    let why = sent.error_message.clone().unwrap_or_default();
    assert!(
        why.contains("Operation not permitted"),
        "refused by the policy's operation restriction, not for another reason: {why}"
    );
    p.a.enter();
    let head = p.a.router().core_sdk.device_head().expect("head");
    assert_eq!(head.balance(&row.policy_commit), supply, "nothing moved");
    assert_eq!(admitted_position(), position, "no position was admitted");
    assert!(
        head.pending_economic_admission().is_none(),
        "nothing left pending"
    );

    p.a.enter();
    let b_contact = client_db::get_contact_by_device_id(&p.b.device_id)
        .expect("A's contacts")
        .expect("A holds B as a contact");
    let tip = crate::handlers::app_router_impl::contact_relationship_tip(&b_contact)
        .expect("A's relationship tip with B");
    let terms = dsm::types::operations::TransferTerms::new(
        b"NOTX".to_vec(),
        crate::handlers::app_router_impl::transfer_nonce(&tip, 25, "NOTX", &p.b.device_id),
        dsm::types::operations::TransactionMode::Unilateral,
        String::new(),
    );
    let unsigned = dsm::types::operations::Operation::Transfer {
        to_device_id: p.b.device_id.to_vec(),
        to_genesis: p.b.genesis,
        amount: dsm::types::token_types::Balance::amount(25),
        policy_commit: row.policy_commit,
        token_policy: crate::sdk::economic_registers::carried_token_policy(&row.policy_commit)
            .expect("A holds NOTX's committed policy"),
        terms_commitment: terms.commitment(),
        signature: Vec::new(),
        authority_policy: None,
    };
    let canonical = unsigned.to_bytes();
    let a_key = crate::sdk::signing_authority::current_public_key().expect("A's key");
    let signature = dsm::crypto::sphincs::sphincs_sign(
        &crate::sdk::signing_authority::current_secret_key().expect("A's signing key"),
        &canonical,
    )
    .expect("A signs");
    let signed =
        dsm::types::operations::Operation::decode_and_bind_signed(&canonical, &signature, &a_key)
            .expect("A's signature binds");

    p.b.enter();
    let rel_key =
        dsm::core::bilateral_transaction_manager::compute_smt_key(&p.b.device_id, &p.a.device_id);
    // The sender's head B pinned: the step A's chain reached at the
    // relationship's ESTABLISH (DSM Amendment A33), no longer its first tip.
    let parent = client_db::pinned_counterparty_a_head(&rel_key)
        .expect("B's pinned head for A")
        .expect("B pinned A's head at the establishment");
    let entropy = dsm::crypto::blake3::domain_hash_bytes(
        dsm::common::domain_tags::TAG_DSM_TEST_TIP,
        &canonical,
    );
    let child = crate::sdk::core_sdk::successor_child_tip(
        &rel_key,
        &parent,
        &p.b.device_id,
        &signed.to_bytes(),
        &entropy,
    );
    let refused = p.b.router().core_sdk.apply_incoming_transfer_staged(
        signed,
        &terms,
        &crate::types::identifiers::TransactionId::new("notx-to-b"),
        &crate::util::text_id::encode_base32_crockford(&p.a.device_id),
        &canonical,
        parent,
        child,
        entropy,
        |_, _| {
            Err::<(), _>(dsm::types::error::DsmError::invalid_operation(
                "reached acceptance: the policy did not refuse",
            ))
        },
        |_, _, _| {
            Err(dsm::types::error::DsmError::invalid_operation(
                "reached the accept transaction: the policy did not refuse",
            ))
        },
        None,
    );
    let why = match refused {
        Err(e) => e.to_string(),
        Ok(outcome) => panic!("B applied a non-transferable transfer: {outcome:?}"),
    };
    assert!(
        why.contains("Operation not permitted"),
        "B refuses by the policy's operation restriction: {why}"
    );
    let b_head = p.b.router().core_sdk.device_head().expect("B's head");
    assert_eq!(b_head.balance(&row.policy_commit), 0, "nothing reached B");
}

/// G13, MR-DSM-0029: the receiver reads the payer's register only after every
/// check it can decide from what it holds. A hostile sender does what its
/// wallet refuses to do: it signs a transfer of its non-transferable token to
/// B, advances its own head over it, and signs the step's receipt with its
/// per-step EK. Both halves reach B's boundary and bind. B's sync refuses the
/// pair by the token's committed policy, which B holds, and no member is asked
/// for a cell while it does: nothing of the sender's register is read for a
/// transfer B refuses in hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_transfer_its_policy_refuses_is_refused_before_the_senders_register_is_read() {
    use crate::handlers::recipient_dispatch::{ingest_evidence_half, ingest_transfer_half};
    use crate::storage::client_db::recipient_staging::{self, PairState};
    use crate::test_support::receipts::Party;
    use dsm::types::device_state::{BalanceDelta, BalanceDirection};
    use dsm::types::receipt_types::{compute_receipt_challenge_response_target, StitchedReceiptV2};

    let p = Pair::boot(100, 0).await;
    let created = invoke(
        p.a.router(),
        "token.create",
        &non_transferable_request("NOTX"),
    )
    .await;
    match payload(&created) {
        crate::generated::envelope::Payload::TokenCreateResponse(_) => {}
        other => panic!("expected TokenCreateResponse, got {other:?}"),
    }
    p.a.enter();
    let row = client_db::token_registry::get_token_by_ticker("NOTX")
        .expect("registry read")
        .expect("registry row committed with the advance");
    let sender_position = admitted_position() + 1;
    p.b.enter();
    let adopted = p
        .b
        .router()
        .invoke(crate::bridge::AppInvoke {
            method: "tokens.addByAnchor".to_string(),
            args: crate::util::text_id::encode_base32_crockford(&row.policy_commit).into_bytes(),
        })
        .await;
    assert!(
        adopted.success,
        "B adopts NOTX: {:?}",
        adopted.error_message
    );

    // A's transfer, signed as its send would sign it.
    p.a.enter();
    let b_contact = client_db::get_contact_by_device_id(&p.b.device_id)
        .expect("A's contacts")
        .expect("A holds B as a contact");
    let tip = crate::handlers::app_router_impl::contact_relationship_tip(&b_contact)
        .expect("A's relationship tip with B");
    let terms = dsm::types::operations::TransferTerms::new(
        b"NOTX".to_vec(),
        crate::handlers::app_router_impl::transfer_nonce(&tip, 25, "NOTX", &p.b.device_id),
        dsm::types::operations::TransactionMode::Unilateral,
        String::new(),
    );
    let unsigned = dsm::types::operations::Operation::Transfer {
        to_device_id: p.b.device_id.to_vec(),
        to_genesis: p.b.genesis,
        amount: dsm::types::token_types::Balance::amount(25),
        policy_commit: row.policy_commit,
        token_policy: crate::sdk::economic_registers::carried_token_policy(&row.policy_commit)
            .expect("A holds NOTX's committed policy"),
        terms_commitment: terms.commitment(),
        signature: Vec::new(),
        authority_policy: None,
    };
    let canonical = unsigned.to_bytes();
    let a_key = crate::sdk::signing_authority::current_public_key().expect("A's key");
    let signature = dsm::crypto::sphincs::sphincs_sign(
        &crate::sdk::signing_authority::current_secret_key().expect("A's signing key"),
        &canonical,
    )
    .expect("A signs");
    let signed =
        dsm::types::operations::Operation::decode_and_bind_signed(&canonical, &signature, &a_key)
            .expect("A's signature binds");

    // A's own step over it, and the step's receipt, signed by A's per-step EK
    // as its wallet signs a send's receipt.
    let rel_key =
        dsm::core::bilateral_transaction_manager::compute_smt_key(&p.a.device_id, &p.b.device_id);
    let outcome =
        p.a.router()
            .core_sdk
            .device_head()
            .expect("A's head")
            .advance(
                rel_key,
                p.b.device_id,
                signed.clone(),
                &[BalanceDelta {
                    policy_commit: row.policy_commit,
                    direction: BalanceDirection::Debit,
                    amount: 25,
                }],
                None,
            )
            .expect("A's head advances over its own transfer");
    let mut receipt = StitchedReceiptV2::of_step(
        p.a.genesis,
        p.a.device_id,
        p.b.device_id,
        &outcome,
        None,
        &crate::sdk::app_state::AppState::get_device_tree_commitment()
            .expect("A's Device Tree commitment"),
    )
    .expect("the step's receipt");
    let (a, b) = (Party::from_seed(0x0A), Party::from_seed(0x0B));
    assert_eq!(a.device_id(), p.a.device_id, "the harness's A is seed 0x0A");
    let commitment = receipt.compute_commitment().expect("the commitment");
    let target = compute_receipt_challenge_response_target(&commitment, &commitment);
    let c_pre = dsm::core::bilateral_transaction_manager::compute_precommit(
        &tip,
        &canonical,
        &outcome.transition_entropy(),
    )
    .expect("the step's C_pre");
    // Certified by A's chain head, not its AK: after the ESTABLISH step, no
    // step is the relationship's first (DSM Amendment A33).
    let a_head = p.a.chain_head_sk(&p.b);
    let answer = a.answer_after(&b, &receipt.parent_tip, &c_pre, &target, &a_head);
    receipt.set_ek_pk_a(answer.ek_pk);
    receipt.set_ek_cert_a(answer.ek_cert);
    receipt.add_sig_a(answer.sig);
    let receipt_bytes = receipt.to_full_protobuf().expect("the signed receipt");
    let transfer_bytes = dsm::types::proto::OnlineTransferRequest {
        signature,
        canonical_operation_bytes: canonical,
        sender_economic_position: sender_position,
        sender_debit_mutation_index: 0,
        transfer_terms: terms.to_bytes(),
    }
    .encode_to_vec();

    // Both halves reach B's boundary on B's route for A, and bind.
    p.b.enter();
    let a_contact = client_db::get_contact_by_device_id(&p.a.device_id)
        .expect("B's contacts")
        .expect("B holds A as a contact");
    let route = p.b.inbox_from(
        &p.a,
        &crate::handlers::app_router_impl::contact_relationship_tip(&a_contact)
            .expect("B's relationship tip with A"),
    );
    ingest_transfer_half(
        &transfer_bytes,
        &crate::util::text_id::encode_base32_crockford(&p.a.device_id),
        &route,
        &dsm::crypto::spool_address::submission_id(&commitment),
    )
    .expect("the transfer half is ingested");
    ingest_evidence_half(
        &receipt_bytes,
        &route,
        &crate::util::text_id::encode_base32_crockford(&commitment[..16]),
    )
    .expect("the evidence half is ingested");
    let pairs = recipient_staging::pairs_in_flight().expect("pairs");
    assert!(
        matches!(pairs.as_slice(), [pair] if pair.state == PairState::Bound),
        "the pair binds"
    );

    let tip_at_b = p.b.tip_with(&p.a);
    // A device's prover reads cells of its own: what is asked from here on is
    // the sync's.
    crate::test_support::two_device::carries_settled().await;
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let synced = p.b.sync().await;
    assert_eq!(
        p.cells_read_besides_slots(&[tip_at_b, p.b.tip_with(&p.a)]),
        Vec::<String>::new(),
        "a member was asked for a cell while B refused a transfer it holds the policy for"
    );
    p.b.enter();
    assert!(
        synced
            .errors
            .iter()
            .any(|e| e.contains("Operation not permitted")),
        "B refuses by the policy's operation restriction: {:?}",
        synced.errors
    );
    p.b.enter();
    let b_head = p.b.router().core_sdk.device_head().expect("B's head");
    assert_eq!(b_head.balance(&row.policy_commit), 0, "nothing reached B");
}

/// G13, MR-DSM-0029: the receiver holds the payer's signed parent to the
/// payer's head it pinned before it reads anything of the payer's register.
/// A pays B honestly and B applies it, pinning A's head after that step and
/// the per-step key A signed it with. A then forks its own chain from the
/// head it held before that payment: it advances that copy over a transfer it
/// never sends, and over a second it does send, whose receipt A's wallet signs
/// as it signs any send — its per-step key certified by the key B holds for
/// A. The second step's parent is a head B never applied. Both halves reach
/// B's boundary and bind. B's sync refuses the pair because its signed parent
/// is not the head B pinned, and no member is asked for a cell while it does.
///
/// MUTATION CONTROL: dropping the pinned-head check in `complete_staged_pairs`
/// turns this red: B reads A's register before it refuses the fork.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_transfer_on_a_fork_of_the_senders_chain_is_refused_before_the_senders_register_is_read()
{
    use crate::handlers::recipient_dispatch::{ingest_evidence_half, ingest_transfer_half, Ingested};
    use crate::storage::client_db::recipient_staging::{self, PairState};
    use dsm::types::device_state::{BalanceDelta, BalanceDirection};
    use dsm::types::operations::{Operation, TransactionMode, TransferTerms};
    use dsm::types::receipt_types::StitchedReceiptV2;

    let p = Pair::boot(100, 0).await;
    let era = era();

    // What A holds before its honest payment: the head and its tip with B.
    p.a.enter();
    let stale_head = p.a.router().core_sdk.device_head().expect("A's head");
    let b_contact = client_db::get_contact_by_device_id(&p.b.device_id)
        .expect("A's contacts")
        .expect("A holds B as a contact");
    let stale_tip = crate::handlers::app_router_impl::contact_relationship_tip(&b_contact)
        .expect("A's relationship tip with B");
    let stale_position = admitted_position() + 1;

    // The honest payment, applied by B and finalized by A: B pins A's head
    // and the per-step key A signed it with, and A holds that key's secret as
    // its own chain head.
    let sent = p.a.send_token(&p.b, "ERA", 10).await;
    assert!(sent.success, "A pays B: {:?}", sent.error_message);
    let synced = p.b.sync().await;
    assert!(
        synced.errors.is_empty(),
        "B applies it: {:?}",
        synced.errors
    );
    let finalized = p.a.sync().await;
    assert!(
        finalized.errors.is_empty(),
        "A finalizes it: {:?}",
        finalized.errors
    );
    p.b.enter();
    assert_eq!(
        p.b.router()
            .core_sdk
            .device_head()
            .expect("B's head")
            .balance(&era),
        10,
        "B holds the honest payment"
    );

    // A's transfers to B, signed as its send signs one.
    p.a.enter();
    let a_key = crate::sdk::signing_authority::current_public_key().expect("A's key");
    let a_secret = crate::sdk::signing_authority::current_secret_key().expect("A's signing key");
    let transfer = |amount: u64| {
        let terms = TransferTerms::new(
            b"ERA".to_vec(),
            crate::handlers::app_router_impl::transfer_nonce(
                &stale_tip,
                amount,
                "ERA",
                &p.b.device_id,
            ),
            TransactionMode::Unilateral,
            String::new(),
        );
        let canonical = Operation::Transfer {
            to_device_id: p.b.device_id.to_vec(),
            to_genesis: p.b.genesis,
            amount: dsm::types::token_types::Balance::amount(amount),
            policy_commit: era,
            token_policy: dsm::core::token::era_policy::era_policy_bytes().to_vec(),
            terms_commitment: terms.commitment(),
            signature: Vec::new(),
            authority_policy: None,
        }
        .to_bytes();
        let signature = dsm::crypto::sphincs::sphincs_sign(&a_secret, &canonical).expect("A signs");
        let signed = Operation::decode_and_bind_signed(&canonical, &signature, &a_key)
            .expect("A's signature binds");
        (terms, canonical, signature, signed)
    };
    let debit = |amount: u64| {
        [BalanceDelta {
            policy_commit: era,
            direction: BalanceDirection::Debit,
            amount,
        }]
    };

    // The fork: the stale head over a transfer A never sends, then over the
    // one it does.
    let rel_key =
        dsm::core::bilateral_transaction_manager::compute_smt_key(&p.a.device_id, &p.b.device_id);
    let (.., unsent) = transfer(5);
    let forked = stale_head
        .advance(rel_key, p.b.device_id, unsent, &debit(5), None)
        .expect("the stale head advances over the unsent transfer")
        .new_device_state;
    let (terms, canonical, signature, signed) = transfer(7);
    let outcome = forked
        .advance(rel_key, p.b.device_id, signed, &debit(7), None)
        .expect("the fork advances over the sent transfer");
    let mut receipt = StitchedReceiptV2::of_step(
        p.a.genesis,
        p.a.device_id,
        p.b.device_id,
        &outcome,
        None,
        &crate::sdk::app_state::AppState::get_device_tree_commitment()
            .expect("A's Device Tree commitment"),
    )
    .expect("the step's receipt");
    for head in [
        stale_head.chain_tip(&rel_key),
        p.a.router()
            .core_sdk
            .device_head()
            .expect("A's head")
            .chain_tip(&rel_key),
    ] {
        assert_ne!(
            Some(receipt.parent_tip),
            head,
            "the sent step's parent is a head B never applied"
        );
    }

    // A's wallet signs the receipt as it signs a send's: its per-step key
    // certified by the key of the step B applied.
    let commitment = receipt.compute_commitment().expect("the commitment");
    let c_pre = dsm::core::bilateral_transaction_manager::compute_precommit(
        &receipt.parent_tip,
        &canonical,
        &outcome.transition_entropy(),
    )
    .expect("the step's C_pre");
    let answer = crate::sdk::receipts::sign_receipt_with_per_step_ek(
        &crate::sdk::receipts::PerStepSigningInputs {
            commitment: &commitment,
            h_n: receipt.parent_tip,
            c_pre,
            devid_sender: p.a.device_id,
            relationship_key: rel_key,
            root_ak_keypair: None,
            recipient_kyber_pk: &p.b.kyber_pk,
            session_binding: &commitment,
        },
    )
    .expect("A's wallet signs the fork's receipt");
    assert!(
        !answer.used_root_ak,
        "the key is certified by the step B applied, not the AK"
    );
    receipt.set_ek_pk_a(answer.ek_pk);
    receipt.set_ek_cert_a(answer.ek_cert);
    receipt.add_sig_a(answer.sig);
    let receipt_bytes = receipt.to_full_protobuf().expect("the signed receipt");
    let transfer_bytes = dsm::types::proto::OnlineTransferRequest {
        signature,
        canonical_operation_bytes: canonical,
        sender_economic_position: stale_position,
        sender_debit_mutation_index: 0,
        transfer_terms: terms.to_bytes(),
    }
    .encode_to_vec();

    // Both halves reach B's boundary on B's route for A, and bind.
    p.b.enter();
    let a_contact = client_db::get_contact_by_device_id(&p.a.device_id)
        .expect("B's contacts")
        .expect("B holds A as a contact");
    let route = p.b.inbox_from(
        &p.a,
        &crate::handlers::app_router_impl::contact_relationship_tip(&a_contact)
            .expect("B's relationship tip with A"),
    );
    let half = ingest_transfer_half(
        &transfer_bytes,
        &crate::util::text_id::encode_base32_crockford(&p.a.device_id),
        &route,
        &dsm::crypto::spool_address::submission_id(&commitment),
    )
    .expect("the transfer half is ingested");
    assert_eq!(half.ingested, Ingested::Staged, "the transfer half");
    let half = ingest_evidence_half(
        &receipt_bytes,
        &route,
        &crate::util::text_id::encode_base32_crockford(&commitment[..16]),
    )
    .expect("the evidence half is ingested");
    assert_eq!(half.ingested, Ingested::Staged, "the evidence half");
    let pairs = recipient_staging::pairs_in_flight().expect("pairs");
    assert!(
        matches!(pairs.as_slice(), [pair] if pair.state == PairState::Bound),
        "the pair binds: {pairs:?}"
    );

    let tip_at_b = p.b.tip_with(&p.a);
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let synced = p.b.sync().await;
    assert_eq!(
        p.cells_read_besides_slots(&[tip_at_b, p.b.tip_with(&p.a)]),
        Vec::<String>::new(),
        "a member was asked for a cell while B refused a fork of the head it pinned"
    );
    p.b.enter();
    assert!(
        synced
            .errors
            .iter()
            .any(|e| e.contains("the signed parent is not the sender's head this device pinned")),
        "B refuses by the head it pinned: {:?}",
        synced.errors
    );
    p.b.enter();
    let b_head = p.b.router().core_sdk.device_head().expect("B's head");
    assert_eq!(b_head.balance(&era), 10, "nothing of the fork reached B");
}

/// Token creation through its route, end to end: the fee debit and the
/// genesis-supply release to the creator are ONE admitted position, the
/// anchor is the content hash of the stored policy, an identical resubmission
/// reconciles, and the admitted burn route takes the next position.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn token_routes_admit_create_and_burn_end_to_end() {
    let d = Device::funded(0xC5).await;
    let fee = dsm::core::token::TOKEN_CREATION_FEE_ERA;

    let created = invoke(&d.router, "token.create", &create_request("ADMT", 2, 1_000)).await;
    let resp = match payload(&created) {
        crate::generated::envelope::Payload::TokenCreateResponse(t) => t,
        other => panic!("expected TokenCreateResponse, got {other:?}"),
    };
    assert_eq!(
        d.era_balance(),
        economic_fixtures::whole_era(100) - fee,
        "exactly the fee, burned"
    );
    assert_eq!(
        admitted_position(),
        2,
        "the creation is an admitted position"
    );
    let head = d.core().device_head().expect("head");
    assert!(head.pending_economic_admission().is_none(), "unfenced");
    let row = client_db::token_registry::get_token_by_ticker("ADMT")
        .expect("registry read")
        .expect("registry row committed with the advance");
    assert_eq!(
        row.genesis_supply, 100_000,
        "1,000 at two decimals, in base units"
    );
    assert_eq!(row.creator_device_id, d.identity.device_id);
    assert_eq!(
        head.balance(&row.policy_commit),
        100_000,
        "the whole genesis supply was released to the creator"
    );

    // The anchor is the content hash of the policy Rust packed: re-derive it
    // from the stored policy bytes.
    assert_eq!(resp.policy_anchor.len(), 32, "anchor is 32 bytes");
    let (stored_anchor, stored_policy) = client_db::token_registry::all_policies()
        .expect("policies")
        .into_iter()
        .find(|(a, _)| a.as_slice() == resp.policy_anchor.as_slice())
        .expect("the created token's policy is stored under its anchor");
    assert_eq!(
        dsm::crypto::blake3::domain_hash_bytes(
            dsm::common::domain_tags::TAG_DSM_POLICY,
            &stored_policy,
        ),
        stored_anchor,
        "stored policy must hash to the anchor the route returned"
    );

    // An identical resubmission reconciles: same id, no second fee, no advance.
    let again = invoke(&d.router, "token.create", &create_request("ADMT", 2, 1_000)).await;
    let resp2 = match payload(&again) {
        crate::generated::envelope::Payload::TokenCreateResponse(t) => t,
        other => panic!("expected TokenCreateResponse, got {other:?}"),
    };
    assert_eq!(resp2.token_id, resp.token_id, "one commitment, one token");
    assert_eq!(
        d.era_balance(),
        economic_fixtures::whole_era(100) - fee,
        "no second fee"
    );
    assert_eq!(
        admitted_position(),
        2,
        "a reconciled resubmission admits nothing"
    );

    // The admitted burn ROUTE (position 3).
    let burned = invoke(&d.router, "token.burn", &burn_request("ERA", 25)).await;
    assert!(burned.success, "{:?}", burned.error_message);
    assert_eq!(
        d.era_balance(),
        economic_fixtures::whole_era(100) - fee - 25
    );
    assert_eq!(
        admitted_position(),
        3,
        "the route burn advanced the lineage"
    );
}

/// MR-DSM-0030: every value-moving advance registers its root at the next
/// economic position. A transfer's sender registers the root of the position
/// its debit occupies, and a FOREIGN verifier walking the sender's lineage
/// with no local shortcuts validates that position as the transfer itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_transfer_registers_the_senders_root_at_the_next_position() {
    let p = Pair::boot(100, 0).await;
    p.a.enter();
    let before = admitted_position();
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    assert_eq!(p.a.era_balance(), economic_fixtures::whole_era(100) - 10);

    p.a.enter();
    let (position, admitted_root) = client_db::economic_lineage::get_admitted_coordinate()
        .expect("read admitted")
        .expect("admitted");
    assert_eq!(
        position,
        before + 1,
        "the transfer is the next admitted position"
    );
    let head = p.a.router().core_sdk.device_head().expect("head");
    let peer = foreign_walk(head.genesis_digest(), head.devid(), position).await;
    assert_eq!(peer.validated_root().economic_position(), position);
    assert_eq!(peer.validated_root().economic_root(), admitted_root);
    assert!(
        matches!(
            peer.verified_operation(),
            Some(dsm::types::operations::Operation::Transfer { .. })
        ),
        "the walked operation is the transfer itself"
    );
}

/// The creation's release is walkable by a FOREIGN verifier with no local
/// shortcuts: position 2 validates as the CreateToken itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_token_creation_is_foreign_walkable() {
    let d = Device::funded(0xC6).await;
    let created = invoke(&d.router, "token.create", &create_request("WALK", 0, 250)).await;
    assert!(created.success, "{:?}", created.error_message);
    let (position, admitted_root) = client_db::economic_lineage::get_admitted_coordinate()
        .expect("read admitted")
        .expect("admitted");
    assert_eq!(position, 2);

    let head = d.core().device_head().expect("head");
    let peer = foreign_walk(head.genesis_digest(), head.devid(), 2).await;
    assert_eq!(peer.validated_root().economic_position(), 2);
    assert_eq!(peer.validated_root().economic_root(), admitted_root);
    assert!(
        matches!(
            peer.verified_operation(),
            Some(dsm::types::operations::Operation::CreateToken { .. })
        ),
        "the walked operation is the creation itself"
    );
}

/// A creation whose admission cannot finish (the fleet below quorum) is HELD:
/// the advance, its pending admission and its frozen evidence all exist
/// durably. Resume completes the SAME admission from the frozen bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_failed_finish_holds_the_creation_and_resume_completes_the_same_admission() {
    let mut d = Device::funded(0xC7).await;
    let fee = dsm::core::token::TOKEN_CREATION_FEE_ERA;
    let down = economic_fixtures::members_to_break_quorum();

    d.nodes.take_down(&down).await;
    let held = invoke(&d.router, "token.create", &create_request("HELD", 0, 300)).await;
    assert!(
        !held.success,
        "a creation that cannot be admitted must not report success"
    );
    let pending = d
        .core()
        .device_head()
        .expect("head")
        .pending_economic_admission()
        .cloned()
        .expect("the creation is HELD behind its pending admission");
    assert_eq!(pending.economic_position, 2);
    assert_eq!(admitted_position(), 1, "nothing admitted");
    assert_eq!(
        d.era_balance(),
        economic_fixtures::whole_era(100) - fee,
        "forward-only: the committed fee stands"
    );
    let frozen = client_db::frozen_publication_artifact::list_unpublished_artifacts(u32::MAX)
        .expect("frozen artifacts");
    assert!(
        !frozen.is_empty(),
        "the creation's evidence is frozen for resume"
    );

    d.nodes.bring_up(&down).await;
    let resumed = resume_pending_admission(d.core(), NETWORK, pending.clone())
        .await
        .expect("resume completes the held creation");
    assert_eq!(
        resumed.economic_position, 2,
        "admitted at its signed position"
    );
    assert!(
        d.core()
            .device_head()
            .expect("head")
            .pending_economic_admission()
            .is_none(),
        "unfenced after resume"
    );
    let row = client_db::token_registry::get_token_by_ticker("HELD")
        .expect("registry read")
        .expect("the registry row committed with the advance");
    assert_eq!(
        d.core()
            .device_head()
            .expect("head")
            .balance(&row.policy_commit),
        300,
        "the released supply stands"
    );
    let head = d.core().device_head().expect("head");
    let walked = foreign_walk(head.genesis_digest(), head.devid(), 2).await;
    assert_eq!(
        walked.validated_root().economic_position(),
        2,
        "the resumed admission is the one the fleet holds"
    );
}

/// A finish validates against the evidence its admission froze, verified as a
/// foreign walker verifies it and held to what the admission bound. The bytes
/// are refused when they do not verify, when they verify but are not the bytes
/// the admission names, and when they verify but carry another operation or
/// another successor. Holding an accepted substrate means this ran: nothing
/// else makes one (S-SUBSTRATE).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_finish_validates_only_the_successor_evidence_its_admission_froze() {
    use dsm::economic::admission::AcceptedSubstrateCoords;
    use dsm::economic::successor_evidence::{sign_dsm_successor_evidence, successor_evidence_addr};

    let mut d = Device::funded(0xC8).await;
    let down = economic_fixtures::members_to_break_quorum();
    d.nodes.take_down(&down).await;
    let held = invoke(&d.router, "token.create", &create_request("FROZE", 0, 300)).await;
    assert!(!held.success, "the creation is held");
    let head = d.core().device_head().expect("head");
    let pending = head
        .pending_economic_admission()
        .cloned()
        .expect("the creation is held behind its pending admission");
    let coords = *pending.accepted_coords().expect("accepted");
    let (genesis, devid) = (head.genesis_digest(), head.devid());
    let (ak, sk) = crate::sdk::signing_authority::current_keypair().expect("the signing key");
    let digest = pending.operation_digest;

    let verified = verified_frozen_successor(&coords, &digest, &genesis, &devid, &ak)
        .expect("the evidence the admission froze verifies");
    assert_eq!(verified.evidence_addr(), coords.accepted_substrate_addr);

    let another_operation = verified_frozen_successor(&coords, &[0xEE; 32], &genesis, &devid, &ak)
        .expect_err("another operation's digest");
    assert!(
        another_operation.to_string().contains("does not match"),
        "{another_operation}"
    );

    let mut another_successor = coords;
    another_successor.substrate = AcceptedSubstrateCoords::Successor {
        c_dsm_plus: [0xEE; 32],
        embedded_parent: verified.embedded_parent(),
    };
    let refused = verified_frozen_successor(&another_successor, &digest, &genesis, &devid, &ak)
        .expect_err("another successor's commitment");
    assert!(refused.to_string().contains("does not match"), "{refused}");

    let another_parent = {
        let mut bent = coords;
        bent.substrate = AcceptedSubstrateCoords::Successor {
            c_dsm_plus: verified.c_dsm_plus(),
            embedded_parent: [0xEE; 32],
        };
        bent
    };
    let refused = verified_frozen_successor(&another_parent, &digest, &genesis, &devid, &ak)
        .expect_err("another successor's parent");
    assert!(refused.to_string().contains("does not match"), "{refused}");

    // The honest bytes under a stranger's key: address, digest and pair all
    // hold, so only the signature can refuse.
    let stranger =
        dsm::crypto::sphincs::generate_keypair(dsm::crypto::sphincs::SphincsVariant::SPX256f)
            .expect("a stranger's key");
    let refused =
        verified_frozen_successor(&coords, &digest, &genesis, &devid, &stranger.public_key)
            .expect_err("a stranger's key");
    assert!(refused.to_string().contains("verify frozen"), "{refused}");

    let key = crate::sdk::economic_registers::immutable_object_key_for_inner(
        dsm::common::domain_tags::TAG_DSM_ECONOMIC_SUCCESSOR_EVIDENCE,
        &coords.accepted_substrate_addr,
    );
    let honest = client_db::frozen_publication_artifact::get_artifact(&key)
        .expect("the frozen row")
        .expect("the frozen evidence")
        .payload;
    let freeze = |bytes: &[u8]| {
        let binding = client_db::get_connection().expect("the database");
        let conn = binding.lock().expect("the database lock");
        conn.execute(
            "UPDATE frozen_publication_artifact SET payload = ?1 WHERE object_key = ?2",
            rusqlite::params![bytes, key],
        )
        .expect("the frozen row is rewritten");
    };

    // Good evidence the trader did sign, for this operation, but not the bytes
    // the admission names.
    let decoded = dsm::types::proto::DsmSuccessorEvidenceV1::decode(honest.as_slice())
        .expect("the evidence decodes");
    let parent: [u8; 32] = decoded.embedded_parent.as_slice().try_into().expect("32");
    let rel_key: [u8; 32] = decoded.rel_key.as_slice().try_into().expect("32");
    let counterparty: [u8; 32] = decoded
        .counterparty_devid
        .as_slice()
        .try_into()
        .expect("32");
    let elsewhere = sign_dsm_successor_evidence(
        &rel_key,
        &parent,
        &counterparty,
        &decoded.operation_bytes,
        &[0xDD; 32],
        None,
        &genesis,
        &devid,
        &sk,
    )
    .expect("signs");
    assert_ne!(
        successor_evidence_addr(&elsewhere),
        coords.accepted_substrate_addr
    );
    freeze(&elsewhere);
    let refused = verified_frozen_successor(&coords, &digest, &genesis, &devid, &ak)
        .expect_err("evidence the admission does not name");
    assert!(refused.to_string().contains("address-match"), "{refused}");

    // The named bytes with a byte of the signature changed.
    let mut bent = honest.clone();
    let last = bent.len() - 1;
    bent[last] ^= 0x01;
    freeze(&bent);
    let refused = verified_frozen_successor(&coords, &digest, &genesis, &devid, &ak)
        .expect_err("evidence that does not verify");
    assert!(refused.to_string().contains("verify frozen"), "{refused}");
}

/// COMPARE-AND-FINISH (ownership ruled 2026-09-15). A resume of an admission
/// that is already admitted returns that admission's outcome and writes
/// nothing. A stale resume held across a NEWER pending admission leaves that
/// admission, and the admitted coordinate, exactly as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_stale_resume_returns_the_admitted_outcome_and_leaves_a_newer_admission_alone() {
    let p = Pair::boot(100, 0).await;
    let down = economic_fixtures::members_to_break_quorum();

    // An admission held at position 2, then finished by a resume.
    p.nodes.refuse_all_cell_writes(&down).await;
    let first = p.a.send(&p.b, 10).await;
    let said = crate::test_support::two_device::committed_send_message(&first);
    assert!(
        p.a.admission_held(),
        "the first send is committed and held: {said}"
    );
    p.a.enter();
    let core = p.a.router().core_sdk.clone();
    let stale = core
        .device_head()
        .expect("head")
        .pending_economic_admission()
        .cloned()
        .expect("the first admission rides the head");
    p.nodes.take_all_cell_writes(&down).await;
    let first = resume_pending_admission(&core, NETWORK, stale.clone())
        .await
        .expect("the resume finishes the held admission");
    p.a.enter();
    assert_eq!(first.economic_position, 2);
    assert_eq!(admitted_position(), 2);

    // A DUPLICATE resume of the same admission: its outcome, nothing written.
    let again = resume_pending_admission(&core, NETWORK, stale.clone())
        .await
        .expect("a duplicate resume returns the admitted outcome");
    p.a.enter();
    assert_eq!(again.economic_position, first.economic_position);
    assert_eq!(admitted_position(), 2, "the duplicate moved nothing");

    // Deliver and finalize the first transfer, so the relationship is clear
    // for the next send.
    let resent = p.a.sync().await;
    assert!(resent.success, "{:?}", resent.errors);
    let applied = p.b.sync().await;
    assert!(applied.success, "{:?}", applied.errors);
    assert_eq!(p.b.era_balance(), 10, "B received the first transfer");
    let finalized = p.a.sync().await;
    assert!(finalized.success, "{:?}", finalized.errors);
    let released = p.b.sync().await;
    assert!(released.success, "{:?}", released.errors);

    // A NEWER admission held at position 3.
    p.nodes.refuse_all_cell_writes(&down).await;
    let held_again = p.a.send(&p.b, 5).await;
    let msg = crate::test_support::two_device::committed_send_message(&held_again);
    assert!(
        p.a.admission_held(),
        "the second send is committed and held for resume, got: {msg}"
    );
    p.a.enter();
    let newer = core
        .device_head()
        .expect("head")
        .pending_economic_admission()
        .cloned()
        .expect("the newer admission rides the head");
    assert_eq!(newer.economic_position, 3);

    // The STALE resume, held across it: the old outcome, the newer untouched.
    let stale_again = resume_pending_admission(&core, NETWORK, stale)
        .await
        .expect("a stale resume of an admitted admission returns its outcome");
    p.a.enter();
    assert_eq!(stale_again.economic_position, 2);
    let kept = core
        .device_head()
        .expect("head")
        .pending_economic_admission()
        .cloned()
        .expect("the newer admission is still pending");
    assert_eq!(
        (kept.economic_position, kept.operation_digest),
        (newer.economic_position, newer.operation_digest),
        "the newer pending admission is untouched"
    );
    assert_eq!(
        admitted_position(),
        2,
        "the admitted coordinate did not move"
    );
    p.nodes.take_all_cell_writes(&down).await;
}

/// Correction A end to end, under DSM Amendment A45 (owner, 2026-12-07): a
/// send whose admission CANNOT finish (the fleet below quorum) is staged: no
/// debit, its payment intent and send gate durable, no outbox row, proposal
/// or transfer, and ZERO transfer bytes — even when the resubmit sweep runs
/// in the held window. Recovery then completes the SAME admission from the
/// frozen artifacts, debiting, binding the receipt to the intent and writing
/// the row deliverable together, and the transfer delivers once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_failed_finish_holds_the_outbox_and_resume_completes_the_same_admission() {
    let mut p = Pair::boot(100, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    let spooled_before = fleet_spool_count(&p).await;

    // With n − q + 1 members taking no register entry, no position links, so
    // finish_admission dies AFTER the staged commit.
    let down = economic_fixtures::members_to_break_quorum();
    p.nodes.refuse_all_cell_writes(&down).await;
    let held = p.a.send(&p.b, 10).await;
    let msg = crate::test_support::two_device::committed_send_message(&held);
    assert!(
        p.a.admission_held(),
        "the staged send's admission is held, got: {msg}"
    );
    assert_staged_not_admitted(
        &p,
        &rel,
        economic_fixtures::whole_era(100),
        spooled_before,
        "staged, before admission",
    )
    .await;
    assert_eq!(
        fleet_spool_count(&p).await,
        spooled_before,
        "zero transfer bytes emitted by the send itself"
    );

    p.a.enter();
    let core = p.a.router().core_sdk.clone();
    let pending = core
        .device_head()
        .expect("head")
        .pending_economic_admission()
        .cloned()
        .expect("the admission rides the head for resume");
    assert_eq!(admitted_position(), 1, "nothing admitted");

    // THE RACE (correction A's control): run the resubmit sweep in the held
    // window — it must not see the row, so nothing reaches any node.
    p.nodes.take_down(&down).await;
    let swept = p.a.sync().await;
    assert_incomplete(&swept);
    assert_eq!(
        fleet_spool_count(&p).await,
        spooled_before,
        "the sweep in the held window emits ZERO transfer bytes"
    );
    assert_staged_not_admitted(
        &p,
        &rel,
        economic_fixtures::whole_era(100),
        spooled_before,
        "after the sweep in the held window",
    )
    .await;

    // Recovery: the fleet serves again; finish the SAME admission from frozen
    // state.
    p.nodes.bring_up(&down).await;
    p.nodes.take_all_cell_writes(&down).await;
    resume_pending_admission(&core, NETWORK, pending.clone())
        .await
        .expect("resume completes the same admission");
    p.a.enter();
    assert_eq!(
        admitted_position(),
        2,
        "the SAME admission admitted at position 2"
    );
    assert!(
        core.device_head()
            .expect("head")
            .pending_economic_admission()
            .is_none(),
        "unfenced after resume"
    );
    assert_ne!(
        outbox_status(&rel),
        client_db::OUTBOX_ECONOMIC_ADMISSION_PENDING,
        "the terminal admission promoted the held row"
    );
    assert_admitted(
        &p,
        &rel,
        economic_fixtures::whole_era(100) - 10,
        2,
        "after the resume",
    );
    let bound = payment_intents();
    resume_pending_admission(&core, NETWORK, pending)
        .await
        .expect("a second resume returns the admitted outcome");
    assert_admitted(
        &p,
        &rel,
        economic_fixtures::whole_era(100) - 10,
        2,
        "after a second resume",
    );
    assert_eq!(
        payment_intents(),
        bound,
        "a second resume binds nothing again"
    );

    // And the promoted row now DELIVERS.
    let resent = p.a.sync().await;
    assert!(resent.success, "{:?}", resent.errors);
    assert!(
        fleet_spool_count(&p).await > spooled_before,
        "the promoted row is deliverable"
    );
    let applied = p.b.sync().await;
    assert!(applied.success, "{:?}", applied.errors);
    assert_eq!(p.b.era_balance(), 10, "B received the held transfer once");

    // Exactly once across a restart and syncs on both sides.
    p.a.start(&p.fleet);
    let again = p.a.sync().await;
    assert!(again.success, "{:?}", again.errors);
    let again = p.b.sync().await;
    assert!(again.success, "{:?}", again.errors);
    assert_eq!(
        p.a.era_balance(),
        economic_fixtures::whole_era(100) - 10,
        "a restart and later syncs debit nothing more"
    );
    assert_eq!(p.b.era_balance(), 10, "and credit nothing more");
    p.a.enter();
    assert_eq!(admitted_position(), 2, "A admitted once");
}

/// DSM Amendment A45, finalization (owner, 2026-12-07: "finalization installs
/// an already authorized state transition; it does not execute the operation
/// again."). A payment whose admission cannot finish is staged: nothing is
/// debited, no outbox row or proposal exists, its relationship's send gate is
/// armed under an id staging derives, and nothing is spooled. A resume
/// that fails, and a restart of the device's process, leave the staged
/// payment, its pending admission and the balance exactly as they were. The
/// resume that finds the position final installs the staged candidate once,
/// debits once and writes the send deliverable in that one transaction; a
/// second resume of the same admission changes nothing, and the recipient is
/// credited once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_staged_payment_survives_a_failed_resume_and_a_restart_and_is_finalized_once() {
    let mut p = Pair::boot(100, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    let spooled_before = fleet_spool_count(&p).await;
    let down = economic_fixtures::members_to_break_quorum();
    p.nodes.refuse_all_cell_writes(&down).await;
    let held = p.a.send(&p.b, 10).await;
    let msg = crate::test_support::two_device::committed_send_message(&held);
    assert!(
        p.a.admission_held(),
        "the payment's admission is held, got: {msg}"
    );

    // Staged, and nothing of it committed but its admission.
    let staged_and_undebited = |p: &Pair, why: &str| {
        assert_eq!(
            p.a.era_balance(),
            economic_fixtures::whole_era(100),
            "{why}: nothing is debited before the position is final"
        );
        p.a.enter();
        let core = p.a.router().core_sdk.clone();
        let head = core.device_head().expect("head");
        assert!(
            head.pending_economic_admission().is_some(),
            "{why}: still pending"
        );
        let staged = client_db::staged_advance::get(&head.devid())
            .expect("read the staged payment")
            .expect("the payment is staged");
        assert_eq!(staged.economic_position, 2, "{why}: staged at position 2");
        assert_eq!(
            head.chain_tip(&rel),
            Some(staged.candidate.embedded_parent),
            "{why}: the relationship stands on the candidate's parent"
        );
        // The lock is let go before `admitted_position`, which takes it.
        let rows: i64 = {
            let binding = client_db::get_connection().expect("device db");
            let conn = binding.lock().expect("the device db lock");
            conn.query_row(
                "SELECT (SELECT COUNT(*) FROM sender_outbox)
                      + (SELECT COUNT(*) FROM sender_online_proposal)",
                [],
                |r| r.get(0),
            )
            .expect("count the send's rows")
        };
        assert_eq!(rows, 0, "{why}: no outbox row or proposal exists");
        let gate = client_db::get_pending_online_outbox(&p.b.device_id)
            .expect("read the send gate")
            .expect("the relationship's send gate is armed from staging");
        assert_eq!(
            (
                gate.parent_tip.as_slice(),
                gate.next_tip.as_slice(),
                gate.message_id.as_str()
            ),
            (
                staged
                    .transfer()
                    .expect("a staged payment's send")
                    .send
                    .projection_parent
                    .as_slice(),
                staged
                    .transfer()
                    .expect("a staged payment's send")
                    .send
                    .projection_target
                    .as_slice(),
                staged
                    .transfer()
                    .expect("a staged payment's intent")
                    .payment_intent_id
                    .as_str()
            ),
            "{why}: the gate is armed under the staged payment's intent"
        );
        assert_eq!(
            payment_intents(),
            vec![(
                staged
                    .transfer()
                    .expect("a staged payment's intent")
                    .payment_intent_id
                    .clone(),
                None
            )],
            "{why}: one intent, no message id bound before admission"
        );
        assert_eq!(admitted_position(), 1, "{why}: nothing admitted");
    };
    staged_and_undebited(&p, "after the send");
    assert_eq!(
        fleet_spool_count(&p).await,
        spooled_before,
        "nothing spooled"
    );

    // A resume while the position cannot be read final fails and changes
    // nothing.
    p.a.enter();
    let core = p.a.router().core_sdk.clone();
    let pending = core
        .device_head()
        .expect("head")
        .pending_economic_admission()
        .cloned()
        .expect("the admission rides the head");
    match resume_pending_admission(&core, NETWORK, pending.clone()).await {
        Ok(_) => panic!("a resume without a quorum cannot finish"),
        Err(e) => assert!(
            !matches!(e, dsm::types::error::DsmError::InvalidOperation(_)),
            "a missing quorum is held for resume, never proof the payment cannot land: {e}"
        ),
    }
    staged_and_undebited(&p, "after a failed resume");

    // The process restarts: everything is read back from disk.
    p.a.start(&p.fleet);
    staged_and_undebited(&p, "after a restart");
    assert_eq!(
        fleet_spool_count(&p).await,
        spooled_before,
        "nothing spooled"
    );

    // The position is final once the fleet serves: the resume installs the
    // candidate once, debits once and writes the send deliverable.
    p.nodes.take_all_cell_writes(&down).await;
    p.a.enter();
    let core = p.a.router().core_sdk.clone();
    resume_pending_admission(&core, NETWORK, pending.clone())
        .await
        .expect("the resume finalizes the staged payment");
    assert_eq!(
        p.a.era_balance(),
        economic_fixtures::whole_era(100) - 10,
        "debited once, at admission"
    );
    p.a.enter();
    let head = core.device_head().expect("head");
    assert!(
        head.pending_economic_admission().is_none(),
        "the admission is finished"
    );
    assert_eq!(admitted_position(), 2, "admitted at position 2");
    assert!(
        client_db::staged_advance::get(&head.devid())
            .expect("read the staged payment")
            .is_none(),
        "the staged payment is gone"
    );
    assert_eq!(
        outbox_status(&rel),
        client_db::OUTBOX_PENDING_SUBMIT,
        "the send is written deliverable by the admission"
    );
    let installed_tip = head.chain_tip(&rel);
    let bound = payment_intents();
    assert_eq!(bound.len(), 1, "one intent");
    assert_eq!(
        bound[0].1.as_deref(),
        Some(outbox_submission_id(&rel).as_str()),
        "the receipt's message id is bound to the intent at admission"
    );

    // The same admission resumed again finds it admitted: nothing moves.
    resume_pending_admission(&core, NETWORK, pending)
        .await
        .expect("a second resume returns the admitted outcome");
    assert_eq!(
        p.a.era_balance(),
        economic_fixtures::whole_era(100) - 10,
        "a second resume debits nothing"
    );
    p.a.enter();
    assert_eq!(
        core.device_head().expect("head").chain_tip(&rel),
        installed_tip
    );
    assert_eq!(admitted_position(), 2);
    assert_eq!(payment_intents(), bound, "the intent is bound once");

    let sent = p.a.sync().await;
    assert!(sent.success, "{:?}", sent.errors);
    assert!(
        fleet_spool_count(&p).await > spooled_before,
        "the send is delivered"
    );
    let applied = p.b.sync().await;
    assert!(applied.success, "{:?}", applied.errors);
    assert_eq!(p.b.era_balance(), 10, "B is credited once");
    let finalized = p.a.sync().await;
    assert!(finalized.success, "{:?}", finalized.errors);
    assert_eq!(p.a.era_balance(), economic_fixtures::whole_era(100) - 10);
}

/// A vault genesis names the position of the creation that carries it: the
/// successor of the predecessor the creation was built on. A creation built
/// on a predecessor the device no longer stands on — here a held token
/// creation that staging resumes on its way in, moving the predecessor — is
/// refused BEFORE its advance: nothing is admitted at a position the genesis
/// does not name, the head carries nothing pending, and the same creation
/// built again on the current predecessor is admitted at the position its new
/// genesis names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_creation_built_on_a_predecessor_the_device_no_longer_stands_on_is_refused_before_its_advance(
) {
    let mut d = Device::funded(0xCA).await;
    let down = economic_fixtures::members_to_break_quorum();

    // A token creation held behind its pending admission at position 2.
    d.nodes.take_down(&down).await;
    let held = invoke(&d.router, "token.create", &create_request("HELD", 0, 300)).await;
    assert!(
        !held.success,
        "a creation that cannot be admitted must not report success"
    );
    assert!(
        economic_fixtures::pending_state(&d.router).is_some(),
        "the creation is held behind its pending admission"
    );
    assert_eq!(admitted_position(), 1);
    d.nodes.bring_up(&down).await;

    let held_token = client_db::token_registry::get_token_by_ticker("HELD")
        .expect("registry read")
        .expect("the held creation registered HELD")
        .policy_commit;
    let (token_a, token_b, reserve_a, reserve_b) = if era() < held_token {
        (era(), held_token, 10, 100)
    } else {
        (held_token, era(), 100, 10)
    };
    // The reserves as the user enters them: token units of each token.
    let entered = |token: &[u8; 32], base: u64| {
        let (.., decimals) =
            crate::handlers::wallet_routes::token_of_commit(token).expect("a known token");
        crate::handlers::wallet_routes::format_base_units_for_display(base, decimals)
    };
    let request = crate::generated::SofiCreateVaultRequest {
        token_a_policy_commit: token_a.to_vec(),
        token_b_policy_commit: token_b.to_vec(),
        reserve_a_entered: entered(&token_a, reserve_a),
        reserve_b_entered: entered(&token_b, reserve_b),
        fee_bps: 30,
        label: String::new(),
    };

    // Built on position 1, the admitted predecessor when the genesis was
    // made; staging resumes the held creation first, so the device stands
    // on position 2 by the time the vault creation would advance.
    let refused = invoke(&d.router, "sofi.createVault", &request).await;
    assert!(
        !refused.success,
        "a creation whose genesis names a position the device is past went through: {:?}",
        refused.data
    );
    let message = refused.error_message.unwrap_or_default();
    assert!(
        message.contains("built on position 1") && message.contains("stands on is position 2"),
        "refused for another reason: {message}"
    );
    assert_eq!(
        admitted_position(),
        2,
        "the held creation resumed and nothing else was admitted"
    );
    assert!(
        d.core()
            .device_head()
            .expect("head")
            .pending_economic_admission()
            .is_none(),
        "the refused creation left nothing pending"
    );

    // Built again on position 2: admitted at 3, the position its genesis names.
    let created = invoke(&d.router, "sofi.createVault", &request).await;
    match payload(&created) {
        crate::generated::envelope::Payload::SofiVaultCreatedResponse(v) => {
            assert_eq!(v.position, 3)
        }
        other => panic!("sofi.createVault answered {other:?}"),
    }
    assert_eq!(admitted_position(), 3);
}

/// DSM Amendment A45 (owner, 2026-12-07: "Concurrent sends: Staged payments
/// must not permit overspending or conflicting admissions."). A's committed
/// balance does not count a staged debit, so what stops a second payment is
/// that a device has at most one admission pending: a send while one is
/// staged first resumes it, and Core refuses a second admission while one
/// is pending.
///
/// With the fleet below quorum, A (100.00 ERA) stages 60.00. A second send of
/// 60.00, which with the first would overspend, is refused and leaves the
/// first staged exactly as it was, with one payment intent; so are two such
/// sends at once. Once the fleet serves, a send of 60.00 finishes the first
/// payment's admission and is refused for the 40.00 left. Two sends of 30.00
/// at once then admit exactly one. Every payment is debited and credited
/// exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_staged_payment_lets_no_concurrent_send_overspend_or_admit_twice() {
    let p = Pair::boot(100, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    let full = economic_fixtures::whole_era(100);
    let sixty = economic_fixtures::whole_era(60);
    let thirty = economic_fixtures::whole_era(30);
    let spooled_before = fleet_spool_count(&p).await;
    let down = economic_fixtures::members_to_break_quorum();
    p.nodes.refuse_all_cell_writes(&down).await;

    let first = p.a.send(&p.b, sixty).await;
    let msg = crate::test_support::two_device::committed_send_message(&first);
    assert!(
        p.a.admission_held(),
        "the first payment is staged, got: {msg}"
    );
    assert_staged_not_admitted(&p, &rel, full, spooled_before, "the first payment staged").await;

    let second = p.a.send(&p.b, sixty).await;
    assert!(
        !second.success,
        "a send that would overspend the staged payment is refused"
    );
    assert_staged_not_admitted(
        &p,
        &rel,
        full,
        spooled_before,
        "after the refused second send",
    )
    .await;

    let (x, y) = tokio::join!(p.a.send(&p.b, sixty), p.a.send(&p.b, sixty));
    assert!(
        !x.success && !y.success,
        "neither of two concurrent sends gets past the staged payment"
    );
    assert_staged_not_admitted(&p, &rel, full, spooled_before, "after two concurrent sends").await;

    // The fleet serves: the next send finishes the staged admission first,
    // then finds 40.00, not 100.00, to pay 60.00 from.
    p.nodes.take_all_cell_writes(&down).await;
    let third = p.a.send(&p.b, sixty).await;
    assert!(!third.success, "60.00 cannot be paid from the 40.00 left");
    assert_admitted(
        &p,
        &rel,
        full - sixty,
        2,
        "the staged payment, admitted by the next send",
    );
    assert_eq!(
        payment_intents().len(),
        1,
        "the refused sends left no payment intent"
    );

    let sent = p.a.sync().await;
    assert!(sent.success, "{:?}", sent.errors);
    let applied = p.b.sync().await;
    assert!(applied.success, "{:?}", applied.errors);
    assert_eq!(
        p.b.era_balance(),
        sixty,
        "B is credited the staged payment once"
    );
    let finalized = p.a.sync().await;
    assert!(finalized.success, "{:?}", finalized.errors);

    // Two sends at once from the 40.00 left: one admission, never two.
    let (x, y) = tokio::join!(p.a.send(&p.b, thirty), p.a.send(&p.b, thirty));
    assert_eq!(
        usize::from(x.success) + usize::from(y.success),
        1,
        "exactly one of two concurrent sends is admitted: {:?} / {:?}",
        x.error_message,
        y.error_message
    );
    for _ in 0..2 {
        let sent = p.a.sync().await;
        assert!(sent.success, "{:?}", sent.errors);
        let applied = p.b.sync().await;
        assert!(applied.success, "{:?}", applied.errors);
    }
    assert_eq!(
        p.a.era_balance(),
        full - sixty - thirty,
        "A is debited each admitted payment once"
    );
    assert_eq!(
        p.b.era_balance(),
        sixty + thirty,
        "B is credited each admitted payment once"
    );
    assert!(!p.a.admission_held(), "nothing is left pending");
    assert_eq!(admitted_position(), 3, "two admissions, no more");
}

/// DSM Amendment A45, a burn (owner, 2026-12-07: "The token burn code needs
/// updating"): its debit commits only when its position is final. With the
/// fleet below quorum the burn's step is staged with its pending admission:
/// the route does not report it burned, nothing is debited, and the staged
/// step is the burn and sends nothing (no payment intent, no gate). A
/// restart leaves it so. The resume that finds the position final installs
/// it once and debits once; a second resume changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_burn_is_debited_only_once_its_position_is_final() {
    let mut p = Pair::boot(100, 0).await;
    let full = economic_fixtures::whole_era(100);
    let down = economic_fixtures::members_to_break_quorum();
    p.nodes.take_down(&down).await;
    p.a.enter();
    let held = p.a.invoke("token.burn", &burn_request("ERA", 40)).await;
    assert!(
        !held.success,
        "a burn whose admission cannot finish is not reported burned"
    );

    let staged_not_debited = |p: &Pair, why: &str| {
        assert_eq!(
            p.a.era_balance(),
            full,
            "{why}: nothing is debited before admission"
        );
        p.a.enter();
        let head = p.a.router().core_sdk.device_head().expect("head");
        assert!(
            head.pending_economic_admission().is_some(),
            "{why}: the admission is pending"
        );
        let staged = client_db::staged_advance::get(&head.devid())
            .expect("read the staged step")
            .expect("the burn is staged");
        assert!(
            matches!(
                staged.candidate.operation,
                dsm::types::operations::Operation::Burn { .. }
            ),
            "{why}: the staged step is the burn"
        );
        assert!(staged.transfer.is_none(), "{why}: a burn sends nothing");
        assert_eq!(payment_intents(), Vec::new(), "{why}: no payment intent");
        assert_eq!(admitted_position(), 1, "{why}: nothing admitted");
    };
    staged_not_debited(&p, "after the burn");
    p.a.start(&p.fleet);
    staged_not_debited(&p, "after a restart");

    p.nodes.bring_up(&down).await;
    p.a.enter();
    let core = p.a.router().core_sdk.clone();
    let pending = core
        .device_head()
        .expect("head")
        .pending_economic_admission()
        .cloned()
        .expect("the burn's admission rides the head");
    resume_pending_admission(&core, NETWORK, pending.clone())
        .await
        .expect("the resume admits the burn");
    let burned = |p: &Pair, why: &str| {
        assert_eq!(
            p.a.era_balance(),
            full - 40,
            "{why}: debited once, at admission"
        );
        p.a.enter();
        let head = p.a.router().core_sdk.device_head().expect("head");
        assert!(
            head.pending_economic_admission().is_none(),
            "{why}: the admission is finished"
        );
        assert!(
            client_db::staged_advance::get(&head.devid())
                .expect("read the staged step")
                .is_none(),
            "{why}: nothing is staged"
        );
        assert_eq!(admitted_position(), 2, "{why}: admitted at position 2");
    };
    burned(&p, "after the resume");
    resume_pending_admission(&core, NETWORK, pending)
        .await
        .expect("a second resume returns the admitted outcome");
    burned(&p, "after a second resume");
}
