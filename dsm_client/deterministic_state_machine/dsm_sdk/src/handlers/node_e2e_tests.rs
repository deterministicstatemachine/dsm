// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end tests on storage nodes (owner, 2026-09-23: no fakes).
//!
//! Every test runs two devices through the production handlers against the
//! pinned set's nodes on Postgres (`test_support::nodes`), and checks outcomes where they
//! live: balances in each device's canonical state, and what each node holds
//! in its own database.

use std::collections::BTreeMap;

use dsm::common::domain_tags::{TAG_DSM_SOFI_PRECOMMIT_OBJECT, TAG_DSM_SOFI_TRADER_PRECOMMIT_ID};
use dsm::economic::lineage::AdmittedEconomicPosition;
use dsm::route_chain::{CellFact, ChainState, RouteEntry};
use dsm::sofi::conformance::{
    conformance_invalid_in_hand, derive_policy_fulfillments, FulfillmentConformanceError,
};
use dsm::sofi::derive;
use dsm::sofi::exercise::{recognize_exercise, RecognizedExercise};
use dsm::sofi::publication::Publication;
use dsm::sofi::registration::Registration;
use dsm::sofi::resolution::WalkOutcome;
use dsm::sofi::storage::Resolved;
use dsm::sofi::resolve::WALK_BUDGET;
use dsm::sofi::wire::{
    AttemptEntry, DlvPolicyFulfillmentBody, PrecommitLeg, SofiExercise, TraderFulfillmentBody,
    TraderPrecommitBody,
};
use dsm::types::proto as generated;
use generated::envelope::Payload;
use prost::Message;
use serial_test::serial;

use crate::bridge::{AppInvoke, AppQuery, AppResult, AppRouter as _};
use crate::economic_fixtures::NETWORK;
use crate::sdk::sofi_advance::{complete_pending_fulfillment, Completion, NotTaken};
use crate::sdk::sofi_exercise::{attempt_cell, write_exercise};
use crate::sdk::sofi_publish::{fetch_precommit, fetch_preimage};
use crate::sdk::sofi_reads::VerifierContext;
use crate::sdk::sofi_register::position_cells;
use crate::sdk::storage_node_sdk::SetClient;
use crate::sdk::storage_set::canonical_set;
use crate::storage::client_db::economic_lineage;
use crate::test_support::two_device::{Pair, TestDevice};

pub(super) fn args<M: Message>(m: &M) -> Vec<u8> {
    generated::ArgPack {
        codec: generated::Codec::Proto as i32,
        body: m.encode_to_vec(),
        ..Default::default()
    }
    .encode_to_vec()
}

pub(super) async fn invoke(d: &TestDevice, method: &str, args: Vec<u8>) -> AppResult {
    d.enter();
    d.router()
        .invoke(AppInvoke {
            method: method.to_string(),
            args,
        })
        .await
}

/// The payload of a successful route answer (framing byte, then an Envelope).
pub(super) fn payload(r: &AppResult) -> Payload {
    assert!(r.success, "route failed: {:?}", r.error_message);
    let env = generated::Envelope::decode(&r.data[1..]).expect("framed envelope");
    env.payload.expect("payload")
}

pub(super) fn balance(d: &TestDevice, policy_commit: &[u8; 32]) -> u64 {
    d.enter();
    d.router()
        .core_sdk
        .device_head()
        .expect("a booted device has a head")
        .balance(policy_commit)
}

pub(super) fn era() -> [u8; 32] {
    dsm::core::token::builtin_policy_commit_for_token("ERA").expect("ERA policy")
}

/// Create a token on `d` and return its policy commit.
/// `vault_id`'s accepted genesis root, as `verifier` accepts it: the first
/// root of every chain walked from the vault's genesis.
pub(super) fn genesis_root_of<R: dsm::sofi::resolve::SofiReads + ?Sized>(
    verifier: &dsm::sofi::resolve::Verifier<'_, R>,
    vault_id: &[u8; 32],
) -> [u8; 32] {
    match verifier
        .vault_genesis(vault_id)
        .expect("the vault's genesis reads")
    {
        dsm::sofi::resolve::VaultGenesis::Accepted(accepted) => *accepted.genesis_root(),
        other => panic!("the vault's genesis is accepted: {other:?}"),
    }
}

/// The generation of `chain`'s head: how many generations past its first it
/// established.
fn head_generation(chain: &dsm::sofi::resolution::VaultChain) -> u64 {
    chain.head().expect("an established chain has a head").0
}

/// The root at `chain`'s head.
fn head_root(chain: &dsm::sofi::resolution::VaultChain) -> [u8; 32] {
    chain.head().expect("an established chain has a head").1
}

/// What `d`'s wallet answers when it is asked to create `ticker`.
pub(super) async fn ask_for_token(d: &TestDevice, ticker: &str, supply: u128) -> AppResult {
    invoke(
        d,
        "token.create",
        args(&generated::TokenCreateRequest {
            ticker: ticker.to_string(),
            alias: format!("{ticker} token"),
            decimals: 0,
            genesis_supply_entered: supply.to_string(),
            burn_enabled: true,
            transferable: true,
            threshold: 1,
            ..Default::default()
        }),
    )
    .await
}

pub(super) async fn create_token(d: &TestDevice, ticker: &str, supply: u128) -> [u8; 32] {
    let r = ask_for_token(d, ticker, supply).await;
    assert!(r.success, "token.create: {:?}", r.error_message);
    d.enter();
    crate::storage::client_db::token_registry::get_token_by_ticker(ticker)
        .expect("registry read")
        .expect("created token is registered")
        .policy_commit
}

/// The sender's `wallet.history` answer: the frontend's query, limit 16,
/// offset 0.
async fn history(d: &TestDevice) -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&16u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    let params = generated::ArgPack {
        codec: generated::Codec::Proto as i32,
        body,
        ..Default::default()
    }
    .encode_to_vec();
    d.enter();
    let r = d
        .router()
        .query(AppQuery {
            path: "wallet.history".to_string(),
            params,
        })
        .await;
    assert!(r.success, "wallet.history: {:?}", r.error_message);
    r.data
}

/// The rows of `d`'s `wallet.history`, decoded.
pub(super) async fn history_rows(d: &TestDevice) -> Vec<generated::TransactionInfo> {
    let data = history(d).await;
    match generated::Envelope::decode(&data[1..])
        .expect("framed envelope")
        .payload
        .expect("payload")
    {
        Payload::WalletHistoryResponse(r) => r.transactions,
        other => panic!("wallet.history answered {other:?}"),
    }
}

/// How many setups `d`'s history records (SoFi Amendment S16: each is a
/// transaction of its own).
async fn setups(d: &TestDevice) -> usize {
    let setup = generated::TransactionType::TxTypeSofiSetup as i32;
    history_rows(d)
        .await
        .iter()
        .filter(|row| row.tx_type == setup)
        .count()
}

/// What `d`'s `balance.list` reports it can spend of `ticker`: the view the
/// wallet renders.
async fn listed(d: &TestDevice, ticker: &str) -> u64 {
    d.enter();
    let r = d
        .router()
        .query(AppQuery {
            path: "balance.list".to_string(),
            params: Vec::new(),
        })
        .await;
    let balances = match payload(&r) {
        Payload::BalancesListResponse(r) => r.balances,
        other => panic!("balance.list answered {other:?}"),
    };
    match balances.iter().find(|b| b.token_id == ticker) {
        Some(row) => row.available,
        None => panic!("balance.list names no {ticker}"),
    }
}

/// The Send screen is answered once the payment is staged, and its economic
/// admission and then its delivery run beside it (owner, 2026-11-21:
/// "Admission after answering"; on the rig phones they were ~2.6 s and ~1 s of
/// the send). Under DSM Amendment A45 (owner, 2026-12-07) the answer says the
/// payment is staged and carries the balance undebited; the admission debits
/// once, and the transfer still reaches the recipient, whole, once.
/// MUTATION CONTROL: the Send route awaiting its delivery
/// (`DeliveryWait::Awaited` in `process_online_transfer_logic`) turns this red
/// at "answered once staged".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn the_send_screen_is_answered_at_commit_and_the_transfer_still_arrives() {
    let p = Pair::boot(100, 0).await;
    p.a.enter();
    let answered =
        p.a.invoke(
            "wallet.sendSmart",
            &generated::OnlineTransferSmartRequest {
                recipient_device_id: p.b.device_id.to_vec(),
                amount: crate::handlers::wallet_routes::format_base_units_for_display(
                    10,
                    crate::handlers::wallet_routes::token_decimals("ERA").expect("ERA's decimals"),
                ),
                token_id: "ERA".to_string(),
                memo: "answered at commit".to_string(),
            },
        )
        .await;
    assert!(answered.success, "{:?}", answered.error_message);
    // Read from the answer, not by entering A again: entering a device starts
    // its process over, which would cut the delivery running beside it.
    match payload(&answered) {
        Payload::OnlineTransferResponse(r) => {
            assert_eq!(
                r.message, "Payment staged. It is debited and delivered once admitted.",
                "answered once staged"
            );
            assert_eq!(
                r.new_balance,
                Some(crate::economic_fixtures::whole_era(100)),
                "the screen is answered before admission, with nothing debited"
            );
        }
        other => panic!("wallet.sendSmart answered {other:?}"),
    }
    crate::test_support::two_device::background_deliveries_settled().await;
    assert_eq!(
        p.a.era_balance(),
        crate::economic_fixtures::whole_era(100) - 10,
        "the admission debits A once"
    );
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    assert_eq!(p.b.era_balance(), 10, "B takes the transfer");
    // Exactly once: later syncs on both sides move nothing.
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    assert_eq!(
        p.a.era_balance(),
        crate::economic_fixtures::whole_era(100) - 10
    );
    assert_eq!(p.b.era_balance(), 10);
}

/// DSM Amendment A7: a transfer arrives, and no node ever held anything but
/// sealed, header-less envelopes — the memo is nowhere in any node's bytes.
///
/// The memo searched for is the one the harness sent (its first send is
/// `A->B #1`), shown by finding it in the sender's own history first: a
/// search for bytes that were never sent proves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_transfer_reaches_the_nodes_only_sealed_and_arrives() {
    let p = Pair::boot(100, 0).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    assert_eq!(
        p.a.era_balance(),
        crate::economic_fixtures::whole_era(100) - 10
    );
    assert_eq!(p.b.era_balance(), 10);

    let memo = format!("{}->{} #1", p.a.slot, p.b.slot).into_bytes();
    let memo = memo.as_slice();
    let sender_history = history(&p.a).await;
    assert!(
        sender_history.windows(memo.len()).any(|w| w == memo),
        "the sender's history does not carry the memo it sent"
    );
    let mut held = 0usize;
    for node in &p.nodes.nodes {
        for spooled in node.spool().await {
            held += 1;
            let raw = spooled.envelope;
            let env = generated::Envelope::decode(raw.as_slice()).expect("stored envelope");
            assert!(
                env.headers.is_none(),
                "{} holds an envelope with headers",
                node.member_id
            );
            assert!(
                matches!(env.payload, Some(Payload::Sealed(_))),
                "{} holds an unsealed payload",
                node.member_id
            );
            assert!(
                !raw.windows(memo.len()).any(|w| w == memo),
                "{} can read the memo",
                node.member_id
            );
        }
    }
    assert!(held > 0, "the transfer went through the nodes");
}

/// Pre-audit item 4 (owner ruling 2026-10-02): a transfer's memo, ticker
/// and nonce are in no public object. After a transfer arrives and settles,
/// no row of any table on any node holds the memo, the nonce, or the ticker
/// in the length-prefixed form the operation once carried it in — not the
/// spool, not a register cell, not an admission. The terms searched for are
/// the ones the sender kept beside its operation, and the recipient shows the
/// memo it opened: a search for bytes that were never sent proves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn no_node_holds_a_transfers_memo_ticker_or_nonce() {
    let p = Pair::boot(100, 0).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    assert_eq!(p.b.era_balance(), 10);

    p.a.enter();
    let kept = crate::storage::client_db::get_transaction_history(None, Some(1000), None)
        .expect("A's history")
        .into_iter()
        .find_map(|row| {
            row.metadata
                .get(crate::storage::client_db::HISTORY_TERMS_KEY)
                .cloned()
        })
        .expect("A keeps its transfer's terms");
    let terms = dsm::types::operations::TransferTerms::from_bytes(&kept).expect("the terms");
    let memo = format!("{}->{} #1", p.a.slot, p.b.slot);
    assert_eq!(terms.memo, memo, "the memo A sent");
    assert_eq!(terms.token_id, b"ERA".to_vec());
    assert!(!terms.nonce.is_empty(), "an online transfer has a nonce");
    assert!(
        history(&p.b)
            .await
            .windows(memo.len())
            .any(|w| w == memo.as_bytes()),
        "B shows the memo it opened"
    );

    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let length_prefixed = |bytes: &[u8]| -> String {
        let mut framed = (bytes.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(bytes);
        hex(&framed)
    };
    let needles = [
        ("the memo in text", memo.clone()),
        ("the memo in bytes", hex(memo.as_bytes())),
        ("the nonce", hex(&terms.nonce)),
        ("the salt", hex(&terms.salt)),
        (
            "the ticker as the operation carried it",
            length_prefixed(&terms.token_id),
        ),
    ];
    let mut rows = 0usize;
    for node in &p.nodes.nodes {
        for row in node.stored_rows().await {
            rows += 1;
            for (what, needle) in &needles {
                assert!(
                    !row.contains(needle.as_str()),
                    "{} holds {what}: {}",
                    node.member_id,
                    row.chars().take(160).collect::<String>()
                );
            }
        }
    }
    assert!(rows > 0, "the transfer went through the nodes");
}

/// DSM Amendment A1, storage spec §3, §4 and §8 (owner ruling 2026-09-25):
/// an inbox read that did not cover every delivery is not a complete sync. A
/// delivery lands on the register quorum of members, so a read covers every
/// delivery only once `members - quorum + 1` of them answer. With fewer up,
/// B's sync reports a partial read; with none up, it reports that no member
/// answered; either way it fails and is not counted as a completed run. With
/// every member back, the same sync pulls the transfer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_inbox_read_that_did_not_cover_every_delivery_is_not_a_complete_sync() {
    let mut p = Pair::boot(100, 0).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let everyone: Vec<String> = p.nodes.members().into_iter().map(|(id, ..)| id).collect();
    let quorum = canonical_set(NETWORK).expect("the pinned set").quorum() as usize;
    let needed = everyone.len() - quorum + 1;
    let count = || crate::storage::client_db::storage_sync_runs::completed().expect("count");

    // Fewer members up than a read needs to meet every delivery.
    let down: Vec<String> = everyone[..everyone.len() - (needed - 1)].to_vec();
    p.nodes.take_down(&down).await;
    p.b.enter();
    let before = count();
    let partial = p.b.sync().await;
    assert!(!partial.success, "a partial read reported a complete sync");
    assert!(
        partial.errors.iter().any(|e| e.contains("partial")),
        "{:?}",
        partial.errors
    );
    p.b.enter();
    assert_eq!(count(), before, "a partial run is not counted as completed");

    // No member up.
    let rest: Vec<String> = everyone[everyone.len() - (needed - 1)..].to_vec();
    p.nodes.take_down(&rest).await;
    let outage = p.b.sync().await;
    assert!(!outage.success, "a sync that read nothing reported success");
    assert_eq!(outage.pulled, 0);
    assert!(
        outage
            .errors
            .iter()
            .any(|e| e.contains("no storage node answered")),
        "{:?}",
        outage.errors
    );
    p.b.enter();
    assert_eq!(count(), before, "a failed run is not counted as completed");

    p.nodes.bring_up(&everyone).await;
    let back = p.b.sync().await;
    assert!(back.success, "{:?}", back.errors);
    assert_eq!(p.b.era_balance(), 10);
    p.b.enter();
    assert_eq!(count(), before + 1);
}

/// `storage.sync` as the poller makes it, with `limit` as each route's budget.
async fn sync_with_budget(d: &TestDevice, limit: u32) -> generated::StorageSyncResponse {
    d.enter();
    let params = generated::ArgPack {
        codec: generated::Codec::Proto as i32,
        body: generated::StorageSyncRequest {
            limit,
            ..crate::sdk::inbox_poller::poll_sync_request()
        }
        .encode_to_vec(),
        schema_hash: None,
    }
    .encode_to_vec();
    let answered = d
        .router()
        .invoke(AppInvoke {
            method: "storage.sync".to_string(),
            args: params,
        })
        .await;
    assert!(
        answered.success,
        "storage.sync: {:?}",
        answered.error_message
    );
    let env = crate::handlers::response_helpers::decode_local_envelope(&answered.data)
        .expect("storage.sync answers an envelope");
    match env.payload {
        Some(Payload::StorageSyncResponse(resp)) => resp,
        other => panic!("storage.sync answered {other:?}"),
    }
}

/// A copy `from` composes under `message_id` with one invoke, `method` with
/// `body` (no request at all when `body` is `None`).
fn invoke_copy(
    from: &TestDevice,
    message_id: [u8; 16],
    method: &str,
    body: Option<Vec<u8>>,
) -> dsm::types::proto::Envelope {
    use dsm::types::proto::{universal_op, Envelope, Headers, Invoke, UniversalOp, UniversalTx};
    Envelope {
        version: 3,
        headers: Some(Headers {
            device_id: from.device_id.to_vec(),
            genesis_hash: from.genesis.to_vec(),
        }),
        message_id: message_id.to_vec(),
        payload: Some(Payload::UniversalTx(UniversalTx {
            ops: vec![UniversalOp {
                kind: Some(universal_op::Kind::Invoke(Invoke {
                    method: method.to_string(),
                    args: body.map(|body| generated::ArgPack {
                        codec: generated::Codec::Proto as i32,
                        body,
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }],
            ..Default::default()
        })),
    }
}

/// `inner`, sealed by `from` to `to` and spooled on `route` to its quorum.
/// Its copy key (`envelope_merge_key`), the key a sync passes it over by.
async fn spool_sealed(
    from: &TestDevice,
    to: &TestDevice,
    route: &str,
    inner: &dsm::types::proto::Envelope,
) -> String {
    from.enter();
    // The writer derives the route itself, from its own view of the
    // relationship (DSM Amendment A34): it is the route the recipient reads.
    let contact = crate::storage::client_db::get_contact_by_device_id(&to.device_id)
        .expect("the writer's contacts")
        .expect("the writer holds the recipient");
    let tip = crate::handlers::app_router_impl::contact_relationship_tip(&contact)
        .expect("the writer's tip with the recipient");
    assert_eq!(
        crate::sdk::spool_write::counterparty_inbox_address(&to.device_id, &to.genesis, &tip)
            .expect("the writer's route"),
        route,
        "both sides derive the one route"
    );
    let id = crate::util::text_id::encode_base32_crockford(&inner.message_id);
    crate::sdk::b0x_sdk::seal_for(&to.device_id, &id, &inner.encode_to_vec())
        .expect("sealed to the recipient");
    let mut sdk = crate::sdk::b0x_sdk::B0xSDK::new(
        crate::util::text_id::encode_base32_crockford(&from.device_id),
        from.router().core_sdk.clone(),
        crate::sdk::storage_set::pinned_endpoints().expect("the pinned set"),
    )
    .expect("a spool client");
    sdk.submit_stored_envelope(&to.device_id, route, &id)
        .await
        .expect("delivered to its quorum");
    dsm::crypto::spool_address::envelope_merge_key(inner)
}

/// Junk `from` seals to `to` on `route`: a `wallet.send` that carries no
/// request, which `to` opens and can never take. Its copy key.
async fn deliver_junk(from: &TestDevice, to: &TestDevice, route: &str) -> String {
    let inner = invoke_copy(from, rand::random(), "wallet.send", None);
    spool_sealed(from, to, route, &inner).await
}

/// How many of `copy_keys` `d` has passed over on `route`.
fn passed_over(d: &TestDevice, route: &str, copy_keys: &[String]) -> usize {
    d.enter();
    copy_keys
        .iter()
        .filter(|key| {
            crate::storage::client_db::b0x_consumed::is_passed_over(route, key)
                .expect("the pass-over record")
        })
        .count()
}

/// B's route with `contact`, as B's sync reads it now.
fn route_with(b: &TestDevice, contact: &TestDevice) -> String {
    b.enter();
    let contacts = crate::storage::client_db::get_all_contacts().expect("B's contacts");
    let record = contacts
        .iter()
        .find(|k| k.device_id == contact.device_id.to_vec())
        .expect("a contact of B's");
    let tip = crate::handlers::app_router_impl::contact_relationship_tip(record)
        .expect("a relationship tip");
    b.inbox_from(contact, &tip)
}

/// Pre-audit item 11, the owner's ruling (2026-10-01): each inbox route has
/// its own budget, a route whose budget runs out with entries left is
/// `more_pending` (a status, never a failure), junk classified terminally is
/// passed over so it is charged once, and repeated syncs work through a route
/// however much junk it holds. B's first route holds more junk than one
/// sync's budget; B's other contact pays B on the second route.
///
/// - The payment lands in the first sync: junk on one route keeps no other
///   route unread (on the old code the global limit was spent on the junk and
///   the second route was never read, with the sync reported complete).
/// - That sync succeeds and names the first route `more_pending`.
/// - The next sync works through the rest; every junk entry is passed over,
///   so none is charged again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_route_full_of_junk_keeps_no_other_route_unread_and_is_worked_through() {
    let p = Pair::boot(100, 0).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    c.add_and_establish(&p.b).await;
    p.b.add_and_establish(&c).await;
    c.fund_admitted(100).await;

    // B's current routes, in the order a sync reads them (sorted by
    // address): one per contact. Each contact's establishment (DSM Amendment
    // A33) also left B its previous-tip route, which holds no payment. The
    // junk goes on the current route read first, and the contact on the
    // other route pays, so the old global budget is spent before the payment
    // is reached.
    p.b.enter();
    let contacts = crate::storage::client_db::get_all_contacts().expect("B's contacts");
    let routes: Vec<_> = crate::handlers::app_router_impl::collect_tagged_inbox_addresses(
        p.b.genesis,
        p.b.device_id,
        &contacts,
    )
    .expect("B's routes")
    .into_iter()
    .filter(|route| {
        matches!(
            route.freshness,
            crate::handlers::app_router_impl::RouteFreshness::Current
        )
    })
    .collect();
    assert_eq!(routes.len(), 2, "one current route per contact");
    let junked = routes[0].address.clone();
    let first_read = contacts
        .iter()
        .find(|k| {
            let tip = crate::handlers::app_router_impl::contact_relationship_tip(k)
                .expect("a relationship tip");
            let writer: [u8; 32] = k.device_id.as_slice().try_into().expect("a device id");
            let writer_genesis: [u8; 32] = k.genesis_hash.as_slice().try_into().expect("a genesis");
            crate::sdk::spool_write::inbox_address_of(
                (&p.b.device_id, &p.b.genesis),
                (&writer, &writer_genesis),
                &tip,
                crate::sdk::spool_write::Side::Recipient,
            )
            .expect("the inbox address")
                == Some(junked.clone())
        })
        .expect("the route read first is a contact's");
    let (junker, payer) = if first_read.device_id == p.a.device_id.to_vec() {
        (&p.a, &c)
    } else {
        (&c, &p.a)
    };

    let budget = 3;
    let mut junk = Vec::new();
    for _ in 0..budget + 2 {
        junk.push(deliver_junk(junker, &p.b, &junked).await);
    }
    let paid = payer.send(&p.b, 10).await;
    assert!(paid.success, "{:?}", paid.error_message);

    let first = sync_with_budget(&p.b, budget).await;
    assert!(first.success, "{:?}", first.errors);
    assert_eq!(
        p.b.era_balance(),
        10,
        "the payment on the other route landed"
    );
    assert_eq!(
        first.more_pending.len(),
        1,
        "the junked route is more_pending: {:?}",
        first.more_pending
    );
    assert_eq!(
        passed_over(&p.b, &junked, &junk),
        budget as usize,
        "one budget's worth, passed over"
    );

    let second = sync_with_budget(&p.b, budget).await;
    assert!(second.success, "{:?}", second.errors);
    assert!(second.more_pending.is_empty(), "{:?}", second.more_pending);
    assert_eq!(
        passed_over(&p.b, &junked, &junk),
        junk.len(),
        "the rest of the junk, passed over"
    );
}

/// Pre-audit item 11: a copy is passed over by its content, never by the id it
/// is spooled under. A writer can spool a copy under another message's id,
/// and the node keeps both (storage spec §8). Passing junk over by id would hide
/// every copy under that id for good, an honest one included, which is the
/// shadowing `envelope_merge_key` closed for the merge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_copy_passed_over_hides_no_other_copy_under_its_id() {
    let p = Pair::boot(100, 0).await;
    let route = route_with(&p.b, &p.a);
    let id: [u8; 16] = rand::random();

    let junk = spool_sealed(
        &p.a,
        &p.b,
        &route,
        &invoke_copy(&p.a, id, "wallet.send", None),
    )
    .await;
    let first = sync_with_budget(&p.b, 10).await;
    assert!(first.success, "{:?}", first.errors);
    assert_eq!(first.pulled, 1, "the junk was read: {first:?}");

    // Another copy under the same id, other content. Only the relationship's
    // writer reaches its inbox (DSM Amendment A34), so it is A's own. A's
    // wallet seals one payload per id and keeps it (`b0x_sealed`); a writer
    // that does not, a modified wallet, can put a second one under the id,
    // and that writer is the one this test needs.
    p.a.enter();
    {
        let binding = crate::storage::client_db::get_connection().expect("A's store");
        let conn = binding.lock().expect("A's store is not poisoned");
        conn.execute(
            "DELETE FROM b0x_sealed WHERE message_id = ?1",
            [crate::util::text_id::encode_base32_crockford(&id)],
        )
        .expect("A forgets its first seal");
    }
    let other = spool_sealed(
        &p.a,
        &p.b,
        &route,
        &invoke_copy(&p.a, id, "wallet.send", Some(vec![0xFF])),
    )
    .await;
    assert_ne!(other, junk, "two copies, one id");
    let second = sync_with_budget(&p.b, 10).await;
    assert!(second.success, "{:?}", second.errors);
    assert_eq!(
        second.pulled, 1,
        "the other copy under the id was read, not hidden by the first: {second:?}"
    );
    assert_eq!(
        passed_over(&p.b, &route, &[junk, other]),
        2,
        "each copy passed over by its own content"
    );
}

/// Pre-audit item 11: a sync's read resumes where the last one stopped. A copy
/// that is never consumed (here a countersign whose body is not one, which
/// the sender's path refuses and leaves) holds the read position where it is.
/// On the old code every read started there and read at most its page cap, so
/// what lay more than a cap behind it was never read, junk passed over or not.
/// A puts one such copy on its route to B, a cap's worth of copies that open
/// to none of the spooled payloads behind it, and then pays B. Only the
/// relationship's writer reaches its inbox (DSM Amendment A34), so the junk
/// is A's own.
///
/// - The first sync stops at the cap before the payment, names the route
///   `more_pending`, and passes over the junk it read.
/// - The second resumes where the first stopped, and the payment lands.
/// - A route that is pending while nothing was taken from it does not hurry
///   the poller (`inbox_poller::enters_eager_mode`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_copy_that_waits_hides_nothing_more_than_a_page_cap_behind_it() {
    let p = Pair::boot(100, 0).await;
    let route = route_with(&p.b, &p.a);

    let pin = invoke_copy(
        &p.a,
        rand::random(),
        crate::sdk::b0x_sdk::RECEIPT_COUNTERSIGN_B_METHOD,
        Some(vec![0xFF]),
    );
    spool_sealed(&p.a, &p.b, &route, &pin).await;
    // One page past the cap (64 entries a page, 16 pages a read).
    let cap = 16 * 64;
    let mut junk = Vec::with_capacity(cap + 64);
    for _ in 0..cap + 64 {
        let unknown = invoke_copy(&p.a, rand::random(), "no.such.payload", None);
        junk.push(spool_sealed(&p.a, &p.b, &route, &unknown).await);
    }
    let paid = p.a.send(&p.b, 10).await;
    assert!(paid.success, "{:?}", paid.error_message);

    let first = sync_with_budget(&p.b, 10).await;
    assert!(first.success, "{:?}", first.errors);
    assert_eq!(p.b.era_balance(), 0, "the first read stops at its cap");
    assert_eq!(first.more_pending.len(), 1, "{:?}", first.more_pending);
    let read = passed_over(&p.b, &route, &junk);
    assert!(
        read > 0 && read < junk.len(),
        "the junk the first read reached is passed over: {read} of {}",
        junk.len()
    );

    let second = sync_with_budget(&p.b, 10).await;
    assert!(second.success, "{:?}", second.errors);
    assert_eq!(
        p.b.era_balance(),
        10,
        "the next read resumed and the payment landed"
    );
    assert_eq!(
        passed_over(&p.b, &route, &junk),
        junk.len(),
        "all the junk, passed over"
    );

    // Back at the waiting copy, the read goes over what it passed over; the
    // route is pending, nothing is taken, and the poller is not hurried.
    let lap = sync_with_budget(&p.b, 10).await;
    assert!(lap.success, "{:?}", lap.errors);
    assert_eq!(lap.pulled, 0, "nothing taken: {lap:?}");
    assert_eq!(lap.more_pending.len(), 1, "{:?}", lap.more_pending);
    assert!(
        !crate::sdk::inbox_poller::enters_eager_mode(
            lap.processed,
            lap.pulled,
            lap.more_pending.len()
        ),
        "a pending route from which nothing was taken leaves the poller at its cadence"
    );
}

/// SoFi §51 (`ReleaseRule::AllAtCreation`): creating a token puts its whole
/// genesis supply in the creator's balance, in the creating transition.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_created_token_releases_its_whole_genesis_supply_to_its_creator() {
    let p = Pair::boot(200, 0).await;
    let tkn = create_token(&p.a, "TKN", 1_000).await;
    assert_eq!(balance(&p.a, &tkn), 1_000);
}

/// A market: A's token and A's vault holding ERA against it, with B adopted
/// to the token and set up to trade in the vault.
pub(super) struct Market {
    pub(super) vault_id: [u8; 32],
    pub(super) era: [u8; 32],
    pub(super) tkn: [u8; 32],
}

/// `base` units of `token` as the user enters them on `d`: token units, with
/// the decimals of the token's committed policy.
pub(super) fn entered(d: &TestDevice, token: &[u8; 32], base: u64) -> String {
    d.enter();
    let (.., decimals) = super::wallet_routes::token_of_commit(token).expect("a known token");
    super::wallet_routes::format_base_units_for_display(base, decimals)
}

/// `d`'s `sofi.createVault` on two tokens at their reserves, at 30 bps, the
/// pair in the order the caller names it: Rust orders it (§28). The vault id.
pub(super) async fn create_vault(
    d: &TestDevice,
    x: ([u8; 32], u64),
    y: ([u8; 32], u64),
) -> [u8; 32] {
    create_labelled_vault(d, x, y, "").await
}

/// [`create_vault`], keeping `label` as the owner's own name for the vault
/// (empty for none).
pub(super) async fn create_labelled_vault(
    d: &TestDevice,
    x: ([u8; 32], u64),
    y: ([u8; 32], u64),
    label: &str,
) -> [u8; 32] {
    let ((token_a, reserve_a), (token_b, reserve_b)) = (x, y);
    let request = generated::SofiCreateVaultRequest {
        token_a_policy_commit: token_a.to_vec(),
        token_b_policy_commit: token_b.to_vec(),
        reserve_a_entered: entered(d, &token_a, reserve_a),
        reserve_b_entered: entered(d, &token_b, reserve_b),
        fee_bps: 30,
        label: label.to_string(),
    };
    let vault_id = match payload(&invoke(d, "sofi.createVault", args(&request)).await) {
        Payload::SofiVaultCreatedResponse(v) => v.vault_id,
        other => panic!("sofi.createVault answered {other:?}"),
    };
    // A peer meets the vault's genesis through the owner's carry of its creation (DSM Amendment A47): the owner's
    // prover publishes it before a peer trades on the vault, as `Pair::send` waits for the payer's carry.
    crate::test_support::two_device::carries_settled().await;
    vault_id
        .as_slice()
        .try_into()
        .expect("a vault id is 32 bytes")
}

/// `d` adds `token` by its anchor. Adoption precedes receipt (owner ruling
/// 2026-09-13): a trader adds a token before it can receive any.
pub(super) async fn adopt(d: &TestDevice, token: &[u8; 32]) {
    d.enter();
    let adopted = d
        .router()
        .invoke(crate::bridge::AppInvoke {
            method: "tokens.addByAnchor".to_string(),
            args: crate::util::text_id::encode_base32_crockford(token).into_bytes(),
        })
        .await;
    assert!(
        adopted.success,
        "{} adopts the token: {:?}",
        d.slot, adopted.error_message
    );
}

/// `d` sets up with `vault_id` ahead of what it does next, with the
/// production `set_up_with` a trade runs first (SoFi Amendment S16): a test
/// that needs the setup's position behind it, not inside its first trade.
pub(super) async fn set_up(d: &TestDevice, vault_id: &[u8; 32]) {
    d.enter();
    let set = canonical_set(NETWORK).expect("the pinned set");
    crate::sdk::sofi_flow::set_up_with(
        &d.router().core_sdk,
        &set,
        &[*vault_id],
        &dsm::sofi::resolve::AcceptedGeneses::default(),
    )
    .await
    .expect("the setup is admitted");
}

/// A creates the token and the vault (100 base units of ERA against 1000 of
/// TKN, at 30 bps) and B adopts the token: a market B has not set up with.
async fn open_market_unset(p: &Pair) -> Market {
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let era = era();
    let vault_id = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    adopt(&p.b, &tkn).await;
    Market { vault_id, era, tkn }
}

/// [`open_market_unset`], and B sets up with the vault before anything else.
pub(super) async fn open_market(p: &Pair) -> Market {
    let m = open_market_unset(p).await;
    set_up(&p.b, &m.vault_id).await;
    m
}

/// B's one-hop trade of `amount_in` ERA for TKN in the market.
pub(super) fn trade_request(p: &Pair, m: &Market, amount_in: u64) -> generated::SofiTradeRequest {
    generated::SofiTradeRequest {
        vault_id: m.vault_id.to_vec(),
        token_in_policy_commit: m.era.to_vec(),
        amount_in_entered: entered(&p.b, &m.era, amount_in),
        min_amount_out_entered: entered(&p.b, &m.tkn, 1),
        token_out_policy_commit: m.tkn.to_vec(),
    }
}

/// The position and its state, as a route reports them.
pub(super) fn position_of(r: &AppResult, route: &str) -> (u64, i32) {
    match payload(r) {
        Payload::SofiPositionResponse(r) => (r.position, r.state),
        other => panic!("{route} answered {other:?}"),
    }
}

/// B's `sofi.resolve`.
pub(super) async fn resolve(p: &Pair) -> (u64, i32) {
    position_of(
        &invoke(
            &p.b,
            "sofi.resolve",
            args(&generated::SofiResolveRequest {}),
        )
        .await,
        "sofi.resolve",
    )
}

/// `d` takes a position through `route` and it resolves Realized, through
/// `sofi.resolve` if the route's own rounds did not get there. The position.
pub(super) async fn realized_through(d: &TestDevice, route: &str, request: Vec<u8>) -> u64 {
    let realized = generated::SofiPositionState::Realized as i32;
    let (position, state) = position_of(&invoke(d, route, request).await, route);
    if state != realized {
        let resolved = position_of(
            &invoke(d, "sofi.resolve", args(&generated::SofiResolveRequest {})).await,
            "sofi.resolve",
        );
        assert_eq!(resolved, (position, realized), "{route} on {}", d.slot);
    }
    // The resolved position's carry is proven and published, as a person sees the trade settle on the phone: what
    // the next step, or a restore, stands on.
    crate::test_support::two_device::carries_settled().await;
    position
}

/// B trades `amount_in` ERA in the market and the position resolves
/// Realized. The position.
pub(super) async fn realized_trade(p: &Pair, m: &Market, amount_in: u64) -> u64 {
    realized_through(&p.b, "sofi.trade", args(&trade_request(p, m, amount_in))).await
}

/// What a device stands on for a resolution, as `sofi_advance` assembles it:
/// its identity, and the conditional position it resolved, if that is what
/// it stands on.
pub(super) fn standing_of(
    d: &TestDevice,
) -> (([u8; 32], [u8; 32]), Option<AdmittedEconomicPosition>) {
    d.enter();
    standing_in(d)
}

/// [`standing_of`] for the device already entered: what it stands on, read in
/// the process it is running.
fn standing_in(d: &TestDevice) -> (([u8; 32], [u8; 32]), Option<AdmittedEconomicPosition>) {
    let admitted = economic_lineage::get_admitted()
        .expect("read admitted")
        .expect("an admitted position");
    // The position this device resolved itself, for Core to read what it
    // selected when a P names it as its parent.
    let parent =
        matches!(admitted, AdmittedEconomicPosition::ResolvedSofi { .. }).then_some(admitted);
    ((d.genesis, d.device_id), parent)
}

pub(super) fn pending_position(d: &TestDevice) -> Option<u64> {
    d.enter();
    d.router()
        .core_sdk
        .device_head()
        .expect("a booted device has a head")
        .pending_economic_admission()
        .map(|pending| pending.economic_position)
}

pub(super) fn admitted_position(d: &TestDevice) -> u64 {
    d.enter();
    economic_lineage::get_admitted_coordinate()
        .expect("read admitted")
        .expect("an admitted position")
        .0
}

pub(super) fn member_name(member: &[u8]) -> String {
    String::from_utf8(member.to_vec()).expect("member ids are UTF-8")
}

/// The values every seat of `cell`'s route past its leader holds there, as
/// each seat's entries decode: what a writer carried past the leader.
pub(super) async fn values_past_the_leader(
    set: &crate::sdk::storage_set::StorageSet,
    cell: &dsm::route_chain::RoutedCell,
) -> Vec<Vec<u8>> {
    let client = SetClient::new(set).expect("a client of the set");
    let held = client.held_at(cell.namespace(), cell.key()).await;
    client
        .members()
        .iter()
        .zip(held)
        .filter(|(member, _)| member.member_id().as_bytes() != cell.route().leader())
        .flat_map(|(member, values)| match values {
            Some(values) => values,
            None => panic!("member {} did not answer", member.member_id()),
        })
        .filter_map(|bytes| RouteEntry::decode(&bytes))
        .map(|entry| entry.value)
        .collect()
}

/// What a leader that runs no check serves: `value` kept as `cell`'s
/// position-0 copy all the same. Nodes are untrusted, so what a key holds is
/// Core's to decide from the bytes alone, whatever a member admits.
async fn plant_at_leader(p: &Pair, cell: &dsm::route_chain::RoutedCell, value: &[u8]) {
    let entry = dsm::route_chain::leader_copy(cell, value);
    p.nodes
        .plant_cell(
            &member_name(cell.route().leader()),
            &entry.namespace,
            &entry.key,
            &entry.encode(),
        )
        .await;
}

/// The head and the admitted economic root of `d` agree about what it holds
/// of each token.
pub(super) fn head_agrees_with_admitted_root(d: &TestDevice, tokens: &[[u8; 32]]) {
    d.enter();
    let head = d.router().core_sdk.device_head().expect("a head");
    let leaves =
        crate::storage::client_db::economic_lineage::load_leaf_cache().expect("the leaf cache");
    let (g, dev) = (head.genesis(), head.devid());
    for token in tokens {
        let key = dsm::economic::keys::balance_key(&g, &dev, token);
        let leaf = leaves
            .iter()
            .find(|(k, ..)| *k == key)
            .expect("the admitted root holds the balance leaf");
        let held = dsm::economic::state::EconomicLeafState::Balance(
            dsm::economic::state::EconomicBalanceState {
                policy_commit: *token,
                amount: head.balance(token),
            },
        );
        assert_eq!(
            (leaf.1, leaf.2.clone()),
            (
                held.leaf_value().expect("a leaf value"),
                held.encode().expect("a canonical leaf state")
            ),
            "the head holds what the admitted root holds"
        );
    }
}

/// SoFi §27–§32 end to end through the routes: a vault is created, a trader
/// sets up with it and trades, and the position resolves Realized with the
/// balances moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_sofi_trade_executes_end_to_end() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    // The vault priced the trade at its reserves: 10 base units of ERA in
    // against 100 of ERA and 1000 of TKN, at 30 bps.
    let out = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the trade");
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200) - 10,
        "the trader paid 10 base units"
    );
    assert_eq!(
        balance(&p.b, &m.tkn),
        out,
        "the trader received what the vault priced"
    );
    head_agrees_with_admitted_root(&p.b, &[m.era, m.tkn]);
}

/// SoFi §31 stages 4 and 5, MR-SOFI-0261: `P`, its preimage and its closure
/// are published, and read back Stored, before anything is exercised. With
/// three of the five members refusing object writes, nothing B publishes can
/// be Stored — three members returning the exact bytes — so B's trade stops
/// there: no transition is made, B's head carries no pending position and
/// its balances have not moved, and no exercise reaches the vault's key. With
/// the members taking writes again, B's next trade completes the one it
/// prepared.
///
/// MUTATION CONTROL: dropping `require_stored` from `publish_gated` turns
/// this red: the trade goes on to its transition over objects no reader can
/// fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_trade_whose_objects_cannot_be_stored_stops_before_its_transition() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (era, tkn) = (balance(&p.b, &m.era), balance(&p.b, &m.tkn));
    let position = admitted_position(&p.b);
    let (own, parents) = standing_of(&p.b);
    let chain = VerifierContext::new(&set, Some(own), parents.as_ref())
        .expect("a verifier")
        .verifier()
        .chain(&m.vault_id)
        .expect("the vault's chain");
    let Some((.., head)) = chain.head() else {
        panic!("the vault has a head");
    };

    let refusing: Vec<String> = p
        .nodes
        .nodes
        .iter()
        .take(3)
        .map(|node| node.member_id.clone())
        .collect();
    p.nodes.refuse_object_writes(&refusing).await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert!(!r.success, "the trade is not made");
    let Some(why) = r.error_message.clone() else {
        panic!("a refusal says why");
    };
    assert!(
        why.contains("not Stored yet"),
        "stopped at durability: {why}"
    );
    assert_eq!(pending_position(&p.b), None, "no transition was made");
    assert_eq!(admitted_position(&p.b), position);
    assert_eq!((balance(&p.b, &m.era), balance(&p.b, &m.tkn)), (era, tkn));
    p.b.enter();
    let key = VerifierContext::new(&set, None, None)
        .expect("a verifier")
        .verifier()
        .read_attempt_cell(&m.vault_id, &head, 0)
        .expect("read");
    assert!(
        !matches!(&key, Ok(read) if read.exercise().is_some()),
        "no exercise reached the vault's key: {key:?}"
    );

    // With the members taking writes again, B's next trade completes the
    // fulfillment it prepared and froze (SA-71), and only that one moves.
    p.nodes.accept_object_writes(&refusing).await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 7))).await;
    assert!(
        r.error_message
            .as_deref()
            .is_some_and(|why| why.contains("prepared fulfillment")),
        "{:?}",
        r.error_message
    );
    assert_eq!(admitted_position(&p.b), position + 1);
    assert_eq!(
        balance(&p.b, &m.era),
        era - 10,
        "the prepared trade, once Stored"
    );
}

/// SA-71. A trader that signed and published a fulfillment, and stopped
/// before its transition, completes that fulfillment when it trades again:
/// it signs no second fulfillment against the same parent. The position
/// registers the fulfillment it prepared, the trade asked for in that call is
/// not made, and only the prepared trade moved its balances.
/// MUTATION CONTROL: drafting anew past a prepared fulfillment turns this
/// red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_fulfillment_prepared_and_published_is_completed_never_signed_again() {
    use crate::sdk::sofi_flow::{draft_trade, prepare_fulfillment, prepared_fulfillment, Prepared};
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let era_before = balance(&p.b, &m.era);
    let position = admitted_position(&p.b);
    let q = position + 1;

    // B prepares and publishes a trade of 10, and stops before its
    // transition: the head has not moved.
    p.b.enter();
    let (.., parent) = economic_lineage::get_admitted_coordinate()
        .expect("read admitted")
        .expect("an admitted position");
    let prepared_id = {
        let core = &p.b.router().core_sdk;
        let accepted = dsm::sofi::resolve::AcceptedGeneses::default();
        let kept = crate::sdk::sofi_reads::KeptReadings::default();
        let standing = crate::sdk::sofi_flow::standing(core).expect("B's standing");
        let verifying = standing
            .context_kept(&set, &accepted, &kept)
            .expect("a verifier");
        let intent = crate::sdk::sofi_flow::TradeIntent {
            vault_ids: vec![m.vault_id],
            token_in_policy_commit: m.era,
            token_out_policy_commit: m.tkn,
            amount_in: 10,
            min_amount_out: 1,
        };
        let draft = draft_trade(core, &set, &intent, &standing, &verifying.verifier())
            .await
            .expect("a draft");
        let Prepared::Published(prepared, _) = prepare_fulfillment(
            &set,
            &verifying,
            draft,
            &crate::sdk::vault_proof_io::PositionTurn::take().await,
        )
        .await
        .expect("prepared") else {
            panic!("the vault moved under a test that trades alone");
        };
        derive::fulfillment_id(&prepared.fulfillment().expect("its fulfillment").body)
    };
    assert_eq!(pending_position(&p.b), None, "the transition was not made");

    // Asked for another trade, B completes the one it prepared instead.
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 7))).await;
    assert!(!r.success, "the trade asked for in this call is not made");
    assert!(
        r.error_message
            .as_deref()
            .is_some_and(|why| why.contains("prepared fulfillment")),
        "{:?}",
        r.error_message
    );
    assert_eq!(admitted_position(&p.b), q, "the prepared position resolved");
    assert_eq!(
        balance(&p.b, &m.era),
        era_before - 10,
        "only the prepared trade moved B's ERA"
    );
    p.b.enter();
    let still = prepared_fulfillment(position, &parent)
        .expect("read back")
        .expect("the prepared fulfillment stays frozen");
    assert_eq!(
        derive::fulfillment_id(&still.fulfillment().expect("one fulfillment").body),
        prepared_id,
        "one fulfillment against that parent, the prepared one"
    );
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let registration = ctx
        .verifier()
        .read_registration(&p.b.genesis, &p.b.device_id, q, &parent)
        .expect("read")
        .expect("decided");
    match registration.registration() {
        Registration::Registered(signed) => assert_eq!(
            derive::fulfillment_id(&signed.body),
            prepared_id,
            "position {q} registers the prepared fulfillment"
        ),
        other => panic!("position {q} is not registered: {other:?}"),
    }
}

/// MR-SOFI-0241, SoFi Amendment S14: a vault key held final by an exercise
/// whose fulfillment can never register — another claim of the trader's own
/// took its position first — is skipped on that fact alone. The walk reads the key's
/// cell and the trader's position pair, and asks for none of the exercise's
/// validation evidence; the next key is live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_key_whose_fulfillment_can_never_register_is_skipped_without_its_evidence() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (q, root, pair) = trade_whose_position_is_taken(&p, &m, &set).await;

    // A, the vault's owner, walks the vault's first parent.
    let (own, parents) = standing_of(&p.a);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let chain = verifier.chain(&m.vault_id).expect("the vault's chain");
    let r0 = genesis_root_of(&verifier, &m.vault_id);
    let held = verifier
        .read_attempt_cell(&m.vault_id, &r0, 0)
        .expect("read")
        .expect("decided");
    let exercise = held
        .exercise()
        .cloned()
        .expect("B's exercise holds the vault's first key");
    assert_eq!(
        held.fact(),
        CellFact::Held {
            id: exercise.fulfillment_id(),
            state: ChainState::Final,
        }
    );
    let registration = verifier
        .read_registration(&p.b.genesis, &p.b.device_id, q, &root)
        .expect("read")
        .expect("decided");
    assert!(
        matches!(
            registration.registration(),
            dsm::sofi::registration::Registration::NeverRegistered { .. }
        ),
        "B's fulfillment can never register: {:?}",
        registration.registration()
    );

    // The walk below runs cold: no judgement, no kept read and no read of
    // this context stands in for anything it needs. Only what the skip
    // itself stands on is read.
    crate::sdk::sofi_reads::forget_judgements();
    crate::sdk::final_reads::forget_everything();
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let chains = BTreeMap::from([(m.vault_id, chain)]);
    let cold = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a cold verifier");
    let walked = cold
        .verifier()
        .walk_parent(&chains, &m.vault_id, &r0, 0, WALK_BUDGET)
        .expect("the walk");
    assert_eq!(walked.outcome, WalkOutcome::Unresolved { attempt: 1 });
    assert_eq!(walked.not_established, None);

    // What the walk asked the nodes for: the vault's first two keys, B's
    // position pair, the chains that decide them, and the precommit the
    // registration read names — never the exercise's validation evidence.
    let path = |key: &[u8; 32]| crate::util::text_id::encode_base32_crockford(key);
    let cells = [
        *attempt_cell(&set, &m.vault_id, &r0, 0)
            .expect("the first key")
            .routed()
            .key(),
        *attempt_cell(&set, &m.vault_id, &r0, 1)
            .expect("the next key")
            .routed()
            .key(),
        *pair.fulfillment().key(),
        *pair.root().routed().key(),
    ]
    .map(|key| format!("GET /api/v2/cell/{}", path(&key)));
    let precommit = Publication::Precommit(exercise.precommit())
        .address()
        .expect("P's address");
    let precommit_read = format!("GET /api/v2/immutable/{}", path(&precommit));
    let mut indexes = std::collections::BTreeSet::new();
    for node in &p.nodes.nodes {
        for request in node.requests() {
            if request.starts_with("GET /api/v2/index/") {
                indexes.insert(request);
            } else {
                assert!(
                    cells.contains(&request)
                        || request == precommit_read
                        || request.contains("/api/v2/bytecommit/")
                        || request == "GET /api/v2/health",
                    "{} was asked for more than the key, the pair and P: {request}; the key, the next key and the pair are {cells:?}",
                    node.member_id
                );
            }
        }
    }
    assert!(indexes.len() <= 1, "one index read, P's: {indexes:?}");
}

/// A key a walk skipped is not judged again by the process. B's trade holds
/// the vault's first key finally, and its fulfillment can never register.
/// A's first walk of the vault judges that key Skipped and keeps the
/// judgement; a later walk, through a context of its own as every quote and
/// every `sofi.vaults` builds one, reads the key's cell and stands on the
/// judgement: it reads nothing about B's exercise, and reaches the same
/// chain and the same walk as one that judges the key afresh. The next key,
/// open, is read live every time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_skipped_key_is_judged_once_by_the_process() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    trade_whose_position_is_taken(&p, &m, &set).await;
    let (own, parents) = standing_of(&p.a);
    let walk_head = || {
        let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
        let verifier = ctx.verifier();
        let chain = verifier.chain(&m.vault_id).expect("the vault's chain");
        let r0 = genesis_root_of(&verifier, &m.vault_id);
        let roots = (r0, chain.head());
        let chains = BTreeMap::from([(m.vault_id, chain)]);
        let walked = verifier
            .walk_parent(&chains, &m.vault_id, &r0, 0, WALK_BUDGET)
            .expect("the walk");
        (roots, walked.outcome, walked.walk, walked.not_established)
    };
    let open_key = |r0: &[u8; 32]| {
        format!(
            "GET /api/v2/cell/{}",
            crate::util::text_id::encode_base32_crockford(
                attempt_cell(&set, &m.vault_id, r0, 1)
                    .expect("the next key")
                    .routed()
                    .key()
            )
        )
    };
    let genesis_scan = format!(
        "GET /api/v2/index/{}",
        crate::util::text_id::encode_base32_crockford(&dsm::sofi::derive::vault_genesis_locator(
            &m.vault_id
        ))
    );

    crate::sdk::sofi_reads::forget_judgements();
    let judged = walk_head();
    assert_eq!(judged.1, WalkOutcome::Unresolved { attempt: 1 });
    assert_eq!(
        crate::sdk::sofi_reads::judgements_kept(),
        1,
        "the skipped key's judgement is kept, and nothing else"
    );

    // A walk, and every request it made: of the head through a context of
    // its own, as the next quote makes it.
    let walk_asking = || {
        for node in &p.nodes.nodes {
            node.forget_requests();
        }
        let walked = walk_head();
        let asked: Vec<String> = p.nodes.nodes.iter().flat_map(|n| n.requests()).collect();
        (walked, asked)
    };
    let (again, kept) = walk_asking();
    assert_eq!(
        again, judged,
        "the kept judgement walks as the fresh one did"
    );
    assert!(
        kept.contains(&open_key(&judged.0 .0)),
        "the open key is read again"
    );
    assert!(
        !kept.iter().any(|r| r.starts_with(&genesis_scan)),
        "the vault's genesis is kept, never scanned again (SoFi Amendment S43)"
    );

    crate::sdk::sofi_reads::forget_judgements();
    let (fresh, judging) = walk_asking();
    assert_eq!(
        fresh, judged,
        "a walk that judges the key afresh reaches the same"
    );
    assert!(
        kept.len() < judging.len(),
        "standing on the judgement reads less than judging the key afresh ({} requests; afresh, \
         {})",
        kept.len(),
        judging.len()
    );
}

/// Only a skip is kept. B's trade realized and consumed the vault's first
/// key; a walk of the vault's first parent classifies that key Consumed, and
/// keeps no judgement of it: every walk judges a consumption again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_consumed_key_is_judged_again_by_every_walk() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (own, parents) = standing_of(&p.a);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let chain = verifier.chain(&m.vault_id).expect("the vault's chain");
    let r0 = genesis_root_of(&verifier, &m.vault_id);
    let chains = BTreeMap::from([(m.vault_id, chain)]);
    crate::sdk::sofi_reads::forget_judgements();
    let walked = verifier
        .walk_parent(&chains, &m.vault_id, &r0, 0, WALK_BUDGET)
        .expect("the walk");
    assert_eq!(walked.outcome, WalkOutcome::Consumed { attempt: 0 });
    assert_eq!(
        crate::sdk::sofi_reads::judgements_kept(),
        0,
        "a consumption is not kept"
    );
}

/// B trades in `m` after its own claim of another fulfillment took its next
/// position. B's writer puts its pair at the pair's leader, finds that claim
/// first at `K_root(q)` there, and carries nothing of the pair further (SoFi
/// §17.4, Amendment S44), so the trade stops there; B then writes `F` and its
/// exercise itself, past its own flow. B's
/// exercise holds the vault's first key finally, and its fulfillment can
/// never register. The position, the root B admitted below it, and its
/// position pair.
async fn trade_whose_position_is_taken(
    p: &Pair,
    m: &Market,
    set: &crate::sdk::storage_set::StorageSet,
) -> (u64, [u8; 32], dsm::sofi::registration::PositionCells) {
    // B's own claim of another fulfillment takes B's next position before B
    // trades. Only B can sign a claim that occupies its cell (DSM Amendment
    // A10, SoFi Amendment S20).
    let q = admitted_position(&p.b) + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's next position pair");
    let rival = claim_of_another_fulfillment(p, q, &root);
    let taken = crate::sdk::route_seats::write_recorded(
        set,
        pair.root().routed(),
        &pair.root().keeps(),
        &rival,
    )
    .await
    .expect("the claim is written along its route");
    assert_eq!(
        taken.leader(),
        crate::sdk::route_seats::AtLeader::Link,
        "the rival claim holds B's root cell"
    );

    // B trades: its writer finds the rival first at K_root(q)'s leader, and
    // the pair goes no further than that leader.
    let stopped = invoke(&p.b, "sofi.trade", args(&trade_request(p, m, 10))).await;
    assert!(!stopped.success, "the trade stops at its taken position");
    let why = stopped.error_message.clone().expect("a reason");
    assert!(
        why.contains("first at the leader of the position's pair"),
        "{why}"
    );
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(set, Some(own), parents.as_ref()).expect("a verifier");
    let read = ctx
        .verifier()
        .read_registration(&p.b.genesis, &p.b.device_id, q, &root)
        .expect("read")
        .expect("decided");
    // What is accepted is the authority, not what the leader stores (owner,
    // 2026-12-07: "The raw storage representation is not the authority."):
    // B's bytes may sit at the pair's leader behind the rival's claim, and
    // B's fulfillment never registers at q all the same.
    assert!(
        matches!(
            read.registration(),
            Registration::RootTaken { .. } | Registration::NeverRegistered { .. }
        ),
        "B's fulfillment never registers at q: {:?}",
        read.registration()
    );
    // Core's reading of K_root(q) from every seat: a claim final there is
    // the rival's and no other.
    let seats = crate::sdk::route_seats::NodeSeats::new(set).expect("the set's seats");
    let evidence =
        crate::sdk::route_seats::read_cell(&seats, pair.root().routed(), &pair.root().keeps())
            .await;
    match dsm::economic::register::read_root_cell(pair.root(), &evidence).expect("decided") {
        dsm::route_chain::CellReading::Held {
            value,
            state: dsm::route_chain::ChainState::Final,
            ..
        } => assert_eq!(
            value, rival,
            "the only claim final at K_root(q) is the rival's"
        ),
        dsm::route_chain::CellReading::Held { .. } | dsm::route_chain::CellReading::Open => {}
    }
    assert_eq!(admitted_position(&p.b), q - 1, "B admitted nothing at q");
    // The losing writer carried none of its pair past the leader.
    assert!(
        values_past_the_leader(set, pair.fulfillment())
            .await
            .is_empty(),
        "no seat past K_ful(q)'s leader holds anything of B's"
    );
    assert!(
        values_past_the_leader(set, pair.root().routed())
            .await
            .iter()
            .all(|value| *value == rival),
        "past K_root(q)'s leader, the seats hold the rival's claim alone"
    );

    // Past its own flow, B writes F and its exercise itself.
    write_past_its_own_flow(p, set, &pair, PairPart::Fulfillment).await;
    (q, root, pair)
}

/// What `K_root(q)` holds for `fulfillment`, signed as `signature`: `F` and
/// the `P` it names (SoFi Amendment S40).
fn held_claim(
    precommit: &TraderPrecommitBody,
    fulfillment: &TraderFulfillmentBody,
    signature: &[u8],
) -> Vec<u8> {
    let f_bytes = Publication::Fulfillment {
        body: fulfillment,
        signature,
    }
    .object_bytes()
    .expect("an F envelope");
    dsm::sofi::wire::AuthorizedSofiResolutionClaim::new(f_bytes, precommit.encode())
        .expect("F and P fit K_root")
        .encode()
}

/// B's own claim at position `q` of a trade other than any it makes, over
/// the root `root` it admitted below `q`: only B's signed `F` authorizes a
/// claim that occupies its `K_root(q)` (DSM Amendment A10, SoFi Amendments
/// S20 and S40).
fn claim_of_another_fulfillment(p: &Pair, q: u64, root: &[u8; 32]) -> Vec<u8> {
    p.b.enter();
    let (pk, sk) = crate::sdk::signing_authority::current_keypair().expect("B's AK");
    let att_a = crate::sdk::signing_authority::current_att_a().expect("B's AttA");
    let alg = dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F;
    let vault = [0x74; 32];
    let precommit = TraderPrecommitBody::new(
        p.b.genesis,
        p.b.device_id,
        q - 1,
        dsm::sofi::wire::ParentClaimRef::SingleRoot {
            claim_ref: [0x76; 32],
        },
        [0x75; 32],
        vec![PrecommitLeg {
            vault_id: vault,
            parent_root: [0x73; 32],
            setup_ref: [0x72; 32],
        }],
        [0x78; 32],
        *root,
        [0x71; 32],
        alg,
        &pk,
    )
    .expect("B's other P");
    let fulfillment = TraderFulfillmentBody::new(
        derive::precommit_id(&precommit),
        vec![[0x77; 32]],
        vec![AttemptEntry {
            vault_id: vault,
            attempt: 0,
        }],
        q,
        alg,
        &pk,
        att_a,
    )
    .expect("B's other F");
    let signature =
        dsm::crypto::sphincs::sphincs_sign(&sk, &derive::fulfillment_signing_digest(&fulfillment))
            .expect("B signs its own F");
    held_claim(&precommit, &fulfillment, &signature)
}

/// What of B's position pair B writes itself.
enum PairPart {
    /// `F` at `K_ful(q)`.
    Fulfillment,
    /// B's `F` and `P` at `K_root(q)`.
    Claim,
    /// Nothing: B withholds its pair.
    Withheld,
}

/// `d`'s pending trade as storage holds it: its `F`, what `K_root(q)` holds
/// for it (`F` and its `P`), and the exercise built from the objects the
/// trade published.
pub(super) struct PendingTrade {
    fulfillment: dsm::sofi::publication::Signed<TraderFulfillmentBody>,
    pub(super) claim: Vec<u8>,
    pub(super) exercise: SofiExercise,
}

/// Read `d`'s pending trade back from storage and build its exercise, as
/// `d`'s own stage 8 builds it.
pub(super) async fn pending_trade(
    d: &TestDevice,
    set: &crate::sdk::storage_set::StorageSet,
) -> PendingTrade {
    d.enter();
    let head = d
        .router()
        .core_sdk
        .device_head()
        .expect("the device's head");
    let fulfillment_id = match head
        .pending_economic_admission()
        .map(|pending| pending.kind)
    {
        Some(dsm::economic::admission::PendingAdmissionKind::SofiFulfillment {
            fulfillment_id,
        }) => fulfillment_id,
        other => panic!("the pending admission is a fulfillment: {other:?}"),
    };
    let fulfillment = match crate::sdk::sofi_publish::fetch_fulfillment(set, &fulfillment_id)
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("F is stored under its id: {other:?}"),
    };
    let precommit = match fetch_precommit(set, fulfillment.body.precommit_id())
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("P is stored under its id: {other:?}"),
    };
    let preimage = match fetch_preimage(set, precommit.external_commitment())
        .await
        .expect("read")
    {
        Resolved::Kept(preimage) => preimage,
        other => panic!("P(E) is stored under its locator: {other:?}"),
    };
    let own_objects = crate::sdk::sofi_advance::own_closure_objects(set, &precommit, &preimage)
        .await
        .expect("the trader's own closure objects");
    let request = crate::sdk::sofi_register::InstallRequest {
        precommit: &precommit,
        preimage: &preimage,
        fulfillment: &fulfillment.body,
        fulfillment_signature: &fulfillment.signature,
        own_objects: &own_objects,
    };
    let (own, parents) = standing_of(d);
    let ctx = VerifierContext::new(set, Some(own), parents.as_ref()).expect("a verifier");
    let evidence = match ctx
        .verifier()
        .acquire_conformance_evidence(&request.objects())
        .expect("acquire")
    {
        dsm::sofi::resolve::Acquired::Complete(evidence) => evidence,
        dsm::sofi::resolve::Acquired::Exhausted(..) => {
            panic!("the conformance evidence is published, and some of it was not found")
        }
    };
    d.enter();
    let claim = held_claim(&precommit, &fulfillment.body, &fulfillment.signature);
    let records = crate::sdk::sofi_advance::leg_records(&ctx.verifier(), &request.objects())
        .expect("each leg's proof");
    let exercise =
        dsm::sofi::exercise::exercise_from_objects(&request.objects(), &evidence, records)
            .expect("the trader's exercise");
    PendingTrade {
        fulfillment,
        claim,
        exercise,
    }
}

/// B's pending trade stopped at its install: another value is first at the
/// leader of one of its pair's cells, so B's writer put nothing of the pair
/// and wrote no exercise (storage spec §9 route chains, rule 5; SoFi §17.4),
/// or the pair's leader refused the pair. B then writes, past its own flow,
/// `part` of its pair and its exercise at every leg's key, built from the
/// objects its trade published: what a trader that bypasses its own writer
/// can put, and what every reader must judge.
async fn write_past_its_own_flow(
    p: &Pair,
    set: &crate::sdk::storage_set::StorageSet,
    pair: &dsm::sofi::registration::PositionCells,
    part: PairPart,
) {
    let PendingTrade {
        fulfillment,
        claim,
        exercise,
    } = pending_trade(&p.b, set).await;
    // The half of the pair B writes, by its cell's own rule.
    match part {
        PairPart::Fulfillment => {
            let f_bytes = Publication::Fulfillment {
                body: &fulfillment.body,
                signature: &fulfillment.signature,
            }
            .object_bytes()
            .expect("F's envelope");
            // K_ful's write carries B's genesis, which F does not (A41).
            let written = crate::sdk::route_seats::write_recorded_proven(
                set,
                pair.fulfillment(),
                &pair.keeps_fulfillment(),
                &f_bytes,
                &p.b.genesis,
            )
            .await
            .expect("the write runs to its end");
            assert_eq!(
                written.leader(),
                crate::sdk::route_seats::AtLeader::Link,
                "K_ful(q) takes B's F"
            );
        }
        PairPart::Claim => {
            let written = crate::sdk::route_seats::write_recorded(
                set,
                pair.root().routed(),
                &pair.root().keeps(),
                &claim,
            )
            .await
            .expect("the nodes keep whatever they are given");
            assert_eq!(
                written.leader(),
                crate::sdk::route_seats::AtLeader::Link,
                "K_root(q) takes B's C_q"
            );
        }
        PairPart::Withheld => {}
    }
    let recognized = recognize_exercise(&exercise.encode()).expect("Core recognizes it");
    let legs = write_exercise(set, &exercise, &recognized)
        .await
        .expect("any party may write an exercise");
    assert!(
        legs.iter()
            .all(|leg| leg.leader == crate::sdk::route_seats::AtLeader::Link),
        "{legs:?}"
    );
}

/// MR-STOR-0134, the economic admission's race for its root cell. B's own
/// claim of another fulfillment is first at the leader of B's next root cell
/// when B pays A. B's writer finds the cell taken at its leader and carries
/// nothing of its own claim past it, and the payment reports the position
/// held by that claim: lost, never a leader to retry. The lost payment is
/// accepted nowhere: it registers nothing, moves no balance and advances
/// neither chain (owner, 2026-12-07: "The raw storage representation is not
/// the authority."). The payment's step was staged, never committed: the
/// debit commits only once the position is final (owner, 2026-12-07: "the
/// debit becomes committed only when the existing DSM settlement conditions
/// authorize it"), and the lost position discards it and releases the
/// admission ("The failed admission must be released so subsequent payments
/// can proceed"). The report is the send's history row, marked failed with
/// the reason. B's next payment is held by nothing of the lost one: it runs
/// to its own admission, which B's own claim, conditional on a fulfillment
/// that never resolves, still answers at q, and it too moves nothing.
/// MUTATION CONTROL: reading another claim first at the leader as an open
/// cell carries B's claim along the route; this turns red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_at_a_position_another_claim_holds_is_lost_and_puts_nothing() {
    let p = Pair::boot(500, 200).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let q = admitted_position(&p.b) + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's next position pair");
    let rival = claim_of_another_fulfillment(&p, q, &root);
    let rival_write = crate::sdk::route_seats::write_recorded(
        &set,
        pair.root().routed(),
        &pair.root().keeps(),
        &rival,
    )
    .await
    .expect("the claim is written along its route");
    assert_eq!(
        rival_write.leader(),
        crate::sdk::route_seats::AtLeader::Link
    );
    let a_position = admitted_position(&p.a);

    let sent = p.b.send(&p.a, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let why =
        p.b.failed_send_reason()
            .expect("the payment lands at no position, and its row says so");
    assert!(why.contains(&format!("position {q} is held by")), "{why}");
    assert!(
        values_past_the_leader(&set, pair.root().routed())
            .await
            .iter()
            .all(|value| *value == rival),
        "B's claim goes no further than its root cell's leader"
    );
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    assert_eq!(
        p.a.era_balance(),
        crate::economic_fixtures::whole_era(500),
        "nothing of a payment that cannot land reaches the payee"
    );
    assert_eq!(
        p.b.era_balance(),
        crate::economic_fixtures::whole_era(200),
        "the payer keeps what a payment that cannot land would have moved"
    );
    assert_eq!(admitted_position(&p.b), q - 1, "B admitted nothing at q");
    assert_eq!(admitted_position(&p.a), a_position, "A admitted nothing");

    // The lost payment is released: B holds no admission and no staged
    // step, and its next payment is held by nothing of it.
    assert!(!p.b.admission_held(), "the lost admission is released");
    p.b.enter();
    let b_devid =
        p.b.router()
            .core_sdk
            .device_head()
            .expect("B's head")
            .devid();
    assert!(
        crate::storage::client_db::staged_advance::get(&b_devid)
            .expect("read the staged step")
            .is_none(),
        "the lost payment's step is discarded"
    );
    let again = p.b.send(&p.a, 5).await;
    assert!(again.success, "{:?}", again.error_message);
    // Its admission ran and found q held; it too is released. The two
    // payments share their parent, so one history row reports both.
    let why =
        p.b.failed_send_reason()
            .expect("the next payment lands at no position either, and its row says so");
    assert!(why.contains(&format!("position {q} is held by")), "{why}");
    assert!(
        !p.b.admission_held(),
        "the next payment's admission is released too"
    );
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    assert_eq!(p.a.era_balance(), crate::economic_fixtures::whole_era(500));
    assert_eq!(p.b.era_balance(), crate::economic_fixtures::whole_era(200));
    assert_eq!(admitted_position(&p.b), q - 1);
    assert_eq!(admitted_position(&p.a), a_position);
}

/// A trader who has traded can still pay (P15-9). B's history holds a SoFi
/// position, realized; B then pays A ordinary ERA, and A accepts it. A's walk
/// of B's lineage passes the resolved SoFi position on Core's own verdict of
/// the exercise, and the payment's source is B's later single-root position,
/// not the SoFi position (the owner's 2026-09-18 ruling).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_trader_who_has_traded_can_pay() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    let a_before = p.a.era_balance();
    let b_before = p.b.era_balance();
    let sent = p.b.send(&p.a, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    assert_eq!(p.b.era_balance(), b_before - 5, "the trader paid");
    assert_eq!(
        p.a.era_balance(),
        a_before + 5,
        "the payee accepted the payment"
    );
}

/// MR-SOFI-0260: a producer stops drafting a route Core's validation refuses.
/// Through the production builders, B prices ERA→TKN→TKB at both vaults'
/// walked heads and drafts the route with `draft_route`, as `draft_trade`
/// does, except that the second hop takes one unit of TKN less than the first
/// hop gives. The planner never builds that route; the producer's gate must
/// still stop it. `check_draft`, over evidence acquired for the draft, answers
/// `RouteDoesNotChain` at hop 1, and nothing is published or advanced. The
/// same composition with the hops chaining passes the gate, so the refusal is
/// the link's.
///
/// MUTATION CONTROL: `validate` without its hop-to-hop link check turns this
/// red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_producer_refuses_a_route_that_does_not_chain() {
    use crate::sdk::sofi_flow::{
        context, own_setup_ref, price_hop, relationship_base, standing, trader_core, vault_at_head,
        vault_core,
    };
    use crate::sdk::sofi_sdk::{check_draft, draft_route, BuildError};
    use dsm::sofi::resolve::Acquired;
    use dsm::sofi::validation::Invalid;

    let p = Pair::boot(500, 200).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let tkb = create_token(&p.a, "TKB", 10_000).await;
    let first = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    let second = create_vault(&p.a, (tkn, 1_000), (tkb, 1_000)).await;
    for token in [&tkn, &tkb] {
        adopt(&p.b, token).await;
    }
    set_up(&p.b, &first).await;
    set_up(&p.b, &second).await;
    let position = admitted_position(&p.b);
    let set = canonical_set(NETWORK).expect("the pinned set");

    p.b.enter();
    let core = &p.b.router().core_sdk;
    let accepted = dsm::sofi::resolve::AcceptedGeneses::default();
    let kept = crate::sdk::sofi_reads::KeptReadings::default();
    let standing = standing(core).expect("B's standing");
    let verifying = standing
        .context_kept(&set, &accepted, &kept)
        .expect("a verifier");
    let verifier = verifying.verifier();
    let (one, ..) = vault_at_head(&set, &verifier, &first)
        .await
        .expect("the first vault's head");
    let (two, ..) = vault_at_head(&set, &verifier, &second)
        .await
        .expect("the second vault's head");
    let public_key = crate::sdk::signing_authority::current_public_key().expect("B's public key");

    let ref_one = own_setup_ref(&set, &standing.genesis, &standing.device_id, &first)
        .await
        .expect("B's setup with the first vault");
    let ref_two = own_setup_ref(&set, &standing.genesis, &standing.device_id, &second)
        .await
        .expect("B's setup with the second vault");
    let base_one = relationship_base(&standing, &first).expect("a base");
    let base_two = relationship_base(&standing, &second).expect("a base");
    let (hop_one, post_one) = price_hop(&one, era, 10, ref_one, 0).expect("hop 0 priced");

    // The route through both heads, its second hop taking `second_in` TKN,
    // assembled as `draft_trade` assembles it.
    let draft_with = |second_in: u64| {
        let (hop_two, post_two) =
            price_hop(&two, tkn, second_in, ref_two, 1).expect("hop 1 priced");
        let cores = vec![
            vault_core(&standing, &one, &post_one, base_one).expect("V° of the first"),
            vault_core(&standing, &two, &post_two, base_two).expect("V° of the second"),
        ];
        let trader = trader_core(
            &standing,
            &[(tkb, hop_two.amount_out, 0), (era, 0, 10)],
            &[(first, base_one), (second, base_two)],
        )
        .expect("T°");
        let ctx = context(&standing, &set, &public_key, trader).expect("the context");
        draft_route(vec![hop_one, hop_two], cores, &ctx, &standing.local)
            .expect("the producer assembles the route")
    };
    // The producer's gate over evidence acquired for the draft (stage 3).
    let checked = |draft: crate::sdk::sofi_sdk::UncheckedDraft| {
        let evidence = match verifier
            .acquire_evidence(draft.precommit(), draft.preimage(), &draft.carried())
            .expect("the evidence reads")
        {
            Acquired::Complete(evidence) => evidence,
            Acquired::Exhausted(missing) => panic!("evidence not in hand: {missing:?}"),
        };
        check_draft(draft, &evidence).map(|draft| draft.precommit_id())
    };

    let chaining = draft_with(hop_one.amount_out);
    let chaining_id = derive::precommit_id(chaining.precommit());
    assert_eq!(
        checked(chaining),
        Ok(chaining_id),
        "the route whose hops chain passes the producer's gate"
    );
    assert_eq!(
        checked(draft_with(hop_one.amount_out - 1)),
        Err(BuildError::StaticallyInvalid(Invalid::RouteDoesNotChain {
            hop: 1
        })),
        "hop 1 takes less than hop 0 gives"
    );
    assert_eq!(pending_position(&p.b), None, "nothing was advanced");
    assert_eq!(admitted_position(&p.b), position);
}

/// SoFi §2.1, MR-SOFI-0037: the producer's tree is Core's. B's leaf cache is
/// rewritten so its ERA row holds more than B's admitted root does, with the
/// row's key, value and bytes agreeing with each other. B's send is refused
/// before anything is built: no pending position, the admitted position and
/// the balance where they were.
///
/// MUTATION CONTROL: `tree_of_rows` without its root check turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_send_from_a_leaf_cache_its_admitted_root_does_not_hold_builds_nothing() {
    let p = Pair::boot(500, 200).await;
    let position = admitted_position(&p.b);
    let before = p.b.era_balance();
    p.b.enter();
    let era = dsm::core::token::builtin_policy_commit_for_token("ERA").expect("ERA policy");
    let rows = economic_lineage::load_leaf_cache().expect("the leaf cache");
    let (key, held) = rows
        .iter()
        .find_map(
            |(key, _, ccb)| match dsm::economic::decode::decode_leaf_state(ccb) {
                Ok(dsm::economic::state::EconomicLeafState::Balance(b))
                    if b.policy_commit == era =>
                {
                    Some((*key, b.amount))
                }
                _ => None,
            },
        )
        .expect("B's admitted root holds its ERA");
    let inflated = dsm::economic::state::EconomicLeafState::Balance(
        dsm::economic::state::EconomicBalanceState::new(era, held + 1_000_000).expect("a balance"),
    );
    {
        let binding = crate::storage::client_db::get_connection().expect("the store");
        let conn = binding.lock().expect("the store is not poisoned");
        let changed = conn
            .execute(
                "UPDATE economic_leaf_cache SET leaf_value = ?1, state_ccb = ?2 WHERE leaf_key = ?3",
                rusqlite::params![
                    inflated.leaf_value().expect("a value").as_slice(),
                    inflated.encode().expect("bytes"),
                    key.as_slice()
                ],
            )
            .expect("the row rewritten");
        assert_eq!(changed, 1);
    }

    let sent = p.b.send(&p.a, 5).await;
    assert!(
        !sent.success,
        "a send built on a balance the root does not hold"
    );
    assert!(
        sent.error_message
            .as_deref()
            .is_some_and(|why| why.contains("leaf cache does not recompute the root")),
        "{:?}",
        sent.error_message
    );
    assert_eq!(pending_position(&p.b), None, "nothing was advanced");
    assert_eq!(admitted_position(&p.b), position);
    assert_eq!(p.b.era_balance(), before);
}

/// MR-SOFI-0346 (owner ruling 2026-09-30): resolving another trader's
/// position reads only that trader's position, its predecessor and the
/// accepted claim at each setup position `P`'s legs name (DSM Amendment A14).
/// B sets up with the vault and pays A; B then trades and pays A again, and
/// A's acceptance resolves B's SoFi position on the way. A asks no member for
/// any of B's root cells before the trade but the position the setup names,
/// the one before the step that carries it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn resolving_another_traders_position_reads_only_that_position() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let setup_names = admitted_position(&p.b) - 1;
    let paid = |label: &'static str| {
        let (a, b) = (&p.a, &p.b);
        async move {
            let sent = b.send(a, 5).await;
            assert!(sent.success, "{label}: {:?}", sent.error_message);
            let a_sync = a.sync().await;
            assert!(a_sync.errors.is_empty(), "{label}: {:?}", a_sync.errors);
            let b_sync = b.sync().await;
            assert!(b_sync.errors.is_empty(), "{label}: {:?}", b_sync.errors);
        }
    };
    paid("the first payment").await;
    let before_the_trade = admitted_position(&p.b);
    let a_before = p.a.era_balance();

    realized_trade(&p, &m, 10).await;
    let sent = p.b.send(&p.a, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let a_sync = p.a.sync().await;
    assert!(a_sync.errors.is_empty(), "{:?}", a_sync.errors);
    assert_eq!(p.a.era_balance(), a_before + 5, "A accepted B's payment");

    let cell_reads: Vec<String> = p
        .nodes
        .nodes
        .iter()
        .flat_map(|node| node.requests())
        .filter(|request| request.starts_with("GET /api/v2/cell/"))
        .collect();
    let latest = admitted_position(&p.b);
    let read_positions: Vec<u64> = (1..=latest)
        .filter(|position| {
            let key = dsm::economic::register::economic_root_register_key(
                &p.b.genesis,
                &p.b.device_id,
                *position,
            );
            let named = crate::util::text_id::encode_base32_crockford(&key);
            cell_reads.iter().any(|request| request.ends_with(&named))
        })
        .collect();
    for position in &read_positions {
        assert!(
            *position >= before_the_trade || *position == setup_names,
            "A read B's root cell at position {position}, before {before_the_trade}, the trade's \
             predecessor (the setup names {setup_names}); B's root cells A read: \
             {read_positions:?}"
        );
    }
}

/// B's own exercise re-aimed at the vault's next generation: `P` names the
/// next parent root, `F` names `attempt` there, the witnesses derive from the
/// re-aimed `P`, and `sign` signs the new `F`'s digest, the one signature
/// (SoFi Amendment S40). Signed by B, it verifies; and its own bytes refute it, because `P`'s legs are no
/// longer the legs its `P(E)` derives (conformance item 7). `records` gives
/// the proof of the step it names, where one can be made (SoFi Amendment
/// S39).
fn reaimed(
    honest: &RecognizedExercise,
    vault_id: &[u8; 32],
    parent_root: &[u8; 32],
    attempt: u64,
    sign: &dyn Fn([u8; 32]) -> Vec<u8>,
    records: &dyn Fn(
        &dsm::sofi::resolve::ExerciseObjects<'_>,
    ) -> dsm::sofi::vault_proof::LegRecords,
) -> SofiExercise {
    let p = &honest.precommit();
    let legs: Vec<PrecommitLeg> = p
        .legs()
        .iter()
        .map(|leg| PrecommitLeg {
            parent_root: if leg.vault_id == *vault_id {
                *parent_root
            } else {
                leg.parent_root
            },
            ..*leg
        })
        .collect();
    let precommit = TraderPrecommitBody::new(
        *p.genesis(),
        *p.device_id(),
        p.position(),
        *p.parent_claim_ref(),
        *p.external_commitment(),
        legs,
        *p.realize_root(),
        *p.void_root(),
        *p.storage_set_id(),
        p.signature_alg(),
        p.claimant_public_key(),
    )
    .expect("a well-formed P");
    let canonical = derive::canonical_legs(honest.preimage()).expect("P(E) derives its legs");
    let shadows: Vec<[u8; 32]> = precommit
        .legs()
        .iter()
        .map(|leg| {
            canonical
                .iter()
                .find(|l| l.vault_id == leg.vault_id)
                .expect("a leg P(E) derives")
                .shadow_core
        })
        .collect();
    let witnesses =
        derive_policy_fulfillments(&precommit, &shadows).expect("the canonical witnesses");
    let mut ids: Vec<[u8; 32]> = witnesses
        .iter()
        .map(derive::policy_fulfillment_id)
        .collect();
    ids.sort();
    let f = &honest.fulfillment().body;
    let attempts: Vec<AttemptEntry> = f
        .attempts()
        .iter()
        .map(|a| AttemptEntry {
            attempt: if a.vault_id == *vault_id {
                attempt
            } else {
                a.attempt
            },
            ..*a
        })
        .collect();
    let fulfillment = TraderFulfillmentBody::new(
        derive::precommit_id(&precommit),
        ids,
        attempts,
        f.position(),
        f.signature_alg(),
        f.claimant_public_key(),
        *f.claimant_att_a(),
    )
    .expect("a well-formed F");
    let fulfillment_signature = sign(derive::fulfillment_signing_digest(&fulfillment));
    // The proof of the step the re-aimed pair names (SoFi Amendment S39):
    // an exercise that carries none is nothing at a key.
    let records = records(&dsm::sofi::resolve::ExerciseObjects {
        precommit: &precommit,
        preimage: honest.preimage(),
        fulfillment: &fulfillment,
        fulfillment_signature: &fulfillment_signature,
        own_objects: &BTreeMap::new(),
    });
    SofiExercise::new(
        Publication::Fulfillment {
            body: &fulfillment,
            signature: &fulfillment_signature,
        }
        .object_bytes()
        .expect("an F envelope"),
        precommit.encode(),
        honest.preimage().encode().expect("P(E) bytes"),
        witnesses
            .iter()
            .map(DlvPolicyFulfillmentBody::encode)
            .collect(),
        honest.closure().to_vec(),
        records.records,
        records.proof,
    )
    .expect("an exercise")
}

/// SoFi Amendment S39, §17.5: an exercise that carries no proof of the step
/// it names is nothing at a vault's key, and no proof can be made of a step
/// its own `P(E)` does not derive. B's own exercise, re-aimed at the vault's
/// next generation and signed again by B ([`reaimed`]), is refused by the
/// prover; written with no proof along the whole route of that generation's
/// first key, it leaves the key open, the walk there finds nothing held, and
/// B's next trade takes attempt 0 and realizes at the reserves B's first
/// trade left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_exercise_no_proof_can_be_made_for_holds_no_key() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    let out1 = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the trade");
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let chain = verifier.chain(&m.vault_id).expect("the vault's chain");
    assert_eq!(head_generation(&chain), 1, "genesis and one consumption");
    let (r0, r1) = (genesis_root_of(&verifier, &m.vault_id), head_root(&chain));
    let honest = verifier
        .read_attempt_cell(&m.vault_id, &r0, 0)
        .expect("read")
        .expect("decided")
        .into_exercise()
        .expect("B's exercise holds the key it consumed");

    p.b.enter();
    let secret_key = crate::sdk::signing_authority::current_secret_key().expect("B's signing key");
    let asked = std::cell::RefCell::new(Vec::new());
    let hostile = reaimed(
        &honest,
        &m.vault_id,
        &r1,
        0,
        &|digest| dsm::crypto::sphincs::sphincs_sign(&secret_key, &digest).expect("B signs"),
        &|objects| {
            // The prover is asked for the step's proof, with B's own claim
            // before the trade in hand, and what it answers is kept; the
            // exercise carries none.
            let own_claim = crate::sdk::sofi_advance::own_parent_object(objects.precommit)
                .expect("B's own claim before the trade");
            let mut own_objects = objects.own_objects.clone();
            own_objects.extend(own_claim);
            let objects = dsm::sofi::resolve::ExerciseObjects {
                own_objects: &own_objects,
                ..*objects
            };
            asked.borrow_mut().push(
                crate::sdk::sofi_advance::leg_records(&verifier, &objects)
                    .map(|records| records.records.len())
                    .map_err(|why| why.to_string()),
            );
            dsm::sofi::vault_proof::LegRecords::default()
        },
    );
    assert!(
        matches!(
            asked.borrow().as_slice(),
            [Err(why)] if why.contains("not a step the vault proof proves")
        ),
        "no proof is made of a step its P(E) does not derive: {:?}",
        asked.borrow()
    );
    let refuted = conformance_invalid_in_hand(
        &honest.precommit().clone(),
        &honest.fulfillment().body,
        &honest.fulfillment().signature,
        honest.preimage(),
        honest.closure(),
    );
    assert_eq!(
        refuted, None,
        "B's own exercise is refuted by nothing in hand"
    );
    assert!(
        recognize_exercise(&hostile.encode()).is_none(),
        "an exercise with no proof of its step is not recognized"
    );
    let cell = attempt_cell(&set, &m.vault_id, &r1, 0).expect("the first key at R1");
    let write = crate::sdk::route_seats::write_recorded(
        &set,
        cell.routed(),
        &cell.keeps(),
        &hostile.encode(),
    )
    .await
    .expect("the write is answered");
    assert_eq!(
        write.leader(),
        crate::sdk::route_seats::AtLeader::Unanswered,
        "the key's leader keeps no write the DLV does not (owner, 2026-12-05: \"it shouldn't be \
         able to write unless it checks out\")"
    );
    // A leader that runs no check keeps it all the same.
    plant_at_leader(&p, cell.routed(), &hostile.encode()).await;
    let read = verifier
        .read_attempt_cell(&m.vault_id, &r1, 0)
        .expect("read")
        .expect("decided");
    assert_eq!(read.fact(), CellFact::Open, "it holds nothing");

    // A verifier that has read nothing yet walks the next generation and
    // finds its first key unheld.
    crate::sdk::final_reads::forget_everything();
    let walking = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let chains = BTreeMap::from([(m.vault_id, chain)]);
    let walked = walking
        .verifier()
        .walk_parent(&chains, &m.vault_id, &r1, 0, WALK_BUDGET)
        .expect("the walk");
    assert_eq!(walked.outcome, WalkOutcome::Unresolved { attempt: 0 });
    assert!(walked.consumed.is_none());

    // The next trade takes that key, and the vault prices it at the reserves
    // B's first trade left.
    let q2 = realized_trade(&p, &m, 10).await;
    let next = verifier
        .read_attempt_cell(&m.vault_id, &r1, 0)
        .expect("read")
        .expect("decided")
        .into_exercise()
        .expect("B's second exercise holds the first key at R1");
    assert_eq!(next.fulfillment().body.position(), q2);
    assert_eq!(next.fulfillment().body.attempts()[0].attempt, 0);
    let out2 = dsm::dlv::route_commit::constant_product_output(10, 110, 1_000 - out1, 30)
        .expect("the vault prices the second trade");
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200) - 20
    );
    assert_eq!(balance(&p.b, &m.tkn), out1 + out2);
    head_agrees_with_admitted_root(&p.b, &[m.era, m.tkn]);
}

/// SoFi Amendments S41 and S43: the header pointer is put first, with no
/// read of the leader. After B's two trades the vault's header points at
/// generation 2. Generation 1's pointer put again is not taken, since the
/// leader keeps only an extension of its last entry; the read that follows
/// finds generation 2 there, so the pointer is moot, not owed, and a reader
/// that reads the vault cold still finds generation 2.
/// MUTATION CONTROL: dropping the read after a put not taken leaves the
/// pointer owed, and the first assertion turns red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_older_header_pointer_put_again_is_moot_and_never_displaces_the_newer() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    realized_trade(&p, &m, 10).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let chain = verifier.chain(&m.vault_id).expect("the vault's chain");
    assert_eq!(head_generation(&chain), 2, "genesis and two consumptions");
    let first = verifier
        .read_attempt_cell(&m.vault_id, &genesis_root_of(&verifier, &m.vault_id), 0)
        .expect("read")
        .expect("decided");
    let bytes = first
        .value()
        .expect("B's first exercise holds the key")
        .to_vec();
    let recognized = recognize_exercise(&bytes).expect("B's first exercise recognizes");

    let unanswered = crate::sdk::sofi_exercise::write_headers(&set, &recognized, &bytes)
        .await
        .expect("the header write");
    assert_eq!(
        unanswered,
        Vec::<[u8; 32]>::new(),
        "generation 1's pointer is moot, not owed"
    );

    crate::sdk::final_reads::forget_everything();
    let (own, parents) = standing_of(&p.b);
    let cold = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    assert_eq!(
        head_generation(
            &cold
                .verifier()
                .chain(&m.vault_id)
                .expect("the vault's chain")
        ),
        2,
        "the header still points at generation 2"
    );
}

/// SoFi Amendment S41: "an older reference republished by a relay must not
/// supersede a newer committed state" (owner, 2026-12-06), whatever route
/// position its copy names. After B's two trades, B's first trade is put again
/// at the header's leader, once as the leader's copy and once as each later
/// seat's. The leader keeps none of them, the header still points at
/// generation 2, and B's next trade puts its own pointer there.
/// MUTATION CONTROL: ordering only the copies that name position 0 keeps the
/// copy for position 1 and turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_older_trade_never_displaces_the_newer_header_whatever_position_it_names() {
    use crate::sdk::route_seats::RouteSeats;
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    realized_trade(&p, &m, 10).await;
    assert_eq!(proven_generations(&p.b, &m.vault_id).await, vec![2]);

    let set = canonical_set(NETWORK).expect("the pinned set");
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let start = genesis_root_of(&verifier, &m.vault_id);
    let first = verifier
        .read_attempt_cell(&m.vault_id, &start, 0)
        .expect("read")
        .expect("decided")
        .value()
        .expect("B's first exercise holds the key")
        .to_vec();
    let members = crate::sdk::storage_set::as_ccb_members(&set).expect("the members");
    let header = dsm::sofi::exercise::HeaderCell::new(&m.vault_id, &start, &members, &set.id())
        .expect("the vault's header cell");
    let cell = header.routed();
    let seats = crate::sdk::route_seats::NodeSeats::new(&set).expect("the nodes");
    let leaders = dsm::route_chain::leader_copy(cell, &first);
    let mut copies = vec![leaders.clone()];
    for position in 1..members.entries().len() {
        copies.push(
            leaders
                .after_leader(
                    position,
                    dsm::route_chain::ChainSlot::NoResponse,
                    cell.route(),
                )
                .expect("a later seat's copy"),
        );
    }
    for copy in copies {
        let position = copy.position;
        let kept = seats
            .put_entries(
                cell.route().leader(),
                &[(
                    cell.namespace().to_vec(),
                    *cell.key(),
                    copy.encode(),
                    Vec::new(),
                )],
            )
            .await;
        assert_eq!(
            kept.map(|records| records.len()),
            Err("answered HTTP 403".to_string()),
            "an older trade whose copy names position {position}"
        );
        crate::sdk::final_reads::forget_everything();
        assert_eq!(proven_generations(&p.a, &m.vault_id).await, vec![2]);
    }

    realized_trade(&p, &m, 10).await;
    crate::sdk::final_reads::forget_everything();
    assert_eq!(proven_generations(&p.a, &m.vault_id).await, vec![3]);
}

/// SoFi §17.5 and §9, storage spec §9 rule 3: bytes shaped like an exercise
/// whose signatures do not verify are nothing at a successor key. B's own
/// exercise, re-aimed at the vault's next generation with signatures that
/// verify under no key, is written final along the whole route of that
/// generation's first key; the key still reads open, and B's next trade takes
/// attempt 0 there and realizes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_unsigned_exercise_at_a_successor_key_takes_nothing() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let chain = verifier.chain(&m.vault_id).expect("the vault's chain");
    assert_eq!(head_generation(&chain), 1, "genesis and one consumption");
    let (r0, r1) = (genesis_root_of(&verifier, &m.vault_id), head_root(&chain));
    let honest = verifier
        .read_attempt_cell(&m.vault_id, &r0, 0)
        .expect("read")
        .expect("decided")
        .into_exercise()
        .expect("B's exercise holds the key it consumed");

    let unsigned = reaimed(&honest, &m.vault_id, &r1, 0, &|_| vec![0x77; 8], &|_| {
        dsm::sofi::vault_proof::LegRecords::default()
    });
    assert!(recognize_exercise(&unsigned.encode()).is_none());
    let cell = attempt_cell(&set, &m.vault_id, &r1, 0).expect("the first key at R1");
    let write = crate::sdk::route_seats::write_recorded(
        &set,
        cell.routed(),
        &cell.keeps(),
        &unsigned.encode(),
    )
    .await
    .expect("the write is answered");
    assert_eq!(
        write.leader(),
        crate::sdk::route_seats::AtLeader::Unanswered,
        "the key's leader keeps no write the DLV does not (owner, 2026-12-05: \"it shouldn't be \
         able to write unless it checks out\")"
    );
    // A leader that runs no check keeps it all the same.
    plant_at_leader(&p, cell.routed(), &unsigned.encode()).await;
    let read = verifier
        .read_attempt_cell(&m.vault_id, &r1, 0)
        .expect("read")
        .expect("decided");
    assert_eq!(read.fact(), CellFact::Open, "unsigned bytes hold nothing");

    let q2 = realized_trade(&p, &m, 10).await;
    let second = verifier
        .read_attempt_cell(&m.vault_id, &r1, 0)
        .expect("read")
        .expect("decided")
        .into_exercise()
        .expect("B's second exercise holds the first key at R1");
    assert_eq!(second.fulfillment().body.position(), q2);
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200) - 20
    );
    head_agrees_with_admitted_root(&p.b, &[m.era, m.tkn]);
}

/// Pre-audit item 12, SoFi Amendment S39: junk at more of a vault's attempt
/// keys than one walk examines holds none of them. B's own exercise re-aimed
/// ([`reaimed`]), which no proof can be made for, is written along the whole
/// route of `K^(0)` through `K^(16)` of the vault's next generation: one key
/// more than [`WALK_BUDGET`]. Every one of those keys reads open, B's next
/// trade takes `K^(0)` and realizes, and the vault's owner, reading the vault
/// afresh, reaches the generation that trade made.
///
/// Writing the junk takes one signed exercise per key and no economic value,
/// so any identity can write it with its own key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn junk_at_more_attempt_keys_than_one_walk_examines_holds_none_of_them() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    let out1 = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the trade");
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let chain = verifier.chain(&m.vault_id).expect("the vault's chain");
    assert_eq!(head_generation(&chain), 1, "genesis and one consumption");
    let (r0, r1) = (genesis_root_of(&verifier, &m.vault_id), head_root(&chain));
    let honest = verifier
        .read_attempt_cell(&m.vault_id, &r0, 0)
        .expect("read")
        .expect("decided")
        .into_exercise()
        .expect("B's exercise holds the key it consumed");

    p.b.enter();
    let secret_key = crate::sdk::signing_authority::current_secret_key().expect("B's signing key");
    let junk_keys = u64::try_from(WALK_BUDGET).expect("the walk budget is small") + 1;
    for attempt in 0..junk_keys {
        let junk = reaimed(
            &honest,
            &m.vault_id,
            &r1,
            attempt,
            &|digest| dsm::crypto::sphincs::sphincs_sign(&secret_key, &digest).expect("B signs"),
            &|_| dsm::sofi::vault_proof::LegRecords::default(),
        );
        assert!(recognize_exercise(&junk.encode()).is_none());
        let cell = attempt_cell(&set, &m.vault_id, &r1, attempt).expect("the attempt key");
        let write = crate::sdk::route_seats::write_recorded(
            &set,
            cell.routed(),
            &cell.keeps(),
            &junk.encode(),
        )
        .await
        .expect("the write is answered");
        assert_eq!(
            write.leader(),
            crate::sdk::route_seats::AtLeader::Unanswered,
            "the key's leader keeps no write the DLV does not (owner, 2026-12-05: \"it shouldn't be \
             able to write unless it checks out\")"
        );
        // A leader that runs no check keeps it all the same.
        plant_at_leader(&p, cell.routed(), &junk.encode()).await;
    }
    for attempt in [0, junk_keys - 1] {
        let read = verifier
            .read_attempt_cell(&m.vault_id, &r1, attempt)
            .expect("read")
            .expect("decided");
        assert_eq!(read.fact(), CellFact::Open, "junk holds nothing");
    }

    // B's next trade takes the first key: nothing stands in front of it.
    let q2 = realized_trade(&p, &m, 10).await;
    let next = verifier
        .read_attempt_cell(&m.vault_id, &r1, 0)
        .expect("read")
        .expect("decided")
        .into_exercise()
        .expect("B's exercise holds the first key at R1");
    assert_eq!(next.fulfillment().body.position(), q2);
    let out2 = dsm::dlv::route_commit::constant_product_output(10, 110, 1_000 - out1, 30)
        .expect("the vault prices the second trade");
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200) - 20
    );
    assert_eq!(balance(&p.b, &m.tkn), out1 + out2);
    head_agrees_with_admitted_root(&p.b, &[m.era, m.tkn]);

    // The vault's owner reads the vault afresh and reaches B's second trade.
    let (own_a, parents_a) = standing_of(&p.a);
    let owner = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
    let walked = owner
        .verifier()
        .chain(&m.vault_id)
        .expect("the owner's chain");
    assert_eq!(head_generation(&walked), 2, "genesis and B's two trades");
}

/// Pre-audit item 12, SoFi §17.5: an exercise carries one object for each
/// reference `P(E)` commits, and bytes carrying any other object are no
/// exercise, so they hold no key. B trades while the vault's first key
/// refuses writes at its leader: the pair registers and the leg waits. A
/// third party rebuilds B's exercise from what the network holds — `F` at
/// `K_ful(q)`, `P` by its id, `P(E)` under its locator, the witnesses `P`
/// derives — with other bytes in place of every closure object, and writes
/// it first at the key once its leader takes writes again. B's own exercise
/// lands second. B's exercise holds the key, and the position realizes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_exercise_carrying_other_bytes_than_its_closure_holds_no_key() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let realized = generated::SofiPositionState::Realized as i32;
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;

    let position = admitted_position(&p.b);
    let q = position + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let chain = verifier.chain(&m.vault_id).expect("the vault's chain");
    assert_eq!(head_generation(&chain), 0, "the vault is at its genesis");
    let r0 = genesis_root_of(&verifier, &m.vault_id);
    let attempt = attempt_cell(&set, &m.vault_id, &r0, 0).expect("the first attempt key");
    let attempt_leader = member_name(attempt.routed().route().leader());

    p.nodes
        .refuse_cell_writes(&attempt_leader, &[*attempt.routed().key()])
        .await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));

    // B's exercise, rebuilt from the network with other closure bytes.
    let registration = verifier
        .read_registration(&p.b.genesis, &p.b.device_id, q, &root)
        .expect("read")
        .expect("decided");
    let fulfillment = match registration.registration() {
        Registration::Registered(signed) => signed.clone(),
        other => panic!("B's fulfillment is registered at q: {other:?}"),
    };
    let precommit = match fetch_precommit(&set, fulfillment.body.precommit_id())
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("P is stored under its id: {other:?}"),
    };
    let preimage = match fetch_preimage(&set, precommit.external_commitment())
        .await
        .expect("read")
    {
        Resolved::Kept(preimage) => preimage,
        other => panic!("P(E) is stored under its locator: {other:?}"),
    };
    let canonical = derive::canonical_legs(&preimage).expect("P(E) derives its legs");
    let shadows: Vec<[u8; 32]> = precommit
        .legs()
        .iter()
        .map(|leg| {
            canonical
                .iter()
                .find(|l| l.vault_id == leg.vault_id)
                .expect("a leg P(E) derives")
                .shadow_core
        })
        .collect();
    let witnesses =
        derive_policy_fulfillments(&precommit, &shadows).expect("the canonical witnesses");
    let references = preimage.settlement().closure().refs().len();
    assert!(references > 0, "the closure has objects to replace");
    // The proof of B's own step: the copy differs from B's exercise in its
    // closure bytes alone.
    let records = crate::sdk::sofi_advance::leg_records(
        &verifier,
        &dsm::sofi::resolve::ExerciseObjects {
            precommit: &precommit,
            preimage: &preimage,
            fulfillment: &fulfillment.body,
            fulfillment_signature: &fulfillment.signature,
            own_objects: &crate::sdk::sofi_advance::own_parent_object(&precommit)
                .expect("B's own claim before the trade"),
        },
    )
    .expect("the proof of B's step");
    let other_bytes = SofiExercise::new(
        Publication::Fulfillment {
            body: &fulfillment.body,
            signature: &fulfillment.signature,
        }
        .object_bytes()
        .expect("an F envelope"),
        precommit.encode(),
        preimage.encode().expect("P(E) bytes"),
        witnesses
            .iter()
            .map(DlvPolicyFulfillmentBody::encode)
            .collect(),
        vec![b"not the object its reference names".to_vec(); references],
        records.records,
        records.proof,
    )
    .expect("an exercise's shape")
    .encode();

    // The leader takes writes again, and the copy is written there first.
    p.nodes.accept_cell_writes(&attempt_leader).await;
    p.a.enter();
    let write = crate::sdk::route_seats::write_recorded(
        &set,
        attempt.routed(),
        &attempt.keeps(),
        &other_bytes,
    )
    .await
    .expect("the write is answered");
    assert_eq!(
        write.leader(),
        crate::sdk::route_seats::AtLeader::Unanswered,
        "the key's leader keeps no write the DLV does not (owner, 2026-12-05: \"it shouldn't be \
         able to write unless it checks out\")"
    );
    // A leader that runs no check keeps it all the same: B's own exercise
    // must take the key after it.
    plant_at_leader(&p, attempt.routed(), &other_bytes).await;

    // B's own exercise lands after it, holds the key, and realizes.
    assert!(matches!(complete(&p).await, Completion::Written(..)));
    let held = verifier
        .read_attempt_cell(&m.vault_id, &r0, 0)
        .expect("read")
        .expect("decided");
    assert_ne!(
        held.value(),
        Some(other_bytes.as_slice()),
        "the copy with other closure bytes holds the key"
    );
    assert_eq!(resolve(&p).await, (q, realized));
    let out = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the trade");
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200) - 10
    );
    assert_eq!(balance(&p.b, &m.tkn), out);
    head_agrees_with_admitted_root(&p.b, &[m.era, m.tkn]);
}

/// SoFi Amendment S20, MR-SOFI-0362 (pre-audit 12e): a trader that writes
/// its exercise at a vault's key and withholds its position pair cannot keep
/// the key. Only the trader can sign `C_q`, so before the exercise carried it
/// no relayer could register the trader's `F`: the key was held by an
/// exercise neither registered nor lost, rung 0 waited on it, and every later
/// operation at the vault waited behind it.
///
/// B trades with its pair's leader refusing the pair, so nothing of the pair
/// is written; then B, as a hostile trader would, writes its exercise at the
/// vault's first key anyway. The key is held and the pair is empty. A writes
/// a claim of its own for B's pair at `K_root(q)`: signed by A, it occupies
/// nothing. Then A closes the vault. Before its walk goes past the held key,
/// A registers B's pair from the `C_q` B's exercise carries (owner ruling,
/// 2026-10-01), walks the chain again, and closes at the head B's trade left;
/// B's position realizes on what A wrote. Mutation: the relay ignores the
/// exercise's `C_q` and only carries one `K_root(q)` already holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_exercise_whose_trader_withholds_its_pair_is_registered_from_its_own_bytes() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let realized = generated::SofiPositionState::Realized as i32;
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;

    let q = admitted_position(&p.b) + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's next position pair");
    let pair_leader = member_name(pair.fulfillment().route().leader());
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let r0 = genesis_root_of(&ctx.verifier(), &m.vault_id);

    // B trades; its pair's leader refuses the pair, so the trade stops
    // before anything is written at the pair or the vault.
    p.nodes
        .refuse_cell_writes(
            &pair_leader,
            &[*pair.fulfillment().key(), *pair.root().routed().key()],
        )
        .await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));

    // B writes its exercise, carrying its signed C_q, at the vault's key, and
    // never writes its pair.
    p.b.enter();
    let head = p.b.router().core_sdk.device_head().expect("B's head");
    let fulfillment_id = match head
        .pending_economic_admission()
        .map(|pending| pending.kind)
    {
        Some(dsm::economic::admission::PendingAdmissionKind::SofiFulfillment {
            fulfillment_id,
        }) => fulfillment_id,
        other => panic!("B's pending admission is its fulfillment: {other:?}"),
    };
    let fulfillment = match crate::sdk::sofi_publish::fetch_fulfillment(&set, &fulfillment_id)
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("F is stored under its id: {other:?}"),
    };
    let precommit = match fetch_precommit(&set, fulfillment.body.precommit_id())
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("P is stored under its id: {other:?}"),
    };
    let preimage = match fetch_preimage(&set, precommit.external_commitment())
        .await
        .expect("read")
    {
        Resolved::Kept(preimage) => preimage,
        other => panic!("P(E) is stored under its locator: {other:?}"),
    };
    let own_objects = crate::sdk::sofi_advance::own_closure_objects(&set, &precommit, &preimage)
        .await
        .expect("B's own closure objects");
    let request = crate::sdk::sofi_register::InstallRequest {
        precommit: &precommit,
        preimage: &preimage,
        fulfillment: &fulfillment.body,
        fulfillment_signature: &fulfillment.signature,
        own_objects: &own_objects,
    };
    let evidence = match ctx
        .verifier()
        .acquire_conformance_evidence(&request.objects())
        .expect("acquire")
    {
        dsm::sofi::resolve::Acquired::Complete(evidence) => evidence,
        dsm::sofi::resolve::Acquired::Exhausted(..) => {
            panic!("the conformance evidence is published, and some of it was not found")
        }
    };
    let records = crate::sdk::sofi_advance::leg_records(&ctx.verifier(), &request.objects())
        .expect("each leg's proof");
    let exercise =
        dsm::sofi::exercise::exercise_from_objects(&request.objects(), &evidence, records)
            .expect("B's exercise");
    let recognized = recognize_exercise(&exercise.encode()).expect("it is B's exercise");
    let legs = write_exercise(&set, &exercise, &recognized)
        .await
        .expect("written along its route");
    assert!(legs
        .iter()
        .all(|leg| leg.leader == crate::sdk::route_seats::AtLeader::Link));
    p.nodes.accept_cell_writes(&pair_leader).await;

    // The key is held by B's exercise, B's pair is empty, and the walk stops
    // at the key: the fulfillment is neither registered nor lost.
    p.a.enter();
    let (own_a, parents_a) = standing_of(&p.a);
    let read_vault = || {
        let ctx = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
        let verifier = ctx.verifier();
        let registration = verifier
            .read_registration(&p.b.genesis, &p.b.device_id, q, &root)
            .expect("read")
            .expect("decided");
        let chains = BTreeMap::from([(
            m.vault_id,
            verifier.chain(&m.vault_id).expect("the vault's chain"),
        )]);
        let walked = verifier
            .walk_parent(&chains, &m.vault_id, &r0, 0, WALK_BUDGET)
            .expect("the walk");
        (registration.into_registration(), walked.outcome)
    };
    let (before, walked) = read_vault();
    assert!(
        matches!(before, Registration::Unresolved),
        "B wrote no pair: {before:?}"
    );
    assert_eq!(walked, WalkOutcome::Unresolved { attempt: 0 });

    // A signs an F of its own naming B's P: it is not the trader's, so no
    // member keeps it at K_root(q) (DSM Amendment A41: the trader authorizes,
    // anyone delivers) and it occupies nothing.
    let substitute = {
        let (pk, sk) = crate::sdk::signing_authority::current_keypair().expect("A's AK");
        let att_a = crate::sdk::signing_authority::current_att_a().expect("A's AttA");
        let theirs = &fulfillment.body;
        let ours = TraderFulfillmentBody::new(
            *theirs.precommit_id(),
            theirs.policy_fulfillment_set().to_vec(),
            theirs.attempts().to_vec(),
            theirs.position(),
            theirs.signature_alg(),
            &pk,
            att_a,
        )
        .expect("an F's shape");
        let signature =
            dsm::crypto::sphincs::sphincs_sign(&sk, &derive::fulfillment_signing_digest(&ours))
                .expect("A signs");
        held_claim(&precommit, &ours, &signature)
    };
    let written = crate::sdk::route_seats::write_recorded(
        &set,
        pair.root().routed(),
        &pair.root().keeps(),
        &substitute,
    )
    .await
    .expect("the write runs to its end");
    assert_eq!(
        written.leader(),
        crate::sdk::route_seats::AtLeader::Unanswered,
        "the leader keeps no claim B did not sign"
    );
    let held = crate::sdk::storage_node_sdk::SetClient::new(&set)
        .expect("a set client")
        .held_at(
            dsm::economic::register::economic_root_namespace(),
            pair.root().routed().key(),
        )
        .await;
    assert!(
        held.iter()
            .all(|values| values.as_ref().is_some_and(|v| v.is_empty())),
        "every member answers, and none holds A's claim: {held:?}"
    );
    let (still, ..) = read_vault();
    assert!(
        matches!(still, Registration::Unresolved),
        "a relayer's own claim registers nothing: {still:?}"
    );

    // A closes the vault: its walk registers B's pair from B's exercise
    // before going past the key, walks the chain again, and closes at the
    // head B's trade left.
    let era_before = balance(&p.a, &m.era);
    realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    // The record of the vault's next generation is published before B
    // settles: B's chain to the head then starts above the genesis its trade
    // was built on, and B settles over a chain to its leg's parent instead
    // (found 2026-11-25: settled over the chain to the head, B's position
    // stayed StorageNotFinal for good wherever the record landed first).
    let out = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the trade");
    assert_eq!(
        balance(&p.a, &m.era),
        era_before + 110,
        "A closed at the head B's trade left: its reserve and all of B's input"
    );
    let (after, walked) = read_vault();
    assert!(
        matches!(&after, Registration::Registered(signed) if signed.body == fulfillment.body),
        "B's F registers from its exercise: {after:?}"
    );
    assert_eq!(walked, WalkOutcome::Consumed { attempt: 0 });

    // B's position realizes on what A wrote.
    assert_eq!(resolve(&p).await, (q, realized));
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200) - 10
    );
    assert_eq!(balance(&p.b, &m.tkn), out);
    head_agrees_with_admitted_root(&p.b, &[m.era, m.tkn]);
}

/// SoFi §37, Gate G3, the `P(E)` row's removal half. Owner ruling 6
/// (2026-10-27): withholding `P(E)` is the removal test of every item it
/// embeds, `B°`, `T°` and each vault core. B trades with the leader of the
/// vault's first key refusing writes there, so B's pair registers and its
/// exercise lands nowhere; a verifier can only rebuild it from public
/// objects (SoFi Amendment S25). With `P(E)` withheld from the verifier's
/// reads, the rebuild answers that `P(E)` is missing, and nothing is built
/// or decided. With `P(E)` in hand, the same rebuild recognizes B's
/// exercise.
///
/// MUTATION CONTROL: the rebuild naming another object as missing for an
/// absent `P(E)` turns this red. No mutant can let the rebuild go on without
/// `P(E)`: the exercise is built from its value.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_withheld_preimage_leaves_an_exercise_unbuilt_and_nothing_decided() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");

    let q = admitted_position(&p.b) + 1;
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let r0 = genesis_root_of(&ctx.verifier(), &m.vault_id);
    let key = attempt_cell(&set, &m.vault_id, &r0, 0).expect("the vault's first key");
    let key_leader = member_name(key.routed().route().leader());
    p.nodes
        .refuse_cell_writes(&key_leader, &[*key.routed().key()])
        .await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    let (traded, _) = position_of(&r, "sofi.trade");
    assert_eq!(traded, q);
    p.nodes.accept_cell_writes(&key_leader).await;

    p.b.enter();
    let head = p.b.router().core_sdk.device_head().expect("B's head");
    let fulfillment_id = match head
        .pending_economic_admission()
        .map(|pending| pending.kind)
    {
        Some(dsm::economic::admission::PendingAdmissionKind::SofiFulfillment {
            fulfillment_id,
        }) => fulfillment_id,
        other => panic!("B's pending admission is its fulfillment: {other:?}"),
    };
    let fulfillment = match crate::sdk::sofi_publish::fetch_fulfillment(&set, &fulfillment_id)
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("F is stored under its id: {other:?}"),
    };
    let precommit = match fetch_precommit(&set, fulfillment.body.precommit_id())
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("P is stored under its id: {other:?}"),
    };

    let live = crate::sdk::sofi_reads::LiveSofiReads::new(&set, None).expect("live reads");
    let members = crate::sdk::storage_set::as_ccb_members(&set).expect("the set's members");
    let network = crate::sdk::economic_admission_flow::committed_network_id().expect("network");
    let reads_withholding = |withheld: Option<[u8; 32]>| CountingReads {
        live: &live,
        owner_walks: std::sync::atomic::AtomicUsize::new(0),
        genesis_scans: std::sync::atomic::AtomicUsize::new(0),
        withheld_preimage: withheld,
        lineage_reads: std::sync::atomic::AtomicUsize::new(0),
        lineage_invalid: None,
    };
    let withheld = reads_withholding(Some(*precommit.external_commitment()));
    let in_hand = reads_withholding(None);
    let withholding_verifier = dsm::sofi::resolve::Verifier::new(
        &withheld,
        &members,
        set.id(),
        &network,
        None,
        dsm::sofi::resolve::AcceptedGeneses::default(),
    );
    let verifier = dsm::sofi::resolve::Verifier::new(
        &in_hand,
        &members,
        set.id(),
        &network,
        None,
        dsm::sofi::resolve::AcceptedGeneses::default(),
    );
    match withholding_verifier
        .rebuild_exercise(&precommit, &fulfillment)
        .expect("read")
    {
        Err(dsm::sofi::resolve::RebuildMissing::Preimage) => {}
        other => panic!("with P(E) withheld, the rebuild waits on P(E): {other:?}"),
    }
    match verifier
        .rebuild_exercise(&precommit, &fulfillment)
        .expect("read")
    {
        Ok(exercise) => assert_eq!(
            exercise.fulfillment().body,
            fulfillment.body,
            "with P(E) in hand, B's exercise is rebuilt"
        ),
        Err(missing) => panic!("with P(E) in hand the rebuild completes: {missing:?}"),
    }
}

/// MR-STOR-0134, the walk's relay racing for a withheld pair. B trades with
/// its pair's leader refusing the pair, then writes its exercise at the
/// vault's key itself and withholds the pair. When A closes the vault, its
/// walk relays B's pair from the `C_q` the exercise carries; between the
/// relay's read of `K_root(q)`, which found it open, and its put, B's own
/// claim of another fulfillment lands first at that cell's leader. The
/// relay's write is taken there. The walk does not stop on it as on a leader
/// that did not answer: it reads the pair again, finds B's `F` lost at `q`,
/// passes over the key, and A closes the vault with its own reserve, B's
/// trade having moved nothing.
/// MUTATION CONTROL: answering the taken pair as a leader that did not take
/// it fails A's close; this turns red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_claim_landing_first_while_the_walk_relays_a_withheld_pair_loses_the_position() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;

    let q = admitted_position(&p.b) + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's next position pair");
    let pair_leader = member_name(pair.fulfillment().route().leader());
    p.nodes
        .refuse_cell_writes(
            &pair_leader,
            &[*pair.fulfillment().key(), *pair.root().routed().key()],
        )
        .await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));
    p.nodes.accept_cell_writes(&pair_leader).await;
    write_past_its_own_flow(&p, &set, &pair, PairPart::Withheld).await;

    // B's claim of another fulfillment is armed to land first at K_root(q)'s
    // leader, just before the next put there naming that cell.
    let rival = claim_of_another_fulfillment(&p, q, &root);
    let entry = dsm::route_chain::leader_copy(pair.root().routed(), &rival);
    p.nodes.race_next_put(
        &pair_leader,
        crate::test_support::rival::rival_put(
            &set,
            &pair_leader,
            (entry.namespace.clone(), entry.key, entry.encode()),
        ),
    );

    p.a.enter();
    let era_before = balance(&p.a, &m.era);
    realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    assert!(
        !p.nodes.rival_armed(&pair_leader),
        "B's claim landed while A's walk relayed the pair"
    );
    assert_eq!(
        balance(&p.a, &m.era),
        era_before + 100,
        "A closed with its own reserve: B's trade moved nothing"
    );
    let (own_a, parents_a) = standing_of(&p.a);
    let ctx = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
    let registration = ctx
        .verifier()
        .read_registration(&p.b.genesis, &p.b.device_id, q, &root)
        .expect("read")
        .expect("decided");
    assert!(
        matches!(
            registration.registration(),
            Registration::NeverRegistered { .. }
        ),
        "B's F is lost at q to its own other claim: {:?}",
        registration.registration()
    );
}

/// SoFi Amendment S25, MR-SOFI-0266: a relay completes a registered
/// fulfillment whose hops are not final from nothing the trader carries. B
/// trades with the leader of the vault's first key refusing writes there, so
/// B's pair registers and its exercise lands nowhere. A relays B's position:
/// no leg key holds an exercise of B's fulfillment, so A rebuilds it from the
/// position's public objects and carries it to the key, which then holds B's
/// exercise final before B does anything more. B's position realizes on what
/// A wrote.
///
/// MUTATION CONTROL: carrying only an exercise a leg key already holds, as
/// the relay did, turns this red: A writes the pair alone and the key stays
/// open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_relay_rebuilds_an_exercise_no_key_holds_from_public_objects() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let realized = generated::SofiPositionState::Realized as i32;

    let q = admitted_position(&p.b) + 1;
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let r0 = genesis_root_of(&ctx.verifier(), &m.vault_id);
    let key = attempt_cell(&set, &m.vault_id, &r0, 0).expect("the vault's first key");
    let key_leader = member_name(key.routed().route().leader());

    // B trades; the key's leader refuses its exercise, so B's pair is written
    // and its exercise is not.
    p.nodes
        .refuse_cell_writes(&key_leader, &[*key.routed().key()])
        .await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    let (traded, state) = position_of(&r, "sofi.trade");
    assert_eq!(traded, q);
    assert_ne!(state, realized, "B's exercise did not reach the key");
    p.nodes.accept_cell_writes(&key_leader).await;

    // A relays B's position with nothing from B.
    let relayed = match payload(
        &invoke(
            &p.a,
            "sofi.relay",
            args(&generated::SofiRelayRequest {
                trader_genesis: p.b.genesis.to_vec(),
                trader_device_id: p.b.device_id.to_vec(),
                position: q,
            }),
        )
        .await,
    ) {
        Payload::SofiRelayResponse(r) => r.cells_written,
        other => panic!("sofi.relay answered {other:?}"),
    };
    assert_eq!(
        relayed, 3,
        "the position pair's two cells and the key, carrying the exercise A rebuilt"
    );
    p.a.enter();
    let read = VerifierContext::new(&set, None, None)
        .expect("a verifier")
        .verifier()
        .read_attempt_cell(&m.vault_id, &r0, 0)
        .expect("read")
        .expect("the key is decided");
    assert!(
        matches!(
            read.fact(),
            CellFact::Held {
                state: ChainState::Final,
                ..
            }
        ),
        "the key is final on what A carried"
    );
    let Some(held) = read.into_exercise() else {
        panic!("an exercise holds the key");
    };
    assert_eq!(
        (
            held.precommit().device_id(),
            held.fulfillment().body.position()
        ),
        (&p.b.device_id, q),
        "B's exercise at B's position, rebuilt by A"
    );

    // B's position realizes on what A wrote.
    assert_eq!(resolve(&p).await, (q, realized));
    let out = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the trade");
    assert_eq!(balance(&p.b, &m.tkn), out);
    head_agrees_with_admitted_root(&p.b, &[m.era, m.tkn]);
}

/// SA-86. A trader that signs a fulfillment whose attempts name a vault its
/// `P` has no leg for, and leaves that exercise only at the leader of a
/// vault's key, holds the key: Core refutes the exercise in hand
/// (conformance item 4) but skips the key only once its cell is final. The
/// relay that carries such an exercise to finality refused it outright,
/// so the next operation at the vault failed and the vault stayed frozen.
/// The relay carries it to the keys `P` names; A's close walks past the
/// refuted exercise and closes the vault with its reserves.
/// MUTATION CONTROL: refusing the relay for an attempt `P` has no leg for,
/// as it did, turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_exercise_naming_a_vault_its_precommit_has_no_leg_for_does_not_freeze_the_vault() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;

    let q = admitted_position(&p.b) + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's next position pair");
    let pair_leader = member_name(pair.fulfillment().route().leader());
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let r0 = genesis_root_of(&ctx.verifier(), &m.vault_id);

    // B trades with its pair refused, so nothing of it is written; B's P,
    // P(E) and F are published.
    p.nodes
        .refuse_cell_writes(
            &pair_leader,
            &[*pair.fulfillment().key(), *pair.root().routed().key()],
        )
        .await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));
    p.nodes.accept_cell_writes(&pair_leader).await;

    p.b.enter();
    let head = p.b.router().core_sdk.device_head().expect("B's head");
    let fulfillment_id = match head
        .pending_economic_admission()
        .map(|pending| pending.kind)
    {
        Some(dsm::economic::admission::PendingAdmissionKind::SofiFulfillment {
            fulfillment_id,
        }) => fulfillment_id,
        other => panic!("B's pending admission is its fulfillment: {other:?}"),
    };
    let honest = match crate::sdk::sofi_publish::fetch_fulfillment(&set, &fulfillment_id)
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("F is stored under its id: {other:?}"),
    };
    let precommit = match fetch_precommit(&set, honest.body.precommit_id())
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("P is stored under its id: {other:?}"),
    };
    let preimage = match fetch_preimage(&set, precommit.external_commitment())
        .await
        .expect("read")
    {
        Resolved::Kept(preimage) => preimage,
        other => panic!("P(E) is stored under its locator: {other:?}"),
    };

    // B signs another F over the same P, its attempts naming one more vault
    // than P has legs for.
    let (pk, sk) = crate::sdk::signing_authority::current_keypair().expect("B's AK");
    let att_a = crate::sdk::signing_authority::current_att_a().expect("B's AttA");
    let mut attempts = honest.body.attempts().to_vec();
    attempts.push(dsm::sofi::wire::AttemptEntry {
        vault_id: [0xFF; 32],
        attempt: 0,
    });
    attempts.sort_by_key(|a| a.vault_id);
    let bent = dsm::sofi::wire::TraderFulfillmentBody::new(
        *honest.body.precommit_id(),
        honest.body.policy_fulfillment_set().to_vec(),
        attempts,
        honest.body.position(),
        honest.body.signature_alg(),
        &pk,
        att_a,
    )
    .expect("a canonical F");
    let bent_signature =
        dsm::crypto::sphincs::sphincs_sign(&sk, &derive::fulfillment_signing_digest(&bent))
            .expect("B signs it");
    let own_objects = crate::sdk::sofi_advance::own_closure_objects(&set, &precommit, &preimage)
        .await
        .expect("B's own closure objects");
    let request = crate::sdk::sofi_register::InstallRequest {
        precommit: &precommit,
        preimage: &preimage,
        fulfillment: &bent,
        fulfillment_signature: &bent_signature,
        own_objects: &own_objects,
    };
    let evidence = match ctx
        .verifier()
        .acquire_conformance_evidence(&request.objects())
        .expect("acquire")
    {
        dsm::sofi::resolve::Acquired::Complete(evidence) => evidence,
        dsm::sofi::resolve::Acquired::Exhausted(..) => {
            panic!("the conformance evidence is published, and some of it was not found")
        }
    };
    let records = crate::sdk::sofi_advance::leg_records(&ctx.verifier(), &request.objects())
        .expect("each leg's proof");
    let exercise =
        dsm::sofi::exercise::exercise_from_objects(&request.objects(), &evidence, records)
            .expect("B's exercise");
    recognize_exercise(&exercise.encode()).expect("Core recognizes it");

    // Only the leader of the vault's first key takes it.
    let key = attempt_cell(&set, &m.vault_id, &r0, 0).expect("the vault's first key");
    let seats: Vec<String> = key.routed().route().seats()[1..]
        .iter()
        .map(|id| member_name(id))
        .collect();
    for seat in &seats {
        p.nodes
            .refuse_cell_writes(seat, &[*key.routed().key()])
            .await;
    }
    // The honest writer would not write it; B writes the bytes itself.
    let written = crate::sdk::route_seats::write_recorded(
        &set,
        key.routed(),
        &key.keeps(),
        &exercise.encode(),
    )
    .await
    .expect("the nodes keep whatever they are given");
    assert_eq!(written.leader(), crate::sdk::route_seats::AtLeader::Link);
    for seat in &seats {
        p.nodes.accept_cell_writes(seat).await;
    }

    // A closes the vault: the relay carries B's exercise to finality, Core
    // skips the key it refutes, and A takes the reserves.
    p.a.enter();
    let era_before = balance(&p.a, &m.era);
    realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    assert_eq!(
        balance(&p.a, &m.era),
        era_before + 100,
        "A closed the vault with its own reserve: B's refuted exercise moved nothing"
    );
}

/// Pre-audit 12e, the owner's ruling (2026-10-01): a pair that is already
/// registered is not written again. B's trade registers its pair, and its
/// exercise reaches only the leader of the vault's first key, so the key is
/// held and not yet final; the key's other seats go on refusing it. A then
/// closes the vault: its walk meets the held key, finds B's pair registered,
/// and goes past it without writing the pair. Every member holds exactly the
/// values it held at B's two cells before A's close.
///
/// The close drafted past the held key is not taken: its skip conforms only
/// once the key before it is final (conformance item 5), the seats keep that
/// key short of final, and a producer obtains Valid before it publishes F
/// (SoFi L1738, §6.113). A's close answers the network's status, the earlier
/// attempt not in hand, and nothing of A's moves. Carrying the key to final
/// once the seats take writes is
/// `a_held_key_whose_pair_is_registered_is_carried_to_final_before_the_walk_goes_on`.
///
/// MUTATION CONTROL: a registered pair counted as withheld turns this red:
/// the walk writes B's pair.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_held_key_whose_pair_is_registered_is_passed_without_writing_the_pair() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;

    let q = admitted_position(&p.b) + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's next position pair");
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let r0 = genesis_root_of(&ctx.verifier(), &m.vault_id);
    let attempt = attempt_cell(&set, &m.vault_id, &r0, 0).expect("the first attempt key");
    // Every seat after the leader refuses B's exercise.
    for seat in &attempt.routed().route().seats()[1..] {
        p.nodes
            .refuse_cell_writes(&member_name(seat), &[*attempt.routed().key()])
            .await;
    }

    // B's pair registers; its exercise reaches only the key's leader.
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));
    let client = SetClient::new(&set).expect("a client of the set");
    let held_at = |cell: &dsm::route_chain::RoutedCell| {
        let (namespace, key) = (cell.namespace().to_vec(), *cell.key());
        let client = &client;
        async move { client.held_at(&namespace, &key).await }
    };
    let ful_before = held_at(pair.fulfillment()).await;
    let root_before = held_at(pair.root().routed()).await;
    {
        p.a.enter();
        let (own_a, parents_a) = standing_of(&p.a);
        let ctx = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
        let registration = ctx
            .verifier()
            .read_registration(&p.b.genesis, &p.b.device_id, q, &root)
            .expect("read")
            .expect("decided");
        assert!(
            matches!(registration.registration(), Registration::Registered(..)),
            "B's pair is registered: {:?}",
            registration.registration()
        );
        let held = ctx
            .verifier()
            .read_attempt_cell(&m.vault_id, &r0, 0)
            .expect("read")
            .expect("decided");
        assert!(
            held.exercise().is_some(),
            "B's exercise holds the first key"
        );
        assert_ne!(held.fact(), CellFact::Open);
    }

    // A closes: the walk goes past the held key and writes nothing at B's
    // pair, and the close drafted past it waits on that key.
    let era_before = balance(&p.a, &m.era);
    let r = invoke(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    assert_eq!(
        held_at(pair.fulfillment()).await,
        ful_before,
        "the walk wrote nothing at B's registered pair"
    );
    assert_eq!(held_at(pair.root().routed()).await, root_before);
    assert!(
        !r.success,
        "A's close is not taken while the key before its attempt is short of final"
    );
    let why = r
        .error_message
        .clone()
        .expect("A's close answers why it is not taken");
    assert!(
        why.contains("PriorAttempt") && why.contains("stays withheld"),
        "the close waits on the earlier attempt, as the network's status: {why}"
    );
    assert_eq!(balance(&p.a, &m.era), era_before, "nothing of A's moved");
}

/// SA-72. A key held short of final by an exercise whose pair is already
/// registered is carried to its keys before the walk goes on, not stepped
/// past: Core decides a key only on a final cell, and a trader whose walk
/// stepped past it drafted on an attempt whose skip could not conform until
/// someone else finished the key. B's pair registers and its exercise reaches
/// only the key's leader; the other seats then take writes again, and A's
/// close carries B's exercise until the key is final, and is taken.
/// MUTATION CONTROL: stepping past a held key whose pair is decided, as the
/// walk did, leaves the key short of final and turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_held_key_whose_pair_is_registered_is_carried_to_final_before_the_walk_goes_on() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;

    let q = admitted_position(&p.b) + 1;
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let r0 = genesis_root_of(&ctx.verifier(), &m.vault_id);
    let attempt = attempt_cell(&set, &m.vault_id, &r0, 0).expect("the first attempt key");
    let seats: Vec<String> = attempt.routed().route().seats()[1..]
        .iter()
        .map(|id| member_name(id))
        .collect();
    for seat in &seats {
        p.nodes
            .refuse_cell_writes(seat, &[*attempt.routed().key()])
            .await;
    }
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));
    for seat in &seats {
        p.nodes.accept_cell_writes(seat).await;
    }
    let final_at_first_key = |device: &TestDevice| {
        device.enter();
        let (own, parents) = standing_of(device);
        let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
        let held = ctx
            .verifier()
            .read_attempt_cell(&m.vault_id, &r0, 0)
            .expect("read")
            .expect("decided");
        assert!(
            held.exercise().is_some(),
            "B's exercise holds the first key"
        );
        matches!(
            held.fact(),
            CellFact::Held {
                state: dsm::route_chain::ChainState::Final,
                ..
            }
        )
    };
    assert!(!final_at_first_key(&p.a), "the key is held short of final");

    let r = invoke(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    assert!(r.success, "A's close is taken: {:?}", r.error_message);
    assert!(
        final_at_first_key(&p.a),
        "A's walk carried B's exercise to final"
    );
}

/// SoFi Amendment S40, where S20 (12j) had a root cell naming its fulfillment
/// under another body resolve Invalid for the lineage: under S40 that pair
/// cannot be held at all. `K_root(q)` holds `F` and the `P` its `I_P` fixes,
/// and `C_q` is derived from them, so another body needs another `P`, which
/// `F` does not name.
///
/// B trades with its pair's leader refusing the pair, then writes its pair
/// itself with, at `K_root(q)`, its own signed `F` followed by a `P` that
/// differs from the one `F` names only in `R_realize`. No member keeps
/// either cell of it, and a peer reads no registration at `q`. B's honest
/// pair then registers at the same position, and B's own resolution of `q`
/// is not Invalid: the attempt changed nothing.
///
/// MUTATION CONTROL: dropping `F.precommit_id = PrecommitId(P)` from
/// `sofi::signature::authorize` lets the leader take the pair; this turns red
/// (2026-12-06, restored).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_root_cell_naming_the_fulfillment_under_another_precommit_is_kept_by_no_member() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;
    let invalid = generated::SofiPositionState::Invalid as i32;

    let q = admitted_position(&p.b) + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's next position pair");
    let pair_leader = member_name(pair.fulfillment().route().leader());
    p.nodes
        .refuse_cell_writes(
            &pair_leader,
            &[*pair.fulfillment().key(), *pair.root().routed().key()],
        )
        .await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));
    p.nodes.accept_cell_writes(&pair_leader).await;

    // B's F and P as storage holds them.
    p.b.enter();
    let head = p.b.router().core_sdk.device_head().expect("B's head");
    let fulfillment_id = match head
        .pending_economic_admission()
        .map(|pending| pending.kind)
    {
        Some(dsm::economic::admission::PendingAdmissionKind::SofiFulfillment {
            fulfillment_id,
        }) => fulfillment_id,
        other => panic!("B's pending admission is its fulfillment: {other:?}"),
    };
    let fulfillment = match crate::sdk::sofi_publish::fetch_fulfillment(&set, &fulfillment_id)
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("F is stored under its id: {other:?}"),
    };
    let precommit = match fetch_precommit(&set, fulfillment.body.precommit_id())
        .await
        .expect("read")
    {
        Resolved::Kept(body) => body,
        other => panic!("P is stored under its id: {other:?}"),
    };
    // The same P but for R_realize: another body, and not the P F names.
    let other = TraderPrecommitBody::new(
        *precommit.genesis(),
        *precommit.device_id(),
        precommit.position(),
        *precommit.parent_claim_ref(),
        *precommit.external_commitment(),
        precommit.legs().to_vec(),
        [0x5E; 32],
        *precommit.void_root(),
        *precommit.storage_set_id(),
        precommit.signature_alg(),
        precommit.claimant_public_key(),
    )
    .expect("another P");
    assert_ne!(
        derive::resolution_claim(&other, &fulfillment.body),
        derive::resolution_claim(&precommit, &fulfillment.body)
    );
    assert_ne!(
        derive::precommit_id(&other),
        *fulfillment.body.precommit_id()
    );
    let misbodied = held_claim(&other, &fulfillment.body, &fulfillment.signature);
    let f_bytes = Publication::Fulfillment {
        body: &fulfillment.body,
        signature: &fulfillment.signature,
    }
    .object_bytes()
    .expect("F's envelope");
    if let Ok(written) =
        crate::sdk::route_seats::write_recorded_position(&set, &pair, &f_bytes, &misbodied).await
    {
        assert_ne!(
            crate::sdk::route_seats::pair_at_leader(&written),
            crate::sdk::route_seats::AtLeader::Link,
            "the leader took a pair whose root cell names F under another P"
        );
    }
    let client = SetClient::new(&set).expect("a client of the set");
    for (cell, bytes) in [
        (pair.root().routed(), &misbodied),
        (pair.fulfillment(), &f_bytes),
    ] {
        let held = client.held_at(cell.namespace(), cell.key()).await;
        assert!(
            held.iter()
                .flatten()
                .all(|values| !values.iter().any(|value| value == bytes)),
            "a member keeps part of the pair: {held:?}"
        );
    }

    // A peer reads no registration at q.
    p.a.enter();
    let (own_a, parents_a) = standing_of(&p.a);
    let ctx = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
    if let Ok(read) = ctx
        .verifier()
        .read_registration(&p.b.genesis, &p.b.device_id, q, &root)
        .expect("read")
    {
        assert!(
            !matches!(read.registration(), Registration::Registered(_)),
            "{:?}",
            read.registration()
        );
    }

    // B's honest pair registers at q, and B's verdict is not Invalid.
    assert!(matches!(complete(&p).await, Completion::Written(..)));
    p.a.enter();
    let ctx = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
    let registration = ctx
        .verifier()
        .read_registration(&p.b.genesis, &p.b.device_id, q, &root)
        .expect("read")
        .expect("decided");
    assert!(
        matches!(registration.registration(), Registration::Registered(signed) if signed.body == fulfillment.body),
        "{:?}",
        registration.registration()
    );
    assert_ne!(resolve(&p).await, (q, invalid));
}

/// A fulfillment B signs for position `q`, naming `precommit_id`, as the
/// signed envelope a seat would hold at `K_ful(q)`. B's own key, so it passes
/// any check of who may sign at B's cells; what it names is up to whoever
/// asked B's key to sign, and B's crashed or superseded attempts are of this
/// kind.
fn signed_by_b(
    p: &Pair,
    like: &TraderFulfillmentBody,
    vault_id: &[u8; 32],
    q: u64,
    precommit_id: [u8; 32],
) -> Vec<u8> {
    let stray = TraderFulfillmentBody::new(
        precommit_id,
        vec![[0x5D; 32]],
        vec![AttemptEntry {
            vault_id: *vault_id,
            attempt: 0,
        }],
        q,
        like.signature_alg(),
        like.claimant_public_key(),
        *like.claimant_att_a(),
    )
    .expect("a well-formed F");
    p.b.enter();
    let secret_key = crate::sdk::signing_authority::current_secret_key().expect("B's signing key");
    let signature = dsm::crypto::sphincs::sphincs_sign(
        &secret_key,
        &derive::fulfillment_signing_digest(&stray),
    )
    .expect("B signs");
    Publication::Fulfillment {
        body: &stray,
        signature: &signature,
    }
    .object_bytes()
    .expect("an F envelope")
}

/// Pre-audit item 12, SoFi §17.4 and storage §9: the value holding `K_ful(q)`
/// is the first one the leader's log recognizes, so a fulfillment anywhere
/// else at the key, or after that value in the leader's log, cannot stop the
/// registration being read. B trades and realizes at `q`. Fulfillments B
/// signed naming a precommit that can never be read — the one candidate
/// under its locator is a precommit B signed that one member alone holds, so
/// it is the precommit and never `Stored` — are then written
/// at the leader of `K_ful(q)`, after B's own, and at a member that does not
/// lead `K_ful(q + 1)`, where nothing else is. The vault's owner, walking the
/// vault afresh, reads B's registration and reaches the generation B's trade
/// made; and `q + 1` reads as the open position it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn nothing_but_the_leaders_first_fulfillment_decides_k_ful() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let position = admitted_position(&p.b);
    let q = position + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's position pair at q");
    assert_eq!(realized_trade(&p, &m, 10).await, q);
    let (.., realized_root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let next = position_cells(&set, &p.b.genesis, &p.b.device_id, q + 1, &realized_root)
        .expect("B's position pair at q + 1");

    let clients = SetClient::new(&set).expect("the set's members");
    let member = |id: &[u8]| {
        clients
            .members()
            .iter()
            .find(|member| member.member_id().as_bytes() == id)
            .expect("a member of the set")
    };
    let not_leading = clients
        .members()
        .iter()
        .find(|member| member.member_id().as_bytes() != next.fulfillment().route().leader())
        .expect("a member that does not lead K_ful(q + 1)");

    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let registered = match ctx
        .verifier()
        .read_registration(&p.b.genesis, &p.b.device_id, q, &root)
        .expect("read")
        .expect("decided")
        .registration()
    {
        Registration::Registered(signed) => signed.body.clone(),
        other => panic!("B's fulfillment is registered at q: {other:?}"),
    };

    // A precommit nobody can read: B signed it, and one member alone holds
    // it, so its one candidate is the precommit and never Stored.
    let Resolved::Kept(own_precommit) = fetch_precommit(&set, registered.precommit_id())
        .await
        .expect("read")
    else {
        panic!("B's precommit is published");
    };
    let ours = &own_precommit;
    let lone = TraderPrecommitBody::new(
        *ours.genesis(),
        *ours.device_id(),
        ours.position(),
        *ours.parent_claim_ref(),
        *ours.external_commitment(),
        ours.legs().to_vec(),
        [0x5E; 32],
        *ours.void_root(),
        *ours.storage_set_id(),
        ours.signature_alg(),
        ours.claimant_public_key(),
    )
    .expect("a well-formed P");
    p.b.enter();
    let lone_bytes = Publication::Precommit(&lone)
        .object_bytes()
        .expect("a P envelope");
    let unreadable = derive::precommit_id(&lone);
    not_leading
        .put_immutable(TAG_DSM_SOFI_PRECOMMIT_OBJECT, &lone_bytes)
        .await
        .expect("the member keeps what it is given");
    not_leading
        .append_index(
            TAG_DSM_SOFI_TRADER_PRECOMMIT_ID.source_bytes(),
            &unreadable,
            &dsm::storage_object::immutable_addr(TAG_DSM_SOFI_PRECOMMIT_OBJECT, &lone_bytes),
        )
        .await
        .expect("the member appends what it holds");
    assert!(
        matches!(
            fetch_precommit(&set, &unreadable).await.expect("read"),
            Resolved::Unavailable
        ),
        "the precommit can never be read"
    );

    // After B's own fulfillment, in the leader's log at K_ful(q).
    let at_q = pair.fulfillment();
    let behind = RouteEntry::at_leader(
        at_q.namespace().to_vec(),
        *at_q.key(),
        signed_by_b(&p, &registered, &m.vault_id, q, unreadable),
        at_q.route(),
    );
    // Each carries B's genesis, which F does not: B signed it (A41).
    member(at_q.route().leader())
        .put_cells_proven(&[(
            behind.namespace.clone(),
            behind.key,
            behind.encode(),
            p.b.genesis.to_vec(),
        )])
        .await
        .expect("the leader keeps an F B signed");

    // Alone, at a member that does not lead K_ful(q + 1).
    let at_next = next.fulfillment();
    let aside = RouteEntry::at_leader(
        at_next.namespace().to_vec(),
        *at_next.key(),
        signed_by_b(&p, &registered, &m.vault_id, q + 1, unreadable),
        at_next.route(),
    );
    not_leading
        .put_cells_proven(&[(
            aside.namespace.clone(),
            aside.key,
            aside.encode(),
            p.b.genesis.to_vec(),
        )])
        .await
        .expect("the member keeps an F B signed");

    // The vault's owner reads B's registration at q past what follows it.
    let (own_a, parents_a) = standing_of(&p.a);
    let owner = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
    let walked = owner
        .verifier()
        .chain(&m.vault_id)
        .expect("the owner's chain");
    assert_eq!(head_generation(&walked), 1, "genesis and B's trade");

    // And q + 1 is the open position it is: nothing at its leader.
    let (own, parents) = standing_of(&p.b);
    let fresh = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let open = fresh
        .verifier()
        .read_registration(&p.b.genesis, &p.b.device_id, q + 1, &realized_root)
        .expect("a fulfillment at a member that does not lead the cell stops no read")
        .expect("decided");
    assert!(
        matches!(open.registration(), Registration::Unresolved),
        "{:?}",
        open.registration()
    );
}

/// What a fresh verifier reads of B's position `q` and of the vault's first
/// key at `r0`: the registration, as its variant and which fulfillment it
/// names, and where the walk over that key ends.
fn read_position_and_key(
    p: &Pair,
    set: &crate::sdk::storage_set::StorageSet,
    q: u64,
    root: &[u8; 32],
    vault_id: &[u8; 32],
    r0: &[u8; 32],
) -> (String, WalkOutcome) {
    let (own_a, parents_a) = standing_of(&p.a);
    let ctx = VerifierContext::new(set, Some(own_a), parents_a.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let read = verifier
        .read_registration(&p.b.genesis, &p.b.device_id, q, root)
        .expect("read")
        .expect("decided");
    let named = |signed: &dsm::sofi::publication::Signed<TraderFulfillmentBody>| {
        crate::util::text_id::encode_base32_crockford(&derive::fulfillment_id(&signed.body))
    };
    let registration = match read.registration() {
        Registration::Registered(signed) => format!("Registered({})", named(signed)),
        Registration::Held(signed) => format!("Held({})", named(signed)),
        Registration::NeverRegistered { fulfillment, .. } => {
            format!("NeverRegistered({})", named(fulfillment))
        }
        Registration::RootTaken { .. } => "RootTaken".to_string(),
        Registration::Unresolved => "Unresolved".to_string(),
    };
    let chain = verifier
        .chain_until(vault_id, r0)
        .expect("the vault's chain");
    let walked = verifier
        .walk_parent(
            &BTreeMap::from([(*vault_id, chain)]),
            vault_id,
            r0,
            0,
            WALK_BUDGET,
        )
        .expect("the walk");
    assert_eq!(
        walked.not_established, None,
        "the walk decides every key it meets"
    );
    (registration, walked.outcome)
}

/// Pre-audit item 12, 12j (SoFi Amendment S20): which fulfillment holds
/// `K_ful(q)`, and so the position and every key its exercises hold, is
/// decided from the cells' bytes alone, the same whenever it is read. B first
/// writes, at the leader of its own `K_ful(q)`, a fulfillment `F_a` of its own
/// naming a precommit `P_a` it has not published; then it trades. Its writer
/// finds `F_a` first at `K_ful(q)`'s leader and puts nothing of the pair
/// (MR-STOR-0134), so B writes its `C_q` and its exercise itself, past its own
/// flow, and they land behind `F_a`. A fresh verifier reads the position and
/// the vault's first key before `P_a` is published and again after: the two
/// readings agree; `F_a` holds `K_ful(q)` while `K_root(q)` holds B's other
/// claim, so neither fulfillment ever registers and B has wedged only its own
/// position; and the key B's exercise holds is passed over, never consumed and
/// never left waiting. Before S20 the first read saw B's trade registered, and
/// the second saw it neither registered nor lost, with the key frozen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_position_reads_the_same_before_and_after_a_precommit_is_published() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let position = admitted_position(&p.b);
    let q = position + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root).expect("pair");
    let r0 = {
        let (own, parents) = standing_of(&p.b);
        let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
        genesis_root_of(&ctx.verifier(), &m.vault_id)
    };

    // B's own P_a at p, not published, and B's own F_a naming it at q.
    p.b.enter();
    let public_key = crate::sdk::signing_authority::current_public_key().expect("B's key");
    let secret_key = crate::sdk::signing_authority::current_secret_key().expect("B's key");
    let att_a = crate::sdk::signing_authority::current_att_a().expect("B's AttA");
    let alg = dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F;
    let parent = match economic_lineage::get_admitted()
        .expect("read admitted")
        .expect("an admitted position")
    {
        AdmittedEconomicPosition::SingleRoot { claim_ref, .. } => {
            dsm::sofi::wire::ParentClaimRef::SingleRoot { claim_ref }
        }
        other => panic!("B's p is ordinary: {other:?}"),
    };
    let p_a = TraderPrecommitBody::new(
        p.b.genesis,
        p.b.device_id,
        position,
        parent,
        [0xE1; 32],
        vec![PrecommitLeg {
            vault_id: m.vault_id,
            parent_root: r0,
            setup_ref: [0x5E; 32],
        }],
        [0xA1; 32],
        root,
        set.id(),
        alg,
        &public_key,
    )
    .expect("P_a");
    let f_a = TraderFulfillmentBody::new(
        derive::precommit_id(&p_a),
        vec![[0x5D; 32]],
        vec![AttemptEntry {
            vault_id: m.vault_id,
            attempt: 0,
        }],
        q,
        alg,
        &public_key,
        att_a,
    )
    .expect("F_a");
    let f_sig =
        dsm::crypto::sphincs::sphincs_sign(&secret_key, &derive::fulfillment_signing_digest(&f_a))
            .expect("B signs F_a");
    let envelope = Publication::Fulfillment {
        body: &f_a,
        signature: &f_sig,
    }
    .object_bytes()
    .expect("F_a envelope");
    let cell = pair.fulfillment();
    let entry = RouteEntry::at_leader(
        cell.namespace().to_vec(),
        *cell.key(),
        envelope,
        cell.route(),
    );
    let clients = SetClient::new(&set).expect("the set's members");
    clients
        .members()
        .iter()
        .find(|member| member.member_id().as_bytes() == cell.route().leader())
        .expect("the pair's leader")
        .put_cells_proven(&[(
            entry.namespace.clone(),
            entry.key,
            entry.encode(),
            p.b.genesis.to_vec(),
        )])
        .await
        .expect("the leader keeps an F B signed");

    // B trades: its writer finds F_a first at K_ful(q)'s leader and puts
    // nothing of the pair. Past its own flow, B writes its C_q and its
    // exercise itself, behind F_a.
    let stopped = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert!(!stopped.success, "the trade stops at its taken position");
    write_past_its_own_flow(&p, &set, &pair, PairPart::Claim).await;
    let held = {
        let (own, parents) = standing_of(&p.b);
        let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
        ctx.verifier()
            .read_attempt_cell(&m.vault_id, &r0, 0)
            .expect("read")
            .expect("decided")
    };
    let exercise = held
        .exercise()
        .expect("B's exercise holds the vault's first key");
    assert_eq!(exercise.fulfillment().body.position(), q);
    assert_ne!(exercise.fulfillment().body, f_a);

    let before = read_position_and_key(&p, &set, q, &root, &m.vault_id, &r0);
    p.b.enter();
    crate::sdk::sofi_publish::publish(&set, &Publication::Precommit(&p_a))
        .await
        .expect("P_a is published");
    let after = read_position_and_key(&p, &set, q, &root, &m.vault_id, &r0);

    assert_eq!(
        before, after,
        "the position and the key read the same whenever"
    );
    let f_a_id = crate::util::text_id::encode_base32_crockford(&derive::fulfillment_id(&f_a));
    assert_eq!(
        after.0,
        format!("NeverRegistered({f_a_id})"),
        "F_a holds K_ful(q) and K_root(q) holds B's other claim: neither ever registers"
    );
    assert_eq!(
        after.1,
        WalkOutcome::Unresolved { attempt: 1 },
        "the key B's exercise holds is passed over: its fulfillment can never register"
    );
}

/// B's own completion of its pending position, stages 7 and 8 from what
/// storage holds: what the network took, or what it did not.
async fn complete(p: &Pair) -> Completion {
    let set = canonical_set(NETWORK).expect("the pinned set");
    p.b.enter();
    complete_pending_fulfillment(
        &p.b.router().core_sdk,
        &set,
        &dsm::sofi::resolve::AcceptedGeneses::default(),
        &crate::sdk::sofi_reads::KeptReadings::default(),
    )
    .await
    .expect("a stage the network did not take is its status, not an error")
}

/// SoFi Amendment S7 and storage §3, §6: a trade cut short by a member's
/// failed write is the network status until the write can land, and nothing
/// negative is recorded meanwhile. The position pair's leader refuses the
/// pair when B trades: the head advances and the install cannot reach the
/// leader, so the trade is `RetriesExhausted` at its position — fenced,
/// nothing admitted, no balance moved — and completion names the pair's
/// leader as what the network did not take. When that store takes writes
/// again and the first leg's key is refused at its own leader, completion
/// names that leg and the reads find no exercise: `RetriesExhausted`, still
/// pending, nothing moved. When every write lands, completion is written and
/// the position realizes. A resolve with nothing pending is refused: an
/// error, never the network status.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_trade_cut_short_by_a_refused_write_is_the_network_status_until_it_lands() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let realized = generated::SofiPositionState::Realized as i32;
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;

    // The two cells the trade writes: B's position pair at its next
    // position, and the vault's first attempt key at its genesis root.
    let position = admitted_position(&p.b);
    let q = position + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's next position pair");
    let pair_leader = member_name(pair.fulfillment().route().leader());
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let chain = verifier.chain(&m.vault_id).expect("the vault's chain");
    assert_eq!(head_generation(&chain), 0, "the vault is at its genesis");
    let attempt = attempt_cell(
        &set,
        &m.vault_id,
        &genesis_root_of(&verifier, &m.vault_id),
        0,
    )
    .expect("the first attempt key");
    let attempt_leader = member_name(attempt.routed().route().leader());

    // 1. The pair's leader refuses the pair: the trade is the network status
    // at q, fenced, and completion names the pair's leader.
    p.nodes
        .refuse_cell_writes(
            &pair_leader,
            &[*pair.fulfillment().key(), *pair.root().routed().key()],
        )
        .await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));
    assert_eq!(pending_position(&p.b), Some(q));
    assert_eq!(admitted_position(&p.b), position);
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200)
    );
    assert_eq!(
        complete(&p).await,
        Completion::NotTaken {
            position: q,
            why: NotTaken::PairLeaderUnreached
        }
    );

    // 2. The pair lands and the first leg's key is refused at its leader:
    // completion names the leg, and the reads find no exercise — the
    // network status, recording nothing.
    p.nodes.accept_cell_writes(&pair_leader).await;
    p.nodes
        .refuse_cell_writes(&attempt_leader, &[*attempt.routed().key()])
        .await;
    assert_eq!(
        complete(&p).await,
        Completion::NotTaken {
            position: q,
            why: NotTaken::LegLeaderUnreached(vec![m.vault_id])
        }
    );
    assert_eq!(resolve(&p).await, (q, exhausted));
    assert_eq!(pending_position(&p.b), Some(q));
    assert_eq!(admitted_position(&p.b), position);
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200)
    );
    assert_eq!(balance(&p.b, &m.tkn), 0);

    // 3. Every write lands: completion is written and the position realizes.
    p.nodes.accept_cell_writes(&attempt_leader).await;
    assert!(matches!(complete(&p).await, Completion::Written(..)));
    assert_eq!(resolve(&p).await, (q, realized));
    assert_eq!(pending_position(&p.b), None);
    assert_eq!(admitted_position(&p.b), q);
    let out = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the trade");
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200) - 10
    );
    assert_eq!(balance(&p.b, &m.tkn), out);
    head_agrees_with_admitted_root(&p.b, &[m.era, m.tkn]);

    // 4. Nothing pending: a resolve is refused, not reported as the network
    // status of a position.
    let r = invoke(
        &p.b,
        "sofi.resolve",
        args(&generated::SofiResolveRequest {}),
    )
    .await;
    assert!(
        !r.success,
        "a resolve with nothing pending answered {:?}",
        r.data
    );
}

/// MR-STOR-0134, stage 8's race for a leg key, under SoFi Amendment S44.
/// B's and A's trades are built on one head, and both are cut short at the
/// vault's first key, its leader refusing it. Then A's exercise lands first
/// at that key's leader, just before B's put there. B's put lands behind it,
/// and the leader's log decides the key taken: B's completion is written
/// with the leg taken, and B carries nothing further. Copies of B's exercise
/// are then put at every later seat, as anyone may put there, each carrying
/// the record B's put got at the leader, which is no leader link. A carries
/// its own exercise past the leader, and the key is final for A's exercise,
/// never B's: Core counts none of B's copies at the later seats, though they
/// are there first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_leg_key_another_exercise_gets_to_first_is_taken_and_the_stage_completes() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;

    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let attempt = attempt_cell(
        &set,
        &m.vault_id,
        &genesis_root_of(&ctx.verifier(), &m.vault_id),
        0,
    )
    .expect("the first attempt key");
    let attempt_leader = member_name(attempt.routed().route().leader());
    p.nodes
        .refuse_cell_writes(&attempt_leader, &[*attempt.routed().key()])
        .await;

    // B's trade and A's, both on the vault's head, cut short at its first
    // key: their pairs land, their exercises do not.
    let q = admitted_position(&p.b) + 1;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));
    let a_q = admitted_position(&p.a) + 1;
    let r = invoke(
        &p.a,
        "sofi.trade",
        args(&generated::SofiTradeRequest {
            vault_id: m.vault_id.to_vec(),
            token_in_policy_commit: m.era.to_vec(),
            amount_in_entered: entered(&p.a, &m.era, 7),
            min_amount_out_entered: entered(&p.a, &m.tkn, 1),
            token_out_policy_commit: m.tkn.to_vec(),
        }),
    )
    .await;
    assert_eq!(position_of(&r, "sofi.trade"), (a_q, exhausted));
    p.nodes.accept_cell_writes(&attempt_leader).await;

    // A's exercise is armed to land first at the key's leader, just before
    // the next put there naming that key.
    let rival = pending_trade(&p.a, &set).await.exercise.encode();
    let entry = dsm::route_chain::leader_copy(attempt.routed(), &rival);
    p.nodes.race_next_put(
        &attempt_leader,
        crate::test_support::rival::rival_put(
            &set,
            &attempt_leader,
            (entry.namespace.clone(), entry.key, entry.encode()),
        ),
    );

    let b_exercise = pending_trade(&p.b, &set).await.exercise.encode();
    let completed = match complete(&p).await {
        Completion::Written(completed) => completed,
        other => panic!("B's completion is written: {other:?}"),
    };
    assert!(
        !p.nodes.rival_armed(&attempt_leader),
        "A's exercise landed while B's completion wrote"
    );
    let leg = completed
        .exercise
        .iter()
        .find(|leg| leg.vault_id == m.vault_id)
        .expect("the vault's leg");
    assert_eq!(
        leg.leader,
        crate::sdk::route_seats::AtLeader::Taken,
        "B's put lands behind A's exercise, and the leader's log decides it"
    );
    assert!(
        values_past_the_leader(&set, attempt.routed())
            .await
            .iter()
            .all(|value| *value != b_exercise),
        "B carries nothing of its exercise past the leader"
    );

    // B's exercise at every later seat, first there, each copy carrying the
    // record B's put got at the leader, second there behind A's.
    let routed = attempt.routed();
    let init = dsm::storage_cell::running_hash_init(routed.namespace(), routed.key());
    let after_a = dsm::storage_cell::running_hash_next(
        &init,
        &dsm::storage_cell::entry_digest(&entry.encode()),
    );
    let b_at_leader = dsm::route_chain::leader_copy(routed, &b_exercise);
    let b_record = dsm::route_chain::ChainSlot::Link(dsm::storage_cell::ArrivalRecord {
        member_id: routed.route().leader().to_vec(),
        namespace: routed.namespace().to_vec(),
        key: *routed.key(),
        index: 2,
        running_hash: dsm::storage_cell::running_hash_next(
            &after_a,
            &dsm::storage_cell::entry_digest(&b_at_leader.encode()),
        ),
    });
    let client = SetClient::new(&set).expect("a client of the set");
    for position in 1..routed.route().seats().len() {
        let copy = b_at_leader
            .after_leader(position, b_record.clone(), routed.route())
            .expect("B's copy for the position");
        let seat = routed.route().seat(position).expect("a later seat");
        client
            .member(seat)
            .expect("the seat is a member")
            .put_cells(&[(copy.namespace.clone(), copy.key, copy.encode())])
            .await
            .expect("anyone may put at a seat");
    }

    // A carries its exercise past the leader, where B's copies already are.
    p.a.enter();
    match complete_pending_fulfillment(
        &p.a.router().core_sdk,
        &set,
        &dsm::sofi::resolve::AcceptedGeneses::default(),
        &crate::sdk::sofi_reads::KeptReadings::default(),
    )
    .await
    .expect("A's completion")
    {
        Completion::Written(..) => {}
        other => panic!("A's completion is written: {other:?}"),
    }
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let held = ctx
        .verifier()
        .read_attempt_cell(
            &m.vault_id,
            &genesis_root_of(&ctx.verifier(), &m.vault_id),
            0,
        )
        .expect("read")
        .expect("the key is decided");
    assert_eq!(
        held.value(),
        Some(rival.as_slice()),
        "A's exercise holds the key"
    );
    assert_ne!(held.value(), Some(b_exercise.as_slice()));
    assert!(
        matches!(
            held.fact(),
            CellFact::Held {
                state: ChainState::Final,
                ..
            }
        ),
        "final for A's exercise, B's copies counted for nothing: {:?}",
        held.fact()
    );
}

/// Two trades built on one head, and the slower loses the key (phones,
/// 2026-10-07). B's trade is cut short after its pair lands and before its
/// exercise is written; A trades on the same head and its exercise takes the
/// vault's first key. B's exercise then names a key another exercise holds:
/// its position resolves Void — nothing moved, nothing pending — and B's
/// next trade, built on the vault's new head, realizes. Then A, holding
/// nothing of the vault, walks it past B's next trade: that needs B's lost
/// position resolved by a peer, from public objects (SoFi Amendment S25).
/// Before, B's resolution read the other exercise back as its own and never
/// resolved, and no peer could resolve it either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_trade_that_loses_its_key_to_another_resolves_void_and_the_next_realizes() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let void = generated::SofiPositionState::Void as i32;
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;

    // The vault's first key at its genesis root, refused at its leader.
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let attempt = attempt_cell(
        &set,
        &m.vault_id,
        &genesis_root_of(&ctx.verifier(), &m.vault_id),
        0,
    )
    .expect("the first attempt key");
    let attempt_leader = member_name(attempt.routed().route().leader());
    p.nodes
        .refuse_cell_writes(&attempt_leader, &[*attempt.routed().key()])
        .await;

    // B's trade is cut short: its pair lands, its exercise does not.
    let q = admitted_position(&p.b) + 1;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));
    let b_era = balance(&p.b, &m.era);

    // A trades on the same head, and its exercise takes the key.
    p.nodes.accept_cell_writes(&attempt_leader).await;
    realized_through(
        &p.a,
        "sofi.trade",
        args(&generated::SofiTradeRequest {
            vault_id: m.vault_id.to_vec(),
            token_in_policy_commit: m.era.to_vec(),
            amount_in_entered: entered(&p.a, &m.era, 7),
            min_amount_out_entered: entered(&p.a, &m.tkn, 1),
            token_out_policy_commit: m.tkn.to_vec(),
        }),
    )
    .await;

    // B's position names a key another exercise holds: Void.
    assert_eq!(resolve(&p).await, (q, void));
    assert_eq!(pending_position(&p.b), None);
    assert_eq!(admitted_position(&p.b), q);
    assert_eq!(
        balance(&p.b, &m.era),
        b_era,
        "a Void position moves nothing"
    );

    // B trades again, on the vault's new head, and realizes.
    realized_trade(&p, &m, 10).await;
    assert_eq!(balance(&p.b, &m.era), b_era - 10);

    // Anyone can prove B's lost position Void from public objects (SoFi
    // Amendment S25). B's last trade names it as its parent, so A — holding
    // nothing of the vault — establishes B's last trade only by resolving
    // B's lost position as a peer: the vault's whole chain, A's trade and
    // B's, from the genesis.
    forget_the_vault(&p.a, &m.vault_id);
    let (own_a, parents_a) = standing_of(&p.a);
    let ctx = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
    let walked = ctx.verifier().chain(&m.vault_id).expect("A's chain");
    assert_eq!(
        walked.head().map(|(generation, _)| generation),
        Some(2),
        "A's trade and B's trade after its lost one, established by A"
    );

    // The race again, now with B's parent a realized SoFi position: its
    // claim is the conditional one final at B's own K_root, which a peer
    // reads from storage to rebuild B's lost exercise (as on the phones).
    let head = walked.head().expect("the head").1;
    let attempt = attempt_cell(&set, &m.vault_id, &head, 0).expect("the next key");
    let attempt_leader = member_name(attempt.routed().route().leader());
    p.nodes
        .refuse_cell_writes(&attempt_leader, &[*attempt.routed().key()])
        .await;
    let q = admitted_position(&p.b) + 1;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));
    p.nodes.accept_cell_writes(&attempt_leader).await;
    realized_through(
        &p.a,
        "sofi.trade",
        args(&generated::SofiTradeRequest {
            vault_id: m.vault_id.to_vec(),
            token_in_policy_commit: m.era.to_vec(),
            amount_in_entered: entered(&p.a, &m.era, 7),
            min_amount_out_entered: entered(&p.a, &m.tkn, 1),
            token_out_policy_commit: m.tkn.to_vec(),
        }),
    )
    .await;
    assert_eq!(resolve(&p).await, (q, void));
    realized_trade(&p, &m, 10).await;
    // A reader starts at the vault's newest proof record (SoFi Amendment
    // S36): the trades' records are published first.
    forget_the_vault(&p.a, &m.vault_id);
    let (own_a, parents_a) = standing_of(&p.a);
    let ctx = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
    assert_eq!(
        ctx.verifier()
            .chain(&m.vault_id)
            .expect("A's chain")
            .head()
            .map(|(generation, _)| generation),
        Some(4),
        "past B's second lost trade, whose parent is a conditional SoFi position"
    );
}

/// An owner's own names for its vaults: a vault created with a label lists
/// it, and one created without lists none. Bookkeeping only — what the game
/// recognizes its own market's vaults by.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_vault_keeps_the_name_its_owner_gave_it() {
    let p = Pair::boot(500, 200).await;
    let m = open_market_unset(&p).await;
    let lane =
        create_labelled_vault(&p.a, (m.era, 50), (m.tkn, 500), "wildstate:pool:lane:1").await;
    let listed =
        match payload(&invoke(&p.a, "sofi.vaults", args(&generated::SofiVaultsRequest {})).await) {
            Payload::SofiVaultsResponse(r) => r.vaults,
            other => panic!("sofi.vaults answered {other:?}"),
        };
    let label_of = |id: &[u8; 32]| {
        listed
            .iter()
            .find(|v| v.vault_id == id.to_vec())
            .map(|v| v.label.clone())
            .expect("the vault is listed")
    };
    assert_eq!(label_of(&lane), "wildstate:pool:lane:1");
    assert_eq!(
        label_of(&m.vault_id),
        "",
        "a vault never named lists no name"
    );
}

/// A quote needs no setup (`SofiFindRouteRequest`): a device is quoted a
/// token it never adopted, both ways, and still is once a token it holds
/// takes the same ticker, so that it could never adopt the other. The token's
/// decimals come from its published policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_quote_needs_no_adoption_even_when_its_ticker_is_taken() {
    let p = Pair::boot(500, 200).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 1_000_000).await;
    create_vault(&p.a, (era, 50), (tkn, 5_000)).await;
    let quote = |sold: [u8; 32], received: [u8; 32], entered: String| {
        let p = &p;
        async move {
            let r = invoke(
                &p.b,
                "sofi.findRoute",
                args(&generated::SofiFindRouteRequest {
                    token_in_policy_commit: sold.to_vec(),
                    token_out_policy_commit: received.to_vec(),
                    amount_in_entered: entered,
                }),
            )
            .await;
            assert!(r.success, "sofi.findRoute: {:?}", r.error_message);
            match payload(&r) {
                Payload::SofiFindRouteResponse(r) => r,
                other => panic!("sofi.findRoute answered {other:?}"),
            }
        }
    };
    let both_ways = || async {
        let bought = quote(era, tkn, entered(&p.b, &era, 1)).await;
        assert_eq!(bought.hops.len(), 1, "one vault, ERA for TKN");
        assert!(bought.amount_out > 0);
        assert_eq!(bought.amount_out_display, bought.amount_out.to_string());
        assert_eq!(
            bought.hops[0].amount_out_display,
            bought.amount_out.to_string()
        );
        // 1,000 TKN into 5,000 TKN and 50 ERA base units comes out as 8.
        let sold = quote(tkn, era, "1000".into()).await;
        assert_eq!(sold.hops.len(), 1, "one vault, TKN for ERA");
        assert_eq!(
            sold.amount_in, 1_000,
            "1000 TKN, read at the policy's 0 decimals"
        );
        assert_eq!(
            sold.amount_out_display,
            entered(&p.b, &era, sold.amount_out)
        );
    };

    both_ways().await;

    create_token(&p.b, "TKN", 1_000).await;
    p.b.enter();
    let refused =
        p.b.router()
            .invoke(crate::bridge::AppInvoke {
                method: "tokens.addByAnchor".to_string(),
                args: crate::util::text_id::encode_base32_crockford(&tkn).into_bytes(),
            })
            .await;
    assert!(
        !refused.success,
        "b holds its own TKN, so a's cannot be adopted"
    );
    let why = refused.error_message.expect("a refusal says why");
    assert!(
        why.contains("TICKER_CONFLICT"),
        "refused for its ticker: {why}"
    );
    both_ways().await;
}

/// Five equal vaults of one pair (owner direction, 2026-10-07): a small
/// trade takes one vault alone — a split is within the routing tolerance —
/// and the same trader is quoted the same vault again; a large trade, which a
/// split beats by more than the tolerance, splits across two vaults
/// atomically.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn small_trades_take_one_of_five_equal_vaults_and_large_ones_split() {
    let p = Pair::boot(500, 200).await;
    let m = open_market_unset(&p).await;
    for _ in 0..4 {
        create_vault(&p.a, (m.era, 100), (m.tkn, 1_000)).await;
    }
    let quote = |amount: u64| {
        let p = &p;
        let m = &m;
        async move {
            match payload(
                &invoke(
                    &p.b,
                    "sofi.findRoute",
                    args(&generated::SofiFindRouteRequest {
                        token_in_policy_commit: m.era.to_vec(),
                        token_out_policy_commit: m.tkn.to_vec(),
                        amount_in_entered: entered(&p.b, &m.era, amount),
                    }),
                )
                .await,
            ) {
                Payload::SofiFindRouteResponse(r) => r,
                other => panic!("sofi.findRoute answered {other:?}"),
            }
        }
    };
    // 5 ERA against 100 ERA lanes: a split gives 2.1% more, within the
    // tolerance, so one vault alone.
    let small = quote(5).await;
    assert_eq!(small.hops.len(), 1, "a small trade takes one vault alone");
    assert_eq!(
        quote(5).await.hops[0].vault_id,
        small.hops[0].vault_id,
        "the same trader, the same vault"
    );
    // 6 ERA: a split gives 3.6% more, beyond the tolerance, so it splits.
    assert_eq!(
        quote(6).await.hops.len(),
        2,
        "just past the tolerance, the better split wins"
    );
    let large = quote(60).await;
    assert_eq!(
        large.hops.len(),
        2,
        "a large trade splits across two vaults"
    );
}

/// A quote walks only the route it takes (owner, 2026-11-24: "Once it's
/// satisfied, it could stop", searching "by price at the same time to
/// double-filter it"; SoFi Amendment S37). A opens one vault of ERA against
/// TKN and trades through it, and B is quoted 1 ERA; A opens five more of the
/// pair and trades through each, and B is quoted again. Each candidate is
/// ranked by the genesis published for it and its newest record, with no
/// owner lineage read, no genesis accepted and no head walked; only the
/// route taken is accepted and walked. The second quote asks the nodes no
/// more than the first did for each vault it ranked and did not take.
///
/// MUTATION CONTROL: main's search before 2026-11-24, which accepted every
/// candidate's genesis and walked every head before pricing any, asks 1,668
/// requests more for each vault (run 2026-11-24: 1,595 over one vault, 9,939
/// over six) and fails the bound below; this search asks 719 to 734 over six.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_quote_walks_only_the_route_it_takes() {
    let p = Pair::boot(500, 200).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 1_000_000).await;
    adopt(&p.b, &tkn).await;
    let request = generated::SofiFindRouteRequest {
        token_in_policy_commit: era.to_vec(),
        token_out_policy_commit: tkn.to_vec(),
        amount_in_entered: entered(&p.b, &era, 1),
    };
    let asked = |p: &Pair| -> usize {
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        for node in &p.nodes.nodes {
            for request in node.requests() {
                let kind = request
                    .split('/')
                    .take(5)
                    .map(|part| if part.len() > 24 { "<id>" } else { part })
                    .collect::<Vec<_>>()
                    .join("/");
                *kinds.entry(kind).or_insert(0) += 1;
            }
        }
        println!("SCALE quote by kind: {kinds:?}");
        kinds.values().sum()
    };
    let found = |r: &AppResult| match payload(r) {
        Payload::SofiFindRouteResponse(r) => (r.hops, r.search),
        other => panic!("sofi.findRoute answered {other:?}"),
    };
    let complete = generated::SofiSearch::Complete as i32;

    // Each vault has a trade behind it and that trade's record: what a walk
    // of its head checks.
    let traded = |vault_id: [u8; 32]| {
        args(&generated::SofiTradeRequest {
            vault_id: vault_id.to_vec(),
            token_in_policy_commit: era.to_vec(),
            amount_in_entered: entered(&p.a, &era, 1),
            min_amount_out_entered: entered(&p.a, &tkn, 1),
            token_out_policy_commit: tkn.to_vec(),
        })
    };
    let one = create_vault(&p.a, (era, 50), (tkn, 5_000)).await;
    realized_through(&p.a, "sofi.trade", traded(one)).await;
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let (route, search) = found(&invoke(&p.b, "sofi.findRoute", args(&request)).await);
    let with_one = asked(&p);
    assert_eq!(
        (route.len(), search),
        (1, complete),
        "one hop, every vault seen"
    );
    assert_eq!(route[0].vault_id, one.to_vec());

    for _ in 0..5 {
        let vault_id = create_vault(&p.a, (era, 50), (tkn, 5_000)).await;
        realized_through(&p.a, "sofi.trade", traded(vault_id)).await;
    }
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let (route, search) = found(&invoke(&p.b, "sofi.findRoute", args(&request)).await);
    let with_six = asked(&p);
    assert_eq!(
        (route.len(), search),
        (1, complete),
        "one hop, every vault seen"
    );
    let per_vault = with_six.saturating_sub(with_one) / 5;
    println!(
        "SCALE quote: {with_one} requests over one vault, {with_six} over six, \
         {per_vault} more for each vault ranked and not taken"
    );
    assert!(
        per_vault * 2 < with_one,
        "each vault the quote did not take asked {per_vault} requests, not well below \
         the {with_one} of the quote that walked one vault to its head"
    );

    // SoFi Amendment S44: a vault whose genesis B accepted and kept is quoted
    // from that genesis, re-accepted from its bytes; its locator is not
    // scanned again.
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let (route, _) = found(&invoke(&p.b, "sofi.findRoute", args(&request)).await);
    assert_eq!(route[0].vault_id, one.to_vec());
    let locator = crate::util::text_id::encode_base32_crockford(
        &dsm::sofi::derive::vault_genesis_locator(&one),
    );
    let scans: usize = p
        .nodes
        .nodes
        .iter()
        .map(|node| {
            node.requests()
                .iter()
                .filter(|request| request.contains(&locator))
                .count()
        })
        .sum();
    assert_eq!(
        scans, 0,
        "the kept genesis of the vault quoted is stood on, its locator not scanned"
    );
}

/// SoFi §30, Amendment S16 and storage §4: a route search over vaults the
/// reads do not establish says so. B, never set up with A's vault, is quoted
/// one hop ERA→TKN, found through the two tokens' indexes, the search
/// complete; with the fleet below quorum the search finds no route and says
/// it is partial — never an empty route reported as a complete search; with
/// the fleet back, the one hop again, complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_route_search_that_cannot_see_its_vaults_says_so() {
    let mut p = Pair::boot(500, 200).await;
    let m = open_market_unset(&p).await;
    let request = generated::SofiFindRouteRequest {
        token_in_policy_commit: m.era.to_vec(),
        token_out_policy_commit: m.tkn.to_vec(),
        amount_in_entered: entered(&p.b, &m.era, 10),
    };
    let found = |r: &AppResult| match payload(r) {
        Payload::SofiFindRouteResponse(r) => (r.hops, r.search),
        other => panic!("sofi.findRoute answered {other:?}"),
    };
    let complete = generated::SofiSearch::Complete as i32;
    let partial = generated::SofiSearch::Partial as i32;
    let out = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the hop");
    let (route, search) = found(&invoke(&p.b, "sofi.findRoute", args(&request)).await);
    assert_eq!(search, complete, "every vault of the two tokens was seen");
    assert_eq!(route.len(), 1, "one hop through A's vault");
    assert_eq!(route[0].vault_id, m.vault_id.to_vec());
    assert_eq!((route[0].amount_in, route[0].amount_out), (10, out));

    let down = crate::economic_fixtures::members_to_break_quorum();
    p.nodes.take_down(&down).await;
    let (route, search) = found(&invoke(&p.b, "sofi.findRoute", args(&request)).await);
    assert_eq!(
        (route.len(), search),
        (0, partial),
        "no route, from a search that says it could not see every vault"
    );

    p.nodes.bring_up(&down).await;
    let (route, search) = found(&invoke(&p.b, "sofi.findRoute", args(&request)).await);
    assert_eq!(search, complete);
    assert_eq!(route.len(), 1, "the hop is found again");
    assert_eq!(route[0].amount_out, out);
}

/// `d`'s token `ticker`, created with a policy that forbids it to move
/// between holders.
pub(super) async fn create_non_transferable_token(d: &TestDevice, ticker: &str) -> [u8; 32] {
    let created = invoke(
        d,
        "token.create",
        args(&super::sender_admission_tests::non_transferable_request(
            ticker,
        )),
    )
    .await;
    assert!(created.success, "token.create: {:?}", created.error_message);
    d.enter();
    crate::storage::client_db::token_registry::get_token_by_ticker(ticker)
        .expect("registry read")
        .expect("created token is registered")
        .policy_commit
}

/// Every row every node of `p` holds, in one sorted list.
pub(super) async fn rows_on_the_nodes(p: &Pair) -> Vec<String> {
    let mut rows = Vec::new();
    for node in &p.nodes.nodes {
        rows.extend(node.stored_rows().await);
    }
    rows.sort();
    rows
}

/// What a refused creation must leave as it was: `d`'s balances of `tokens`
/// and its admitted position.
fn holdings(d: &TestDevice, tokens: &[[u8; 32]]) -> (Vec<u64>, u64) {
    (
        tokens.iter().map(|token| balance(d, token)).collect(),
        admitted_position(d),
    )
}

/// MR-SOFI-0311 (SoFi §49, `transferable` at vault creation): an owner's
/// vault over a token whose committed policy forbids transfer is refused
/// before anything moves or is published. Before this, A's own device took
/// the creation and debited both reserves, and every verifier then refused
/// the vault's genesis, B's trade and A's own close alike: the units were
/// stranded (§6.96).
///
/// MUTATION CONTROL: drop the check in `sofi_flow::vault_funding_policies`
/// and the creation publishes its policies and genesis before Core refuses
/// it: the nodes' rows change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_vault_over_a_token_whose_policy_forbids_transfer_is_refused_before_anything_moves() {
    let p = Pair::boot(500, 200).await;
    let notx = create_non_transferable_token(&p.a, "NOTX").await;
    let era = era();
    let before = holdings(&p.a, &[era, notx]);
    // The proof of NOTX's creation goes out on its own thread.
    crate::test_support::two_device::carries_settled().await;
    p.a.enter();
    let rows = rows_on_the_nodes(&p).await;
    let request = generated::SofiCreateVaultRequest {
        token_a_policy_commit: era.to_vec(),
        token_b_policy_commit: notx.to_vec(),
        reserve_a_entered: entered(&p.a, &era, 100),
        reserve_b_entered: entered(&p.a, &notx, 1_000),
        fee_bps: 30,
        label: String::new(),
    };
    let made = invoke(&p.a, "sofi.createVault", args(&request)).await;
    assert!(
        !made.success,
        "a vault over a non-transferable token is refused"
    );
    let why = made.error_message.expect("a refusal says why");
    assert!(why.contains("cannot be locked in a vault"), "{why}");
    assert_eq!(holdings(&p.a, &[era, notx]), before, "nothing moved");
    assert_eq!(rows_on_the_nodes(&p).await, rows, "nothing was published");
}

/// MR-SOFI-0311: the enforcement is Core's. A producer that skips the SDK's
/// early check, here the creation past it (`create_vault_carrying`), is
/// refused in Core's write set before the admission, and nothing moves:
/// carrying the token's own committed policy, which forbids transfer, or
/// carrying no policy at all.
///
/// MUTATION CONTROL: drop the market-leg check in Core's
/// `write_set::funded_tokens_permitted` and A's device admits the creation
/// carrying NOTX's policy: both balances drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_creation_past_the_sdk_check_is_refused_by_core_and_moves_nothing() {
    let p = Pair::boot(500, 200).await;
    let notx = create_non_transferable_token(&p.a, "NOTX").await;
    let era = era();
    p.a.enter();
    let policy = crate::storage::client_db::token_registry::load_policy_verified(&notx)
        .expect("the policy store reads")
        .expect("A holds its own token's policy");
    let (token_a, token_b) = if era < notx { (era, notx) } else { (notx, era) };
    let intent = crate::sdk::sofi_flow::CreateVaultIntent {
        token_a_policy_commit: token_a,
        token_b_policy_commit: token_b,
        reserve_a: 100,
        reserve_b: 100,
        fee_bps: 30,
    };
    let set = canonical_set(NETWORK).expect("the pinned set");
    let before = holdings(&p.a, &[era, notx]);
    for (carried, refusal) in [
        (vec![policy], "cannot be locked in a vault"),
        (
            Vec::new(),
            "carries exactly the committed policy of each funded token",
        ),
    ] {
        p.a.enter();
        let created = crate::sdk::sofi_flow::create_vault_carrying(
            &p.a.router().core_sdk,
            &set,
            &intent,
            carried,
        )
        .await;
        let why = match created {
            Err(e) => e.to_string(),
            Ok(done) => panic!("Core admitted a vault over NOTX: {done:?}"),
        };
        assert!(why.contains(refusal), "{why}");
        assert_eq!(holdings(&p.a, &[era, notx]), before, "nothing moved");
    }
}

/// SoFi L1738 (CONFORMANCE §6.105 A7, MR-SOFI-0217): a producer obtains
/// Valid before it publishes F, and before its head moves. B holds, frozen
/// against its next parent, a prepared trade whose F does not conform (its
/// position is not P's successor), built with the producer's own builders
/// and signed with B's key, as a fault in its producer or its store would
/// leave it. Asked to trade, B completes the prepared fulfillment first
/// (SA-71): its P, P(E) and witnesses are published, F's conformance is
/// Invalid, and F is put to no member, neither by the producer nor by the
/// republish sweep, while B's head does not move and nothing it holds moves.
///
/// MUTATION CONTROL: publishing F before deciding its conformance
/// (`sofi_flow::publish_gated`) turns this red: F is at the members. So does
/// freezing a fulfillment owed to its set instead of withheld
/// (`frozen_publication_artifact::freeze_artifact_with_conn`): the sweep puts
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_fulfillment_that_does_not_conform_is_never_published() {
    use crate::sdk::sofi_sdk::ToPublish;
    use crate::storage::client_db::frozen_publication_artifact as fpa;
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let era_before = balance(&p.b, &m.era);
    let position = admitted_position(&p.b);

    p.b.enter();
    let core = &p.b.router().core_sdk;
    let accepted = dsm::sofi::resolve::AcceptedGeneses::default();
    let kept = crate::sdk::sofi_reads::KeptReadings::default();
    let standing = crate::sdk::sofi_flow::standing(core).expect("B's standing");
    let verifying = standing
        .context_kept(&set, &accepted, &kept)
        .expect("a verifier");
    let intent = crate::sdk::sofi_flow::TradeIntent {
        vault_ids: vec![m.vault_id],
        token_in_policy_commit: m.era,
        token_out_policy_commit: m.tkn,
        amount_in: 10,
        min_amount_out: 1,
    };
    let draft =
        crate::sdk::sofi_flow::draft_trade(core, &set, &intent, &standing, &verifying.verifier())
            .await
            .expect("a draft");
    let evidence = match verifying
        .verifier()
        .acquire_evidence(draft.precommit(), draft.preimage(), &draft.carried())
        .expect("the evidence reads")
    {
        dsm::sofi::resolve::Acquired::Complete(evidence) => evidence,
        dsm::sofi::resolve::Acquired::Exhausted(missing) => {
            panic!("the draft's evidence is in hand: {missing:?}")
        }
    };
    let checked = crate::sdk::sofi_sdk::check_draft(draft, &evidence).expect("a valid draft");
    let (public_key, secret_key) =
        crate::sdk::signing_authority::current_keypair().expect("B's key");
    let att_a = crate::sdk::signing_authority::current_att_a().expect("B's AttA");
    let attempts: Vec<_> = checked
        .precommit()
        .legs()
        .iter()
        .map(|leg| (leg.vault_id, 0))
        .collect();
    let produced = crate::sdk::sofi_sdk::build_fulfillment(&checked, &attempts, att_a)
        .expect("the producer builds F");
    let built = produced
        .publish
        .iter()
        .find_map(|item| match item {
            ToPublish::Fulfillment(body) => Some(body.clone()),
            _ => None,
        })
        .expect("the producer's F");
    let skipping = TraderFulfillmentBody::new(
        *built.precommit_id(),
        built.policy_fulfillment_set().to_vec(),
        built.attempts().to_vec(),
        built.position() + 1,
        built.signature_alg(),
        &public_key,
        att_a,
    )
    .expect("a well-formed F");
    let signature = dsm::crypto::sphincs::sphincs_sign(
        &secret_key,
        &derive::fulfillment_signing_digest(&skipping),
    )
    .expect("B signs F");

    // The prepared trade, frozen against B's parent as the producer freezes
    // what it prepares (SA-71), with that F in place of the producer's.
    let parent = *checked.precommit().void_root();
    let purpose = crate::sdk::sofi_flow::prepared_purpose(checked.precommit().position());
    let key_of = |publication: &Publication<'_>| {
        let bytes = publication.object_bytes().expect("the object encodes");
        (
            crate::sdk::economic_registers::immutable_object_key(publication.namespace(), &bytes),
            dsm::storage_object::immutable_addr(publication.namespace(), &bytes),
            bytes,
        )
    };
    {
        let binding = crate::storage::client_db::get_connection().expect("the store");
        let mut conn = binding.lock().expect("the store");
        let tx = conn.transaction().expect("a transaction");
        for item in &produced.publish {
            let publication = match item {
                ToPublish::Fulfillment(..) => Publication::Fulfillment {
                    body: &skipping,
                    signature: &signature,
                },
                ToPublish::Precommit(body) => Publication::Precommit(body),
                ToPublish::Preimage(preimage) => Publication::Preimage(preimage),
                ToPublish::PolicyFulfillment(body) => Publication::PolicyFulfillment(body),
                ToPublish::PreBalance(balance) => Publication::TraderPreBalance(balance),
                ToPublish::Setup(..) => panic!("B is set up with the vault already"),
            };
            let (key, _, bytes) = key_of(&publication);
            fpa::freeze_artifact_with_conn(&tx, &set.id(), &key, &bytes, &parent, &purpose)
                .expect("frozen");
        }
        tx.commit().expect("the prepared trade is frozen");
    }
    let (f_key, f_addr, _) = key_of(&Publication::Fulfillment {
        body: &skipping,
        signature: &signature,
    });

    let r = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 7))).await;
    let client = SetClient::new(&set).expect("a client of the set");
    assert_eq!(
        client.fetch_verified(&f_addr).await,
        None,
        "the producer put nothing of F"
    );
    assert!(!r.success, "the prepared trade does not complete");
    assert!(
        r.error_message
            .as_deref()
            .is_some_and(|why| why.contains("does not conform")),
        "refused for its conformance, before Core's advance is asked: {:?}",
        r.error_message
    );
    p.b.enter();
    crate::handlers::artifact_republish::republish_unpublished_artifacts()
        .await
        .expect("the sweep runs");
    assert_eq!(
        client.fetch_verified(&f_addr).await,
        None,
        "the sweep put nothing of F"
    );
    assert_eq!(
        fpa::get_artifact(&f_key)
            .expect("the store reads")
            .expect("F is kept")
            .state,
        fpa::ArtifactState::Withheld,
        "F stays withheld"
    );
    assert_eq!(pending_position(&p.b), None, "no transition was made");
    assert_eq!(admitted_position(&p.b), position, "the head did not move");
    assert_eq!(balance(&p.b, &m.era), era_before, "nothing B holds moved");
}

/// CONFORMANCE §6.39, SoFi Amendment S12: once a trader has traded through a
/// vault, the owner's close still resolves. The owner judges the trader's
/// exercise from the exercise's own bytes: the trader's balance before the
/// trade travels in it, so the owner needs nothing of the trader's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_vault_traded_through_closes_for_its_owner() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    let out = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the trade");
    realized_trade(&p, &m, 10).await;
    assert_eq!(balance(&p.b, &m.tkn), out, "B holds what the trade priced");

    let era_before = balance(&p.a, &m.era);
    let tkn_before = balance(&p.a, &m.tkn);
    realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    assert_eq!(
        balance(&p.a, &m.era),
        era_before + 110,
        "the vault's ERA: its reserve and all of B's input"
    );
    assert_eq!(
        balance(&p.a, &m.tkn),
        tkn_before + 1_000 - out,
        "and the TKN B did not take"
    );
}

/// Conditional positions back to back (DSM Amendment A14, the conditional
/// bound): a trader trades three times in a row, so each trade's `P` names the trader's previous
/// trade, a conditional position, as its parent. Every trade resolves
/// Realized, and the owner's close, which judges each of the trader's
/// exercises as a peer's, resolves too: each conditional position is resolved
/// from SoFi's public objects, from the parent one position back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn trades_back_to_back_resolve_and_the_owner_closes_after_them() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    let first = realized_trade(&p, &m, 5).await;
    let second = realized_trade(&p, &m, 5).await;
    let third = realized_trade(&p, &m, 5).await;
    assert_eq!(
        (second, third),
        (first + 1, first + 2),
        "the trades are B's positions back to back"
    );
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200) - 15,
        "B paid for three trades"
    );
    let tkn_held = balance(&p.b, &m.tkn);
    let era_before = balance(&p.a, &m.era);
    realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    assert_eq!(
        balance(&p.a, &m.era),
        era_before + 115,
        "the vault's ERA: its reserve and all three of B's inputs"
    );
    assert!(tkn_held > 0, "B holds what its trades took");
}

/// A vault's history is read at the cycles its seats already closed. The
/// owner walks three back-to-back trades from the vault's genesis with
/// nothing kept: every cell the walk reads was committed in full when the
/// trades settled, so no read asks a seat to close a cycle or a member to
/// sync its mirror, and the walk still establishes all three generations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_vault_walk_over_settled_history_closes_no_cycle() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    for _ in 0..3 {
        realized_trade(&p, &m, 5).await;
    }

    let (own, parents) = standing_of(&p.a);
    {
        let binding = crate::storage::client_db::get_connection().expect("A's store");
        let conn = binding.lock().expect("A's store is not poisoned");
        conn.execute(
            "DELETE FROM sofi_vault_leaf WHERE vault_id = ?1",
            [m.vault_id.as_slice()],
        )
        .expect("forget the vault's leaves");
        conn.execute(
            "DELETE FROM sofi_vault_root WHERE vault_id = ?1",
            [m.vault_id.as_slice()],
        )
        .expect("forget the vault's generations");
    }
    crate::sdk::final_reads::forget_everything();
    for node in &p.nodes.nodes {
        node.forget_requests();
    }

    let set = canonical_set(NETWORK).expect("the pinned set");
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let chain = ctx.verifier().chain(&m.vault_id).expect("the chain");
    assert_eq!(
        chain.head().map(|(generation, _)| generation),
        Some(3),
        "the walk established all three trades"
    );
    let requests: Vec<String> = p.nodes.nodes.iter().flat_map(|n| n.requests()).collect();
    assert!(
        requests.iter().any(|r| r.starts_with("GET /api/v2/cell/")),
        "the walk read the vault's cells"
    );
    let writes: Vec<&String> = requests
        .iter()
        .filter(|r| r.starts_with("POST /api/v2/bytecommit/"))
        .collect();
    assert!(
        writes.is_empty(),
        "settled history closes no cycle and syncs no mirror: {} requests, e.g. {:?}",
        writes.len(),
        writes.first()
    );
}

/// MR-DSM-0331, the record follows Core: what a device recorded of a vault
/// is a cache of what Core established, and no root of a walk. After three
/// trades, each with its proof record (SoFi Amendment S36), the owner's
/// record is forged at the newest record's generation — another root at 3 —
/// and the owner reads the vault as production does. The forged row changes
/// nothing the chain establishes: it starts at the newest record, at 3, and
/// the forged root is in no chain. The record gives way where it contradicts
/// Core, from that generation up, in its own transaction, and the verifier
/// names the replacement: the generation, the root recorded there and the
/// root Core established. A second read finds the record following Core and
/// names nothing.
/// MUTATION CONTROLS: the record refusing Core's root over the forged row,
/// and the replacement left unnamed, each turn this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_forged_vault_record_changes_nothing_a_walk_establishes_and_gives_way_by_name() {
    use crate::storage::client_db::sofi_vault_head;
    use dsm::sofi::resolve::{Contradicted, ReplacedRecord};
    const FORGED: [u8; 32] = [0x5A; 32];
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    for _ in 0..3 {
        realized_trade(&p, &m, 5).await;
    }
    let set = canonical_set(NETWORK).expect("the pinned set");
    let walk = || async {
        let (own, parents) = standing_of(&p.a);
        let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
        let verifier = ctx.verifier();
        let chain = tokio::task::block_in_place(|| verifier.chain(&m.vault_id)).expect("the walk");
        (
            chain,
            verifier.replaced_records().expect("what the walk replaced"),
        )
    };
    let (chain, replaced) = walk().await;
    assert_eq!(chain.head().map(|(generation, _)| generation), Some(3));
    assert_eq!(
        replaced,
        Vec::new(),
        "an honest record gives way to nothing"
    );
    let root_at = |generation: u64| {
        let Some(root) = sofi_vault_head::root_at(&m.vault_id, generation).expect("A's record")
        else {
            panic!("A recorded no generation {generation}");
        };
        root
    };
    let established = root_at(3);
    assert!(chain.names(&established));

    {
        let binding = crate::storage::client_db::get_connection().expect("A's store");
        let conn = binding.lock().expect("A's store is not poisoned");
        conn.execute(
            "UPDATE sofi_vault_root SET root = ?2 WHERE vault_id = ?1 AND generation = 3",
            [m.vault_id.as_slice(), FORGED.as_slice()],
        )
        .expect("forge generation 3");
    }
    assert_eq!(root_at(3), FORGED, "the record is forged");

    let (chain, replaced) = walk().await;
    assert_eq!(
        chain.head().map(|(generation, _)| generation),
        Some(3),
        "the chain stands at the newest record"
    );
    assert!(!chain.names(&FORGED), "the forged root is in no chain");
    assert!(chain.names(&established));
    assert_eq!(
        replaced,
        vec![ReplacedRecord {
            vault_id: m.vault_id,
            generation: 3,
            recorded_root: Some(FORGED),
            established_root: established,
            contradicted: Contradicted::Root,
        }],
        "the walk names the replacement"
    );
    assert_eq!(root_at(3), established, "the record follows Core");
    {
        let binding = crate::storage::client_db::get_connection().expect("A's store");
        let conn = binding.lock().expect("A's store is not poisoned");
        let naming: i64 = conn
            .query_row(
                "SELECT count(*) FROM sofi_vault_root
                  WHERE vault_id = ?1 AND (root = ?2 OR pre_root = ?2)",
                [m.vault_id.as_slice(), FORGED.as_slice()],
                |r| r.get(0),
            )
            .expect("count the rows naming the forged root");
        assert_eq!(naming, 0, "no row names the forged root");
    }

    let (chain, replaced) = walk().await;
    assert_eq!(chain.head().map(|(generation, _)| generation), Some(3));
    assert_eq!(
        replaced,
        Vec::new(),
        "a record that follows Core gives way to nothing"
    );
}

/// Forget everything `d` holds of `vault_id`'s chain, and every read this
/// process kept: a device that keeps nothing of the vault.
fn forget_the_vault(d: &TestDevice, vault_id: &[u8; 32]) {
    d.enter();
    {
        let binding = crate::storage::client_db::get_connection().expect("the store");
        let conn = binding.lock().expect("the store is not poisoned");
        conn.execute(
            "DELETE FROM sofi_vault_leaf WHERE vault_id = ?1",
            [vault_id.as_slice()],
        )
        .expect("forget the vault's leaves");
        conn.execute(
            "DELETE FROM sofi_vault_root WHERE vault_id = ?1",
            [vault_id.as_slice()],
        )
        .expect("forget the vault's generations");
        for table in [
            "sofi_vault_step",
            "sofi_vault_witness",
            "sofi_vault_quarantine",
        ] {
            conn.execute(
                &format!("DELETE FROM {table} WHERE vault_id = ?1"),
                [vault_id.as_slice()],
            )
            .expect("forget the vault's steps, witness and quarantine");
        }
    }
    crate::sdk::final_reads::forget_everything();
}

// ── Per-trade vault proofs (owner ruling 2026-11-22) ───────────────────────

/// B's chain of the vault, as its verifier establishes it now.
fn chain_at_b(p: &Pair, m: &Market) -> dsm::sofi::resolution::VaultChain {
    let (own, parents) = standing_of(&p.b);
    let set = canonical_set(NETWORK).expect("the pinned set");
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let chain = ctx.verifier().chain(&m.vault_id).expect("the chain");
    chain
}

/// `vault_id`'s accepted genesis, as `d`'s verifier accepts it.
fn genesis_at(d: &TestDevice, vault_id: &[u8; 32]) -> dsm::sofi::lineage::AcceptedVaultGenesis {
    let (own, parents) = standing_of(d);
    let set = canonical_set(NETWORK).expect("the pinned set");
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    match ctx
        .verifier()
        .vault_genesis(vault_id)
        .expect("the genesis read")
    {
        dsm::sofi::resolve::VaultGenesis::Accepted(genesis) => *genesis,
        other => panic!("the vault's genesis is not accepted: {other:?}"),
    }
}

/// The generation of `vault_id`'s record in its header leader's last entry,
/// the vault's newest state, as Core verifies it from the accepted genesis.
async fn proven_generations(d: &TestDevice, vault_id: &[u8; 32]) -> Vec<u64> {
    let genesis = genesis_at(d, vault_id);
    let (own, parents) = standing_of(d);
    let set = canonical_set(NETWORK).expect("the pinned set");
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let mut proven: Vec<u64> = ctx
        .verifier()
        .header_records(vault_id, genesis.genesis_root())
        .expect("the header cell read")
        .iter()
        .filter(|record| record.chain_start() == genesis.genesis_root())
        .map(|record| record.header().generation)
        .collect();
    proven.sort_unstable();
    proven.dedup();
    proven
}

/// Owner ruling 2026-11-22, end to end: every trade leaves its vault's state
/// and a proof of every step back to the genesis in one record, and a wallet
/// that holds nothing of the vault starts at the newest one. After three
/// trades, each trade's generation has a record Core verifies. B forgets the
/// vault: the header leader's last entry, the record at generation 3, is read
/// once, and its recursive proof stands for every step below it, so B's chain
/// starts at that record's root; nothing below it is read, checked again or
/// recorded. B then trades from it, the position
/// realizes, B is credited, generation 4 gets its record, and A's chain and
/// B's agree.
///
/// MUTATION CONTROL: a chain that ignores the records
/// (`proof_record_candidates` answering none) starts at the genesis and turns
/// this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_wallet_that_holds_nothing_starts_at_the_newest_proof_and_trades() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    for _ in 0..3 {
        realized_trade(&p, &m, 5).await;
    }
    assert_eq!(
        proven_generations(&p.b, &m.vault_id).await,
        vec![3],
        "the header leader's last entry is the third trade's record"
    );

    forget_the_vault(&p.b, &m.vault_id);
    let chain = chain_at_b(&p, &m);
    assert_eq!(
        (chain.base(), chain.head().map(|h| h.0)),
        (3, Some(3)),
        "B's chain starts at the newest record, its proof standing for the history"
    );
    let rows = crate::storage::client_db::sofi_vault_head::recorded_generations(&m.vault_id)
        .expect("B's record");
    assert_eq!(
        rows.iter().map(|r| r.generation).collect::<Vec<_>>(),
        vec![3],
        "B's record holds nothing below the newest record"
    );

    let tkn_before = balance(&p.b, &m.tkn);
    realized_trade(&p, &m, 5).await;
    assert!(balance(&p.b, &m.tkn) > tkn_before, "B is credited");
    assert_eq!(
        proven_generations(&p.b, &m.vault_id).await,
        vec![4],
        "the trade from the record left the next record"
    );
    let chain = chain_at_b(&p, &m);
    assert_eq!(chain.head().map(|h| h.0), Some(4));
    let (own_a, parents_a) = standing_of(&p.a);
    let set = canonical_set(NETWORK).expect("the pinned set");
    let ctx = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
    assert_eq!(
        ctx.verifier().chain(&m.vault_id).expect("A's chain").head(),
        chain.head(),
        "the owner's chain and B's agree"
    );
}

/// What a wallet holding nothing of a vault reads to stand at its head does
/// not walk the vault's history (owner ruling 2026-11-22: "We shouldn't have
/// to walk the history"). C never traded on the vault; after two, four and
/// eight trades it forgets everything and reads the vault's head. Its chain
/// starts at the newest record every time, whose trade is its parent's last
/// link, read from its own objects and no trader's lineage, and its reads
/// grow only with the probes that find the newest record, one more probe each
/// time the vault's age doubles, never with the trades themselves.
///
/// MUTATION CONTROL: a chain that ignores the records walks from the genesis,
/// holds every generation and reads them all, and turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_reader_that_never_traded_reads_the_head_without_the_history() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    c.fund_admitted(100).await;
    let mut measured = Vec::new();
    let mut trades = 0u64;
    for age in [2u64, 4, 8] {
        while trades < age {
            realized_trade(&p, &m, 5).await;
            trades += 1;
        }
        forget_the_vault(&c, &m.vault_id);
        c.enter();
        {
            let binding = crate::storage::client_db::get_connection().expect("the store");
            let conn = binding.lock().expect("the store is not poisoned");
            conn.execute("DELETE FROM peer_ek_step", [])
                .expect("forget what C holds of any lineage");
        }
        crate::sdk::sofi_reads::forget_judgements();
        for node in &p.nodes.nodes {
            node.forget_requests();
        }
        let (own, parents) = standing_of(&c);
        let set = canonical_set(NETWORK).expect("the pinned set");
        let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
        let chain = ctx.verifier().chain(&m.vault_id).expect("C's chain");
        let reads = p
            .nodes
            .nodes
            .iter()
            .flat_map(|n| n.requests())
            .filter(|r| r.starts_with("GET "))
            .count();
        assert_eq!(
            (chain.base(), chain.head().map(|h| h.0)),
            (age, Some(age)),
            "C's chain starts at the newest record"
        );
        measured.push(reads);
    }
    // From age 2 to 8 the search for the newest record takes at most four
    // more probes, each an index read and a record read at every member.
    let members = p.nodes.nodes.len();
    assert!(
        measured[2] <= measured[0] + 4 * 2 * members,
        "a reader's reads grow only with the probes for the newest record: {measured:?}"
    );
}

/// MR-DSM-0331 under SoFi Amendments S36 and S40: a vault's chain is read
/// from its newest record alone, the header leader's last entry, whose
/// recursive proof stands for the vault's whole history. After two trades,
/// with every member down but the header's leader, B's chain stands at the
/// second generation: no cell of the vault is read. With only the header's
/// leader down, B's chain is a read that failed, never the genesis read as
/// the vault's head.
/// MUTATION CONTROL: `newest_head` answering "no record" for a header it
/// could not read turns the second half red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_walk_that_cannot_read_what_follows_is_not_complete_and_never_the_head() {
    let mut p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    for _ in 0..2 {
        realized_trade(&p, &m, 2).await;
    }
    let (own, parents) = standing_of(&p.b);
    let set = canonical_set(NETWORK).expect("the pinned set");
    let members = crate::sdk::storage_set::as_ccb_members(&set).expect("the set's members");
    let accepted = |ctx: &VerifierContext<'_>| {
        assert!(
            matches!(
                ctx.verifier()
                    .vault_genesis(&m.vault_id)
                    .expect("the genesis read"),
                dsm::sofi::resolve::VaultGenesis::Accepted(..)
            ),
            "B accepts the vault's genesis"
        );
    };
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    accepted(&ctx);
    let header = dsm::sofi::exercise::HeaderCell::new(
        &m.vault_id,
        &genesis_root_of(&ctx.verifier(), &m.vault_id),
        &members,
        &set.id(),
    )
    .expect("the vault's header cell");
    let leader = member_name(header.routed().route().leader());
    let others: Vec<String> = p
        .nodes
        .members()
        .into_iter()
        .map(|(id, ..)| id)
        .filter(|id| *id != leader)
        .collect();

    crate::sdk::final_reads::forget_everything();
    p.nodes.take_down(&others).await;
    let chain = ctx
        .verifier()
        .chain(&m.vault_id)
        .expect("the header's leader answers");
    assert_eq!(
        chain.head().map(|h| h.0),
        Some(2),
        "the chain stands at the newest record, from its leader alone"
    );
    p.nodes.bring_up(&others).await;

    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    accepted(&ctx);
    crate::sdk::final_reads::forget_everything();
    p.nodes.take_down(std::slice::from_ref(&leader)).await;
    let read = ctx.verifier().chain(&m.vault_id);
    p.nodes.bring_up(std::slice::from_ref(&leader)).await;
    match read {
        Err(why) => println!("the chain is not read: {why:?}"),
        Ok(chain) => panic!(
            "a header its leader did not answer for was read as a chain at {:?}",
            chain.head().map(|h| h.0)
        ),
    }
}

/// The market policy an accepted genesis commits; a test's vault is a market.
fn market_of(
    accepted: &dsm::sofi::lineage::AcceptedVaultGenesis,
) -> &dsm::ccb::state::MarketPolicy {
    match accepted.terms() {
        dsm::sofi::lineage::GenesisTerms::Market(market) => market,
        other => panic!("a market vault, not {other:?}"),
    }
}

/// SoFi Amendments S16 and S37: discovery carries no authority, and a
/// ranking carries none either. Under ERA's vault token locator, beside A's
/// real ERA/TKN vault, sit what anyone may append: bytes that are no
/// genesis; the genesis of a vault B claims to own but never created; and
/// the genesis of A's real TKN/TKB vault, which does not trade ERA. B is
/// quoted ERA for TKN: the search may rank the forged vault beside the real
/// one, but accepts a vault only when it tries a route through it, so the
/// quote is through A's real vault, and complete. With a forged genesis at a
/// position B's lineage has not reached, which B could still create, the
/// quote is through A's vault all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn discovery_passes_over_what_is_not_a_vault_of_the_token() {
    use crate::sdk::storage_node_sdk::SetClient;
    use dsm::common::domain_tags::TAG_DSM_SOFI_VAULT_TOKEN_LOCATOR;
    use dsm::crypto::domain::TaggedHashDomain;
    use dsm::sofi::resolve::VaultGenesis;

    let p = Pair::boot(500, 200).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let tkb = create_token(&p.a, "TKB", 10_000).await;
    let first = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    let second = create_vault(&p.a, (tkn, 1_000), (tkb, 1_000)).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let client = SetClient::new(&set).expect("a client of the set");
    let index = TAG_DSM_SOFI_VAULT_TOKEN_LOCATOR.source_bytes();
    let era_locator = derive::vault_token_locator(&era);

    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = ctx.verifier();
    let accepted = |vault: &[u8; 32]| match verifier.vault_genesis(vault).expect("a read") {
        VaultGenesis::Accepted(accepted) => accepted,
        other => panic!("A's vault is accepted, not {other:?}"),
    };

    // Bytes that are no genesis.
    let domain = TaggedHashDomain::try_new(b"DSM/test/not-a-genesis").expect("domain");
    let junk = b"these bytes decode as no vault genesis";
    assert_eq!(client.put_immutable(domain, junk).await, 5);
    let junk_addr = dsm::storage_object::immutable_addr(domain, junk);
    assert_eq!(
        client.append_index(index, &era_locator, &junk_addr).await,
        5
    );

    // A genesis naming B as its owner at a position B's lineage already
    // holds, where B created no vault.
    let real = accepted(&first);
    let forge = |position: u64| {
        let mut forged = real.preimage().clone();
        forged.owner_genesis = p.b.genesis;
        forged.owner_device_id = p.b.device_id;
        forged.create_position = position;
        forged.state.owner_genesis = p.b.genesis;
        forged.state.owner_device_id = p.b.device_id;
        forged.state.create_position = position;
        forged
    };
    let reached = admitted_position(&p.b);
    let forged = forge(reached);
    crate::sdk::sofi_publish::publish(
        &set,
        &Publication::VaultGenesis {
            preimage: &forged,
            market: market_of(&real),
        },
    )
    .await
    .expect("anyone may publish a genesis");

    // A real vault that does not trade ERA, appended under ERA's locator.
    let other = accepted(&second);
    let other_addr = Publication::VaultGenesis {
        preimage: other.preimage(),
        market: market_of(&other),
    }
    .address()
    .expect("an address");
    assert_eq!(
        client.append_index(index, &era_locator, &other_addr).await,
        5
    );

    adopt(&p.b, &tkn).await;
    let request = generated::SofiFindRouteRequest {
        token_in_policy_commit: era.to_vec(),
        token_out_policy_commit: tkn.to_vec(),
        amount_in_entered: entered(&p.b, &era, 10),
    };
    let found = |r: &AppResult| match payload(r) {
        Payload::SofiFindRouteResponse(r) => (
            r.hops
                .iter()
                .map(|hop| hop.vault_id.clone())
                .collect::<Vec<_>>(),
            r.search,
        ),
        other => panic!("sofi.findRoute answered {other:?}"),
    };
    let complete = generated::SofiSearch::Complete as i32;
    let (route, search) = found(&invoke(&p.b, "sofi.findRoute", args(&request)).await);
    assert_eq!(
        route,
        vec![first.to_vec()],
        "through the one vault of ERA and TKN"
    );
    assert_eq!(
        search, complete,
        "every vault the search tried was established, and anything else refuted"
    );

    // A genesis naming a position B's lineage has not reached is not
    // established: B could still create that very vault there. The quote is
    // through A's vault all the same.
    let ahead = forge(reached + 5);
    crate::sdk::sofi_publish::publish(
        &set,
        &Publication::VaultGenesis {
            preimage: &ahead,
            market: market_of(&real),
        },
    )
    .await
    .expect("anyone may publish a genesis");
    let (route, _) = found(&invoke(&p.b, "sofi.findRoute", args(&request)).await);
    assert_eq!(
        route,
        vec![first.to_vec()],
        "and the quote is through A's vault"
    );
}

/// Phone-rig rulings, 2026-10-01: a realized trade shows in the wallet at
/// once, and every token and SoFi event writes its history row. B creates a
/// token (its ERA fee leaves a projection behind), then trades through A's
/// vault, which it has never set up with: `balance.list` reports what the
/// head holds without a restart, and B's history names the token's
/// creation, the setup and the trade, each with every token it moved. A's
/// history names the vault's creation, and its close credits both tokens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_realized_trade_shows_in_balances_and_history_at_once() {
    let p = Pair::boot(500, 200).await;
    let m = open_market_unset(&p).await;
    let tkb = create_token(&p.b, "TKB", 5_000).await;
    let fee = dsm::core::token::TOKEN_CREATION_FEE_ERA;
    assert_eq!(
        listed(&p.b, "ERA").await,
        crate::economic_fixtures::whole_era(200) - fee,
        "the fee shows at once"
    );

    let out = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the trade");
    realized_trade(&p, &m, 10).await;
    assert_eq!(
        (listed(&p.b, "ERA").await, listed(&p.b, "TKN").await),
        (balance(&p.b, &m.era), balance(&p.b, &m.tkn)),
        "the wallet shows what the head holds"
    );
    assert_eq!(
        listed(&p.b, "ERA").await,
        crate::economic_fixtures::whole_era(200) - 10 - fee
    );
    assert_eq!(listed(&p.b, "TKN").await, out);

    let moves = |row: &generated::TransactionInfo| -> Vec<(Vec<u8>, i64)> {
        row.moves
            .iter()
            .map(|m| {
                let amount = i64::try_from(m.amount).expect("this test's amounts are small");
                let signed = match generated::AmountDirection::try_from(m.direction) {
                    Ok(generated::AmountDirection::Credit) => amount,
                    Ok(generated::AmountDirection::Debit) => -amount,
                    other => panic!("a move names no direction: {other:?}"),
                };
                (m.policy_commit.clone(), signed)
            })
            .collect()
    };
    let of = |rows: &[generated::TransactionInfo], kind: generated::TransactionType| {
        rows.iter()
            .filter(|row| row.tx_type == kind as i32)
            .cloned()
            .collect::<Vec<_>>()
    };
    let b_rows = history_rows(&p.b).await;
    let created = of(&b_rows, generated::TransactionType::TxTypeTokenCreate);
    assert_eq!(created.len(), 1, "B's token creation");
    assert_eq!(
        moves(&created[0]),
        vec![(m.era.to_vec(), -(fee as i64)), (tkb.to_vec(), 5_000)],
        "the fee paid and the supply credited"
    );
    let setup = of(&b_rows, generated::TransactionType::TxTypeSofiSetup);
    assert_eq!(setup.len(), 1, "the setup the trade admitted first");
    assert!(setup[0].moves.is_empty(), "a setup moves no token");
    let traded = of(&b_rows, generated::TransactionType::TxTypeSofiTrade);
    assert_eq!(traded.len(), 1, "the trade");
    let mut trade_moves = moves(&traded[0]);
    trade_moves.sort();
    let mut expected = vec![(m.era.to_vec(), -10), (m.tkn.to_vec(), out as i64)];
    expected.sort();
    assert_eq!(trade_moves, expected, "the ERA paid and the TKN received");
    assert!(
        traded[0].moves.iter().all(|m| !m.display_amount.is_empty()),
        "each movement rendered for display"
    );

    let a_rows = history_rows(&p.a).await;
    let vault = of(&a_rows, generated::TransactionType::TxTypeVaultCreate);
    assert_eq!(vault.len(), 1, "A's vault creation");
    let mut vault_moves = moves(&vault[0]);
    vault_moves.sort();
    let mut paid_in = vec![(m.era.to_vec(), -100), (m.tkn.to_vec(), -1_000)];
    paid_in.sort();
    assert_eq!(vault_moves, paid_in, "both reserves paid in");

    realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    let closed = of(
        &history_rows(&p.a).await,
        generated::TransactionType::TxTypeSofiClose,
    );
    assert_eq!(closed.len(), 1, "A's close");
    let mut close_moves = moves(&closed[0]);
    close_moves.sort();
    let mut released = vec![
        (m.era.to_vec(), 110),
        (m.tkn.to_vec(), (1_000 - out) as i64),
    ];
    released.sort();
    assert_eq!(close_moves, released, "both reserves credited");
    assert_eq!(
        (listed(&p.a, "ERA").await, listed(&p.a, "TKN").await),
        (balance(&p.a, &m.era), balance(&p.a, &m.tkn)),
        "and the owner's wallet shows them at once"
    );
}

/// SoFi Amendment S19: one order filled through two vaults of the same
/// pair. A opens two ERA/TKN vaults; B, set up with neither, asks for an
/// amount that fills better split across both. The search proposes both
/// vaults, each hop ERA→TKN, the inputs summing to B's amount and giving more
/// than either vault alone; the route sets up with each and realizes, B's ERA
/// is debited the whole amount and its TKN credited the sum, and each vault
/// moved by its own leg — and a walker that is not B (the owner) sees both
/// legs, past B's conditional positions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn one_order_fills_through_two_vaults_of_the_same_pair() {
    let p = Pair::boot(500, 200).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let one = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    let two = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    adopt(&p.b, &tkn).await;

    let amount = 60;
    let route = match payload(
        &invoke(
            &p.b,
            "sofi.findRoute",
            args(&generated::SofiFindRouteRequest {
                token_in_policy_commit: era.to_vec(),
                token_out_policy_commit: tkn.to_vec(),
                amount_in_entered: entered(&p.b, &era, amount),
            }),
        )
        .await,
    ) {
        Payload::SofiFindRouteResponse(r) => r,
        other => panic!("sofi.findRoute answered {other:?}"),
    };
    let quoted = route.hops.clone();
    assert_eq!(quoted.len(), 2, "split across the two vaults");
    let mut vaults: Vec<Vec<u8>> = quoted.iter().map(|h| h.vault_id.clone()).collect();
    vaults.sort();
    let mut both = vec![one.to_vec(), two.to_vec()];
    both.sort();
    assert_eq!(vaults, both);
    for hop in &quoted {
        assert_eq!(
            (
                hop.token_in_policy_commit.clone(),
                hop.token_out_policy_commit.clone()
            ),
            (era.to_vec(), tkn.to_vec()),
            "every leg trades the one pair"
        );
    }
    assert_eq!(quoted.iter().map(|h| h.amount_in).sum::<u64>(), amount);
    let total: u64 = quoted.iter().map(|h| h.amount_out).sum();
    let alone = dsm::dlv::route_commit::constant_product_output(amount, 100, 1_000, 30)
        .expect("one vault prices the whole amount");
    assert!(
        total > alone,
        "the split gives {total}, one vault alone {alone}"
    );
    assert_eq!(
        (route.shape, route.amount_in, route.amount_out),
        (generated::SofiRouteShape::Split as i32, amount, total),
        "the route is quoted as one split: what it takes and the sum it gives"
    );
    assert_eq!(route.amount_out_display, entered(&p.b, &tkn, total));

    realized_through(
        &p.b,
        "sofi.route",
        args(&generated::SofiRouteRequest {
            vault_ids: quoted.iter().map(|h| h.vault_id.clone()).collect(),
            token_in_policy_commit: era.to_vec(),
            amount_in_entered: entered(&p.b, &era, amount),
            min_amount_out_entered: entered(&p.b, &tkn, total),
            token_out_policy_commit: tkn.to_vec(),
        }),
    )
    .await;
    assert_eq!(setups(&p.b).await, 2, "B set up with each vault first");
    let traded: Vec<_> = history_rows(&p.b)
        .await
        .into_iter()
        .filter(|row| row.tx_type == generated::TransactionType::TxTypeSofiTrade as i32)
        .collect();
    assert_eq!(traded.len(), 1, "one row for the one order");
    let mut named: Vec<&str> = traded[0].recipient.split(", ").collect();
    named.sort_unstable();
    let ids = [
        crate::util::text_id::encode_base32_crockford(&one),
        crate::util::text_id::encode_base32_crockford(&two),
    ];
    let mut both_named: Vec<&str> = ids.iter().map(String::as_str).collect();
    both_named.sort_unstable();
    assert_eq!(
        named, both_named,
        "the row names both vaults the order filled through"
    );
    assert_eq!(
        balance(&p.b, &era),
        crate::economic_fixtures::whole_era(200) - amount,
        "the whole amount paid"
    );
    assert_eq!(balance(&p.b, &tkn), total, "the sum of both legs received");

    let held =
        match payload(&invoke(&p.a, "sofi.vaults", args(&generated::SofiVaultsRequest {})).await) {
            Payload::SofiVaultsResponse(r) => r.vaults,
            other => panic!("sofi.vaults answered {other:?}"),
        };
    for hop in &quoted {
        let vault = held
            .iter()
            .find(|v| v.vault_id == hop.vault_id)
            .expect("the owner lists the vault");
        let (era_reserve, tkn_reserve) = if era < tkn {
            (vault.reserve_a, vault.reserve_b)
        } else {
            (vault.reserve_b, vault.reserve_a)
        };
        assert_eq!(
            (era_reserve, tkn_reserve, vault.generation),
            (100 + hop.amount_in, 1_000 - hop.amount_out, 1),
            "each vault moved by its own leg"
        );
    }
}

/// A trade whose vault moves under it goes on from the head it moved to. B
/// reads the vault's header; A's swap then consumes the head it names, before
/// B drafts. B's walk finds that head consumed and drafts at the one A's swap
/// left, and every later stage of B's trade takes the vault from there, though
/// the header it read first names the head before: its proof is made, its
/// exercise is written and its position resolves Realized in the same trade.
/// MUTATION CONTROL: `chain_past_withheld_pairs` not keeping the consuming
/// exercise leaves B's proof without the vault at its leg's parent: the
/// position stays unresolved, `RetriesExhausted`: red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_trade_whose_vault_moved_after_its_header_was_read_is_carried_out() {
    use crate::sdk::sofi_flow::{draft_trade, exercise_draft, PositionState};
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    realized_trade(&p, &m, 10).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let era_before = balance(&p.b, &m.era);

    p.b.enter();
    let accepted = dsm::sofi::resolve::AcceptedGeneses::default();
    let kept = crate::sdk::sofi_reads::KeptReadings::default();
    let read_first = {
        let standing =
            crate::sdk::sofi_flow::standing(&p.b.router().core_sdk).expect("B's standing");
        let verifying = standing
            .context_kept(&set, &accepted, &kept)
            .expect("a verifier");
        let chain = verifying
            .verifier()
            .chain(&m.vault_id)
            .expect("B reads the vault");
        chain.head().expect("its head").1
    };

    let moved = invoke(&p.a, "sofi.trade", args(&trade_request(&p, &m, 5))).await;
    let (_, state) = position_of(&moved, "sofi.trade");
    assert_eq!(state, generated::SofiPositionState::Realized as i32);
    crate::test_support::two_device::carries_settled().await;

    p.b.enter();
    let core = &p.b.router().core_sdk;
    let standing = crate::sdk::sofi_flow::standing(core).expect("B's standing");
    let verifying = standing
        .context_kept(&set, &accepted, &kept)
        .expect("a verifier");
    let intent = crate::sdk::sofi_flow::TradeIntent {
        vault_ids: vec![m.vault_id],
        token_in_policy_commit: m.era,
        token_out_policy_commit: m.tkn,
        amount_in: 10,
        min_amount_out: 1,
    };
    let draft = draft_trade(core, &set, &intent, &standing, &verifying.verifier())
        .await
        .expect("a draft");
    assert_ne!(
        draft.precommit().legs()[0].parent_root,
        read_first,
        "B drafts at the head A's swap left"
    );
    let outcome = exercise_draft(
        core,
        &set,
        &verifying,
        draft,
        &accepted,
        &crate::sdk::vault_proof_io::PositionTurn::take().await,
    )
    .await
    .expect("the trade runs");
    assert_eq!(outcome.state, PositionState::Realized);
    assert_eq!(balance(&p.b, &m.era), era_before - 10);
}

/// A trade reads its vault's open head cell once for each walk that needs
/// it. B, set up with nothing, trades one hop through A's vault: the check
/// before the setup walks the vault, the trade walks it and finds its live
/// attempt, and the draft walks it again at the parent it names. A walk that
/// stops on the open key hands that reading on, so the key is not read again
/// to learn what the walk just read; every reading is still a fresh one for
/// its walk, since the cell is open. The trade realizes and pays what the
/// vault prices, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_trade_reads_its_vaults_open_head_once_per_walk() {
    let p = Pair::boot(500, 200).await;
    let m = open_market_unset(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (own, parents) = standing_of(&p.a);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let r0 = genesis_root_of(&ctx.verifier(), &m.vault_id);
    let key = attempt_cell(&set, &m.vault_id, &r0, 0).expect("the head's first key");
    let head = format!(
        "GET /api/v2/cell/{}",
        crate::util::text_id::encode_base32_crockford(key.routed().key())
    );
    let leader = member_name(key.routed().route().leader());

    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let traded = invoke(&p.b, "sofi.trade", args(&trade_request(&p, &m, 10))).await;
    let asked: Vec<String> = p.nodes.nodes.iter().flat_map(|n| n.requests()).collect();
    let (_position, state) = position_of(&traded, "sofi.trade");
    assert_eq!(state, generated::SofiPositionState::Realized as i32);
    let out = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the hop");
    assert_eq!(
        balance(&p.b, &m.tkn),
        out,
        "B receives what the vault priced"
    );
    assert_eq!(
        balance(&p.b, &m.era),
        crate::economic_fixtures::whole_era(200) - 10,
        "and pays what it gave"
    );
    // Each reading asks every seat of the head's route once, and the leader
    // is also asked by the writer's pre-read. With each walk's reading of the
    // key it stopped on handed on, no seat is asked more than seven times in
    // this trade for the walks; reading that key again after each walk asked
    // every seat eleven times, the leader twelve. Once B's exercise holds the
    // key final, the resolution relying on it reads it once more, afresh, for
    // the check of its completion proof (SoFi Amendment S10; owner ruling
    // 2026-10-24): eight. The leader is asked once more, for B's exercise:
    // the writer reads the leader's log again after its put, and decides from
    // that log whether its own value is first there or the write was taken
    // (MR-STOR-0134, owner ruling 4 of 2026-10-27): nine.
    let reads =
        |n: &crate::test_support::nodes::Node| n.requests().iter().filter(|r| **r == head).count();
    let all = asked.iter().filter(|r| **r == head).count();
    let at_leader = p
        .nodes
        .nodes
        .iter()
        .filter(|n| n.member_id == leader)
        .map(reads)
        .max()
        .expect("the leader is a member");
    let elsewhere = p
        .nodes
        .nodes
        .iter()
        .filter(|n| n.member_id != leader)
        .map(reads)
        .max()
        .expect("the route has later seats");
    assert!(
        at_leader <= 9,
        "the leader was asked for the head {at_leader} times ({all} requests in all)"
    );
    assert!(
        elsewhere <= 8,
        "a later seat was asked for the head {elsewhere} times ({all} requests in all)"
    );

    // A second trade through the same vault stands on the setup the first
    // admitted: no second setup, and no check before one.
    assert_eq!(
        setups(&p.b).await,
        1,
        "the first trade set up with the vault"
    );
    realized_trade(&p, &m, 10).await;
    assert_eq!(setups(&p.b).await, 1, "the second trade reused the setup");
}

/// SoFi §27 (MR-SOFI-0255) as Amendment S16 leaves it: the app reaches SoFi
/// through exactly its eight routes. Each, sent through the production
/// router, reaches its producer and answers with the result §27 names:
/// - `sofi.createVault`: A opens a vault on ERA/TKN and one on TKN/TKB.
/// - `sofi.findRoute`: B, set up with neither, is quoted ERA→TKN→TKB: two
///   hops found through the tokens' indexes, each priced at its vault's head.
/// - `sofi.route`: B takes those two hops, setting up with each vault first,
///   and receives what they priced.
/// - `sofi.relay`: A carries B's route position with nothing from B: the
///   position pair's two cells and each hop's key.
/// - `sofi.trade`: B takes the one hop ERA→TKN at its quote, reusing its
///   setup.
/// - `sofi.close`: A closes its TKN/TKB vault, setting up with it first, and
///   receives both reserves.
/// - `sofi.vaults`: A sees both its vaults at their heads.
/// - `sofi.resolve`: resolves each position its route's own rounds left
///   pending, and with nothing pending its producer refuses.
///
/// A ninth `sofi.` method reaches no SoFi route: the router refuses it, and
/// `sofi.setup` is no longer one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn every_sofi_route_reaches_its_producer() {
    let p = Pair::boot(500, 200).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let tkb = create_token(&p.a, "TKB", 10_000).await;
    let first = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    let second = create_vault(&p.a, (tkn, 1_000), (tkb, 1_000)).await;
    assert_eq!(balance(&p.a, &tkn), 8_000, "A funded both vaults' TKN");
    assert_eq!(balance(&p.a, &tkb), 9_000, "and the second's TKB");
    for token in [&tkn, &tkb] {
        adopt(&p.b, token).await;
    }

    let routed = |r: &AppResult| match payload(r) {
        Payload::SofiFindRouteResponse(r) => r,
        other => panic!("sofi.findRoute answered {other:?}"),
    };
    let hops = |r: &AppResult| routed(r).hops;
    let search = |token_out: &[u8; 32]| {
        args(&generated::SofiFindRouteRequest {
            token_in_policy_commit: era.to_vec(),
            token_out_policy_commit: token_out.to_vec(),
            amount_in_entered: entered(&p.b, &era, 10),
        })
    };
    let one = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the first vault prices its hop");
    let two = dsm::dlv::route_commit::constant_product_output(one, 1_000, 1_000, 30)
        .expect("the second vault prices its hop");
    let chain = routed(&invoke(&p.b, "sofi.findRoute", search(&tkb)).await);
    assert_eq!(
        (chain.shape, chain.amount_in, chain.amount_out),
        (generated::SofiRouteShape::Chain as i32, 10, two),
        "a chain gives its last hop's output"
    );
    let quoted: Vec<_> = chain
        .hops
        .into_iter()
        .map(|h| {
            (
                h.vault_id,
                h.token_in_policy_commit,
                h.token_out_policy_commit,
                h.amount_in,
                h.amount_out,
            )
        })
        .collect();
    assert_eq!(
        quoted,
        vec![
            (first.to_vec(), era.to_vec(), tkn.to_vec(), 10, one),
            (second.to_vec(), tkn.to_vec(), tkb.to_vec(), one, two),
        ],
        "ERA→TKN→TKB through the two vaults, with no setup behind the quote"
    );
    assert_eq!(setups(&p.b).await, 0, "a quote sets up with nothing");

    let routed = realized_through(
        &p.b,
        "sofi.route",
        args(&generated::SofiRouteRequest {
            vault_ids: vec![first.to_vec(), second.to_vec()],
            token_in_policy_commit: era.to_vec(),
            amount_in_entered: entered(&p.b, &era, 10),
            min_amount_out_entered: entered(&p.b, &tkb, two),
            token_out_policy_commit: tkb.to_vec(),
        }),
    )
    .await;
    assert_eq!(
        setups(&p.b).await,
        2,
        "the route set up with each vault first"
    );
    assert_eq!(
        balance(&p.b, &era),
        crate::economic_fixtures::whole_era(200) - 10,
        "the route took 10 base units"
    );
    assert_eq!(balance(&p.b, &tkb), two, "and gave what its hops priced");
    assert_eq!(balance(&p.b, &tkn), 0, "and kept nothing on the way");

    let relayed = match payload(
        &invoke(
            &p.a,
            "sofi.relay",
            args(&generated::SofiRelayRequest {
                trader_genesis: p.b.genesis.to_vec(),
                trader_device_id: p.b.device_id.to_vec(),
                position: routed,
            }),
        )
        .await,
    ) {
        Payload::SofiRelayResponse(r) => r.cells_written,
        other => panic!("sofi.relay answered {other:?}"),
    };
    assert_eq!(
        relayed, 4,
        "the position pair's two cells and both hops' keys"
    );

    let quote = hops(&invoke(&p.b, "sofi.findRoute", search(&tkn)).await);
    assert_eq!(quote.len(), 1, "one hop ERA→TKN");
    let bought = quote[0].amount_out;
    realized_through(
        &p.b,
        "sofi.trade",
        args(&generated::SofiTradeRequest {
            vault_id: first.to_vec(),
            token_in_policy_commit: era.to_vec(),
            amount_in_entered: entered(&p.b, &era, 10),
            min_amount_out_entered: entered(&p.b, &tkn, bought),
            token_out_policy_commit: tkn.to_vec(),
        }),
    )
    .await;
    assert_eq!(setups(&p.b).await, 2, "the trade reused its setup");
    assert_eq!(
        balance(&p.b, &era),
        crate::economic_fixtures::whole_era(200) - 20,
        "the trade took 10 more"
    );
    assert_eq!(balance(&p.b, &tkn), bought, "and gave what it was quoted");

    realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: second.to_vec(),
        }),
    )
    .await;
    assert_eq!(setups(&p.a).await, 1, "the owner's close set up first");
    assert_eq!(
        balance(&p.a, &tkb),
        10_000 - two,
        "the close released every TKB B does not hold"
    );
    assert_eq!(
        balance(&p.a, &tkn),
        8_000 + 1_000 + one,
        "and the vault's TKN: its reserve and the first hop's output"
    );

    let vaults =
        match payload(&invoke(&p.a, "sofi.vaults", args(&generated::SofiVaultsRequest {})).await) {
            Payload::SofiVaultsResponse(r) => r.vaults,
            other => panic!("sofi.vaults answered {other:?}"),
        };
    let seen: BTreeMap<Vec<u8>, (u64, u64, u64, i32)> = vaults
        .into_iter()
        .map(|v| {
            (
                v.vault_id,
                (v.reserve_a, v.reserve_b, v.generation, v.status),
            )
        })
        .collect();
    let first_reserves = if era < tkn {
        (100 + 20, 1_000 - one - bought)
    } else {
        (1_000 - one - bought, 100 + 20)
    };
    assert_eq!(
        seen,
        BTreeMap::from([
            (
                first.to_vec(),
                (
                    first_reserves.0,
                    first_reserves.1,
                    2,
                    generated::SofiVaultStatus::Active as i32
                )
            ),
            (
                second.to_vec(),
                (0, 0, 2, generated::SofiVaultStatus::Retired as i32)
            ),
        ]),
        "A's two vaults at their heads: the first traded through twice, the second closed"
    );

    let nothing_pending = invoke(
        &p.b,
        "sofi.resolve",
        args(&generated::SofiResolveRequest {}),
    )
    .await;
    let Some(refusal) = nothing_pending.error_message else {
        panic!(
            "a resolve with nothing pending answered {:?}",
            nothing_pending.data
        )
    };
    assert!(
        refusal.starts_with("sofi.resolve: ")
            && refusal.contains("no pending admission: nothing to resolve"),
        "sofi.resolve's producer refuses: {refusal}"
    );

    let unknown = invoke(&p.b, "sofi.quote", args(&generated::SofiResolveRequest {})).await;
    let Some(refusal) = unknown.error_message else {
        panic!("sofi.quote answered {:?}", unknown.data)
    };
    assert!(
        refusal.starts_with("unknown invoke method: 'sofi.quote'"),
        "the router refuses a method that is no SoFi route: {refusal}"
    );
}

/// The reads of a live verifier, counting the owner lineages it walks, the
/// genesis locators it scans and the trader lineages it asks for. Every read
/// is the live one, except the preimage of `withheld_preimage`'s `E`, which
/// this verifier cannot get, and a trader's lineage under `lineage_invalid`.
struct CountingReads<'a> {
    live: &'a crate::sdk::sofi_reads::LiveSofiReads<'a>,
    owner_walks: std::sync::atomic::AtomicUsize,
    genesis_scans: std::sync::atomic::AtomicUsize,
    withheld_preimage: Option<[u8; 32]>,
    /// How many times a trader's lineage was asked for.
    lineage_reads: std::sync::atomic::AtomicUsize,
    /// When set, every trader's lineage reads as Invalid, for this reason:
    /// what a walk finds of a trader that never held what it spent.
    lineage_invalid: Option<&'static str>,
}

impl CountingReads<'_> {
    fn counts(&self) -> (usize, usize) {
        use std::sync::atomic::Ordering::SeqCst;
        (
            self.owner_walks.load(SeqCst),
            self.genesis_scans.load(SeqCst),
        )
    }
}

impl dsm::sofi::resolve::SofiReads for CountingReads<'_> {
    fn cell(
        &self,
        cell: &dsm::route_chain::RoutedCell,
        keep: &(dyn Fn(&dsm::route_chain::RouteEntry) -> bool + Sync),
    ) -> Result<dsm::route_chain::CellEvidence, dsm::sofi::resolve::ReadFailure> {
        self.live.cell(cell, keep)
    }
    fn precommit(
        &self,
        id: &[u8; 32],
    ) -> Result<
        dsm::sofi::storage::Resolved<dsm::sofi::wire::TraderPrecommitBody>,
        dsm::sofi::resolve::ReadFailure,
    > {
        self.live.precommit(id)
    }
    fn preimage(
        &self,
        external_commitment: &[u8; 32],
    ) -> Result<
        dsm::sofi::storage::Resolved<dsm::sofi::wire::SettlementPreimage>,
        dsm::sofi::resolve::ReadFailure,
    > {
        if self.withheld_preimage == Some(*external_commitment) {
            return Ok(dsm::sofi::storage::Resolved::Unavailable);
        }
        self.live.preimage(external_commitment)
    }
    fn fulfillment(
        &self,
        id: &[u8; 32],
    ) -> Result<
        dsm::sofi::storage::Resolved<
            dsm::sofi::publication::Signed<dsm::sofi::wire::TraderFulfillmentBody>,
        >,
        dsm::sofi::resolve::ReadFailure,
    > {
        self.live.fulfillment(id)
    }
    fn setup_bytes(
        &self,
        setup_ref: &[u8; 32],
    ) -> Result<dsm::sofi::storage::Resolved<Vec<u8>>, dsm::sofi::resolve::ReadFailure> {
        self.live.setup_bytes(setup_ref)
    }
    fn stored_bytes(
        &self,
        addr: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, dsm::sofi::resolve::ReadFailure> {
        self.live.stored_bytes(addr)
    }
    fn immutable_object(
        &self,
        namespace: dsm::crypto::domain::TaggedHashDomain<'static>,
        inner: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, dsm::sofi::resolve::ReadFailure> {
        self.live.immutable_object(namespace, inner)
    }
    fn token_policy_bytes(
        &self,
        policy_commit: &[u8; 32],
    ) -> Result<Vec<u8>, dsm::sofi::resolve::ReadFailure> {
        self.live.token_policy_bytes(policy_commit)
    }
    fn vault_genesis_candidates(
        &self,
        vault_id: &[u8; 32],
    ) -> Result<
        dsm::sofi::storage::Discovered<(dsm::sofi::wire::VaultGenesisPreimage, Vec<u8>)>,
        dsm::sofi::resolve::ReadFailure,
    > {
        self.genesis_scans
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.live.vault_genesis_candidates(vault_id)
    }
    fn vault_token_candidates(
        &self,
        token: &[u8; 32],
    ) -> Result<dsm::sofi::storage::Discovered<[u8; 32]>, dsm::sofi::resolve::ReadFailure> {
        self.live.vault_token_candidates(token)
    }
    fn escrow_cell_candidates(
        &self,
        verdict_cell: &[u8; 32],
    ) -> Result<dsm::sofi::storage::Discovered<[u8; 32]>, dsm::sofi::resolve::ReadFailure> {
        self.live.escrow_cell_candidates(verdict_cell)
    }
    fn vault_owner(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<dsm::sofi::resolve::VaultOwner, dsm::economic::provenance::PeerLineageFailure> {
        self.owner_walks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.live.vault_owner(genesis, device_id, position)
    }
    fn carries(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Vec<Vec<u8>>, dsm::sofi::resolve::ReadFailure> {
        self.live.carries(genesis, device_id, position)
    }
    fn vault_state_at(
        &self,
        vault_id: &[u8; 32],
        root: &[u8; 32],
    ) -> Result<Option<dsm::sofi::wire::VaultStateLeaf>, dsm::sofi::resolve::ReadFailure> {
        self.live.vault_state_at(vault_id, root)
    }
    fn header_cell(
        &self,
        cell: &dsm::sofi::exercise::HeaderCell,
        count: u64,
    ) -> Result<dsm::sofi::exercise::HeaderRead, dsm::sofi::resolve::ReadFailure> {
        self.live.header_cell(cell, count)
    }
    fn trader_root_at(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<
        (
            dsm::economic::lineage::ValidatedEconomicRoot,
            dsm::sofi::wire::ParentClaimRef,
        ),
        dsm::economic::provenance::PeerLineageFailure,
    > {
        self.lineage_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(why) = self.lineage_invalid {
            return Err(dsm::economic::provenance::PeerLineageFailure::Invalid(
                why.to_string(),
            ));
        }
        self.live.trader_root_at(genesis, device_id, position)
    }
    fn accepted_claim_at(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<dsm::economic::lineage::AcceptedClaim, dsm::economic::provenance::PeerLineageFailure>
    {
        self.lineage_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(why) = self.lineage_invalid {
            return Err(dsm::economic::provenance::PeerLineageFailure::Invalid(
                why.to_string(),
            ));
        }
        self.live.accepted_claim_at(genesis, device_id, position)
    }
    fn record_proven(
        &self,
        head: &dsm::sofi::vault_proof::ProvenVaultHead,
    ) -> Result<Option<dsm::sofi::resolve::ReplacedRecord>, dsm::sofi::resolve::ReadFailure> {
        self.live.record_proven(head)
    }
    fn record_generation(
        &self,
        post: &dsm::sofi::validation::VaultPostState,
        genesis: &dsm::sofi::lineage::AcceptedVaultGenesis,
    ) -> Result<Option<dsm::sofi::resolve::ReplacedRecord>, dsm::sofi::resolve::ReadFailure> {
        self.live.record_generation(post, genesis)
    }
    fn keep_completion(
        &self,
        cell: &dsm::route_chain::RoutedCell,
        evidence: &dsm::route_chain::CellEvidence,
        proof: &dsm::route_chain::CompletionProof,
    ) -> Result<(), dsm::sofi::resolve::ReadFailure> {
        self.live.keep_completion(cell, evidence, proof)
    }
    fn kept_completion(
        &self,
        cell: &dsm::route_chain::RoutedCell,
        value: &[u8],
    ) -> Result<dsm::sofi::resolve::KeptCompletion, dsm::sofi::resolve::ReadFailure> {
        self.live.kept_completion(cell, value)
    }
    fn kept_judgement(
        &self,
        key: &dsm::sofi::resolve::JudgedKey,
    ) -> Result<Option<dsm::sofi::resolve::KeptJudgement>, dsm::sofi::resolve::ReadFailure> {
        self.live.kept_judgement(key)
    }
    fn keep_judgement(
        &self,
        key: dsm::sofi::resolve::JudgedKey,
        judgement: dsm::sofi::resolve::KeptJudgement,
    ) -> Result<(), dsm::sofi::resolve::ReadFailure> {
        self.live.keep_judgement(key, judgement)
    }
    fn kept_genesis(
        &self,
        vault_id: &[u8; 32],
    ) -> Result<Option<dsm::sofi::resolve::KeptGenesis>, dsm::sofi::resolve::ReadFailure> {
        self.live.kept_genesis(vault_id)
    }
    fn keep_genesis(
        &self,
        vault_id: &[u8; 32],
        kept: &dsm::sofi::resolve::KeptGenesis,
    ) -> Result<(), dsm::sofi::resolve::ReadFailure> {
        self.live.keep_genesis(vault_id, kept)
    }
}

/// A quote's verifiers read a vault's genesis from the network once. The
/// rig's quote took minutes because each of a request's verifiers read the
/// genesis again: a scan of its locator and a walk of its owner's lineage
/// every time. B accepts A's vault's genesis twice, walks its chain, and
/// asks for its genesis once more; the owner's lineage is walked once and
/// the locator scanned once: a vault has one accepted genesis (SoFi
/// Amendment S43).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_request_reads_each_vaults_genesis_once() {
    let p = Pair::boot(500, 200).await;
    let m = open_market_unset(&p).await;
    p.b.enter();
    let set = canonical_set(NETWORK).expect("the pinned set");
    let live = crate::sdk::sofi_reads::LiveSofiReads::new(&set, None).expect("live reads");
    let reads = CountingReads {
        live: &live,
        owner_walks: std::sync::atomic::AtomicUsize::new(0),
        genesis_scans: std::sync::atomic::AtomicUsize::new(0),
        withheld_preimage: None,
        lineage_reads: std::sync::atomic::AtomicUsize::new(0),
        lineage_invalid: None,
    };
    let members = crate::sdk::storage_set::as_ccb_members(&set).expect("the set's members");
    let network = crate::sdk::economic_admission_flow::committed_network_id().expect("network");
    let verifier = dsm::sofi::resolve::Verifier::new(
        &reads,
        &members,
        set.id(),
        &network,
        None,
        dsm::sofi::resolve::AcceptedGeneses::default(),
    );
    for _ in 0..2 {
        assert!(matches!(
            verifier.vault_genesis(&m.vault_id),
            Ok(dsm::sofi::resolve::VaultGenesis::Accepted(..))
        ));
    }
    let chain = verifier.chain(&m.vault_id).expect("the vault's chain");
    assert!(chain.head().is_some(), "walked to its head");
    assert!(matches!(
        verifier.vault_genesis(&m.vault_id),
        Ok(dsm::sofi::resolve::VaultGenesis::Accepted(..))
    ));
    assert_eq!(
        reads.counts(),
        (1, 1),
        "one walk of the owner's lineage and one scan of the genesis locator"
    );
}

/// A vault genesis this device accepted is kept (SoFi Amendment S43). On
/// the rig a trade built three contexts — the check, the plan at the heads,
/// the settle — and each walked both vault owners' lineages from
/// activation: two minutes of a four-and-a-half-minute trade. Two verifiers
/// sharing one operation's memo walk the owner's lineage once and scan the
/// genesis locator once; a verifier of a new operation, with an empty memo,
/// re-accepts the kept genesis and does neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_operations_verifiers_share_the_geneses_it_accepted() {
    let p = Pair::boot(500, 200).await;
    let m = open_market_unset(&p).await;
    p.b.enter();
    let set = canonical_set(NETWORK).expect("the pinned set");
    let live = crate::sdk::sofi_reads::LiveSofiReads::new(&set, None).expect("live reads");
    let reads = CountingReads {
        live: &live,
        owner_walks: std::sync::atomic::AtomicUsize::new(0),
        genesis_scans: std::sync::atomic::AtomicUsize::new(0),
        withheld_preimage: None,
        lineage_reads: std::sync::atomic::AtomicUsize::new(0),
        lineage_invalid: None,
    };
    let members = crate::sdk::storage_set::as_ccb_members(&set).expect("the set's members");
    let network = crate::sdk::economic_admission_flow::committed_network_id().expect("network");
    let verifier = |accepted: &dsm::sofi::resolve::AcceptedGeneses| {
        dsm::sofi::resolve::Verifier::new(
            &reads,
            &members,
            set.id(),
            &network,
            None,
            accepted.clone(),
        )
    };
    let accepted_by = |v: &dsm::sofi::resolve::Verifier<'_, CountingReads<'_>>| {
        matches!(
            v.vault_genesis(&m.vault_id),
            Ok(dsm::sofi::resolve::VaultGenesis::Accepted(..))
        )
    };
    let operation = dsm::sofi::resolve::AcceptedGeneses::default();
    assert!(accepted_by(&verifier(&operation)), "the check");
    assert!(accepted_by(&verifier(&operation)), "the settle");
    assert_eq!(
        reads.counts(),
        (1, 1),
        "one operation: the owner's lineage walked once, the locator scanned once"
    );
    assert!(accepted_by(&verifier(
        &dsm::sofi::resolve::AcceptedGeneses::default()
    )));
    assert_eq!(
        reads.counts(),
        (1, 1),
        "a new operation stands on the kept genesis: no walk and no scan"
    );
}

/// One resolution asks each node once for an index or an object, and at most
/// twice for a cell holding a final value: once to read it, and once afresh to
/// check the completion proof the value is relied on through (SoFi Amendment
/// S10; owner ruling 2026-10-24). On the rig one settle read 33 cells, 6 of them
/// distinct: the walk of each leg's vault and the facts it established
/// re-read what the resolution had read already, the precommit was fetched
/// twice, each step of the vault owner's lineage fetched again an object the
/// steps share, and each vault's genesis locator was scanned four times. A
/// cell still open is read again each time it is asked for — anyone may
/// write it meanwhile — and here those are each vault's next key.
///
/// B's order is split across two vaults A opened one after the other, so
/// its resolution walks A's lineage twice — to the position each vault was
/// opened at — over the same cells and objects below the first. B's first
/// order realizes and sets it up with both; its second is left pending —
/// its position pair's leader refuses the pair — then the pair lands and
/// the fulfillment completes. One resolution of it realizes the position and
/// asks no node again for anything but an open key, beyond the fresh read
/// each final cell's proof is checked against.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn one_resolution_asks_each_node_for_a_final_cell_or_an_object_once() {
    let p = Pair::boot(500, 200).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let one = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    let two = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    adopt(&p.b, &tkn).await;
    let split = |amount: u64| {
        let b = &p.b;
        async move {
            let hops = match payload(
                &invoke(
                    b,
                    "sofi.findRoute",
                    args(&generated::SofiFindRouteRequest {
                        token_in_policy_commit: era.to_vec(),
                        token_out_policy_commit: tkn.to_vec(),
                        amount_in_entered: entered(b, &era, amount),
                    }),
                )
                .await,
            ) {
                Payload::SofiFindRouteResponse(r) => r.hops,
                other => panic!("sofi.findRoute answered {other:?}"),
            };
            let mut vaults: Vec<Vec<u8>> = hops.iter().map(|h| h.vault_id.clone()).collect();
            vaults.sort();
            let mut both = vec![one.to_vec(), two.to_vec()];
            both.sort();
            assert_eq!(vaults, both, "the order splits across A's two vaults");
            args(&generated::SofiRouteRequest {
                vault_ids: hops.iter().map(|h| h.vault_id.clone()).collect(),
                token_in_policy_commit: era.to_vec(),
                amount_in_entered: entered(b, &era, amount),
                min_amount_out_entered: entered(b, &tkn, 1),
                token_out_policy_commit: tkn.to_vec(),
            })
        }
    };
    realized_through(&p.b, "sofi.route", split(60).await).await;
    assert_eq!(setups(&p.b).await, 2, "B set up with both vaults");

    let set = canonical_set(NETWORK).expect("the pinned set");
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;
    let q = admitted_position(&p.b) + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's next position pair");
    let pair_leader = member_name(pair.fulfillment().route().leader());
    p.nodes
        .refuse_cell_writes(
            &pair_leader,
            &[*pair.fulfillment().key(), *pair.root().routed().key()],
        )
        .await;
    let r = invoke(&p.b, "sofi.route", split(60).await).await;
    assert_eq!(position_of(&r, "sofi.route"), (q, exhausted));
    p.nodes.accept_cell_writes(&pair_leader).await;
    assert!(matches!(complete(&p).await, Completion::Written(..)));

    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    p.b.enter();
    let advanced = crate::sdk::sofi_advance::resolve_pending_position(
        &p.b.router().core_sdk,
        &set,
        &dsm::sofi::resolve::AcceptedGeneses::default(),
        &crate::sdk::sofi_reads::KeptReadings::default(),
        &crate::sdk::vault_proof_io::PositionTurn::take().await,
    )
    .await
    .expect("the resolution");
    assert!(
        matches!(
            advanced,
            crate::sdk::sofi_advance::Advanced::Installed {
                resolution: dsm::sofi::resolution::Resolution::Realized,
                ..
            }
        ),
        "one resolution realizes the position: {advanced:?}"
    );
    let asked: Vec<(String, BTreeMap<String, usize>)> = p
        .nodes
        .nodes
        .iter()
        .map(|node| {
            let mut asked: BTreeMap<String, usize> = BTreeMap::new();
            for request in node.requests() {
                if [
                    "GET /api/v2/cell/",
                    "GET /api/v2/immutable/",
                    "GET /api/v2/index/",
                ]
                .iter()
                .any(|read| request.starts_with(read))
                {
                    *asked.entry(request).or_insert(0) += 1;
                }
            }
            (node.member_id.clone(), asked)
        })
        .collect();

    // Each vault's next key: the first attempt key at the generation this
    // position's exercise produced, open, as a verifier that has read
    // nothing yet finds it. A reader starts at a vault's newest proof
    // record (SoFi Amendment S36): the position's own records are published
    // first.
    let (own, parents) = standing_of(&p.b);
    let reading = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let verifier = reading.verifier();
    let mut open = Vec::new();
    for vault_id in [one, two] {
        let chain = verifier.chain(&vault_id).expect("the vault's chain");
        let head = head_root(&chain);
        assert_eq!(
            verifier
                .read_attempt_cell(&vault_id, &head, 0)
                .expect("read")
                .expect("decided")
                .fact(),
            CellFact::Open,
            "the vault's next key is open"
        );
        let next = attempt_cell(&set, &vault_id, &head, 0).expect("the next key");
        open.push(format!(
            "GET /api/v2/cell/{}",
            crate::util::text_id::encode_base32_crockford(next.routed().key())
        ));
    }
    // A trader's register key at a position is where Core looks for its
    // claims there: every check of the trader's step reads it afresh, since a
    // second claim final from another parent is a fork (SA-92). It is
    // discovery, never a final cell kept.
    let probes: std::collections::BTreeSet<String> = [&p.a, &p.b]
        .iter()
        .flat_map(|device| {
            (0..=64u64).map(move |position| {
                format!(
                    "GET /api/v2/cell/{}",
                    crate::util::text_id::encode_base32_crockford(
                        &dsm::economic::register::economic_root_register_key(
                            &device.genesis,
                            &device.device_id,
                            position,
                        )
                    )
                )
            })
        })
        .collect();
    // A final cell is read, then read afresh for its proof's check.
    let allowed = |request: &str| {
        if request.starts_with("GET /api/v2/cell/") {
            2
        } else {
            1
        }
    };
    for (member, asked) in &asked {
        let again: Vec<_> = asked
            .iter()
            .filter(|(request, times)| {
                **times > allowed(request.as_str())
                    && !open.contains(request)
                    && !probes.contains(*request)
            })
            .collect();
        assert!(
            again.is_empty(),
            "{member} was asked again for what the resolution had read: {again:?}"
        );
    }
}

/// What a new verifier of B's, in the process B is running, makes of the
/// vault key B's own trade consumed: attempt 0 at the vault's first root.
/// Nothing an earlier verification proved stands in for it.
fn consumed_key_reading(
    p: &Pair,
    set: &crate::sdk::storage_set::StorageSet,
    vault_id: &[u8; 32],
    root: &[u8; 32],
) -> Result<CellFact, dsm::route_chain::Missing> {
    let (own, parents) = standing_in(&p.b);
    let reading = VerifierContext::new(set, Some(own), parents.as_ref()).expect("a verifier");
    reading
        .verifier()
        .read_attempt_cell(vault_id, root, 0)
        .expect("the read runs")
        .map(|read| read.fact())
}

/// B's kept completion proof at `cell`: its stored slots, by position.
fn kept_slots(cell: &dsm::route_chain::RoutedCell) -> Vec<Vec<u8>> {
    let conn = crate::storage::client_db::get_connection().expect("B's database");
    let conn = conn.lock().expect("B's database lock");
    let mut stmt = conn
        .prepare(
            "SELECT slot FROM completion_proof_slot
              WHERE namespace = ?1 AND cell_key = ?2 AND seed = ?3 AND committed_set_id = ?4
              ORDER BY position ASC",
        )
        .expect("the kept slots");
    let rows = stmt
        .query_map(
            rusqlite::params![
                cell.namespace(),
                cell.key().as_slice(),
                cell.seed().as_slice(),
                cell.committed_set_id().as_slice()
            ],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .expect("the kept slots");
    rows.map(|row| row.expect("a kept slot")).collect()
}

/// The value B's kept proof at `cell` proves final.
fn kept_value(cell: &dsm::route_chain::RoutedCell) -> Vec<u8> {
    let conn = crate::storage::client_db::get_connection().expect("B's database");
    let conn = conn.lock().expect("B's database lock");
    conn.query_row(
        "SELECT value FROM completion_proof
          WHERE namespace = ?1 AND cell_key = ?2 AND seed = ?3 AND committed_set_id = ?4",
        rusqlite::params![
            cell.namespace(),
            cell.key().as_slice(),
            cell.seed().as_slice(),
            cell.committed_set_id().as_slice()
        ],
        |r| r.get(0),
    )
    .expect("B keeps the proof's value")
}

/// SoFi Amendment S42 (owner, 2026-12-06, superseding the S10 ruling of
/// 2026-10-24): a final value is relied on from the authenticated reads that
/// showed it final, and nothing is read again for it. A final value holds its
/// cell for good (§9; `DSMRouteChain.final_stable`), so a fresh read could
/// only show the same value final again, or fail for want of seats.
///
/// B trades. In the process B then runs, a verifier relies on the vault key
/// the trade consumed, and keeps the proof with the reads that showed it.
/// With every member down, a later verifier still relies on the key: the
/// reads kept establish it, and no seat is asked. A proof recorded refuted
/// before S42 stays refuted: the key is not relied on through it. None of it
/// moves B's trade: its position and its balances stand.
/// MUTATION CONTROL: reading the cell fresh before relying on a kept final,
/// as S10 did, finds no member up and turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_final_vault_key_is_relied_on_from_the_reads_that_showed_it_final() {
    let mut p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    realized_trade(&p, &m, 10).await;
    let traded = (
        admitted_position(&p.b),
        balance(&p.b, &m.era),
        balance(&p.b, &m.tkn),
    );
    let set = canonical_set(NETWORK).expect("the pinned set");
    // B's process from here on: what one verifier keeps, the next reads.
    p.b.enter();
    let root = {
        let (own, parents) = standing_in(&p.b);
        let reading = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
        genesis_root_of(&reading.verifier(), &m.vault_id)
    };
    let cell = attempt_cell(&set, &m.vault_id, &root, 0).expect("the consumed key");
    let relied = consumed_key_reading(&p, &set, &m.vault_id, &root);
    assert!(
        matches!(
            relied,
            Ok(CellFact::Held {
                state: ChainState::Final,
                ..
            })
        ),
        "the key B's trade consumed is relied on: {relied:?}"
    );
    let kept = kept_slots(cell.routed());
    assert_ne!(
        kept,
        Vec::<Vec<u8>>::new(),
        "B keeps the proof it relied on"
    );

    let members: Vec<String> = p
        .nodes
        .members()
        .into_iter()
        .map(|(member, ..)| member)
        .collect();
    p.nodes.take_down(&members).await;
    assert_eq!(
        consumed_key_reading(&p, &set, &m.vault_id, &root),
        relied,
        "with every member down the key is relied on from the reads kept"
    );
    assert_eq!(kept_slots(cell.routed()), kept, "the kept proof stands");
    p.nodes.bring_up(&members).await;

    crate::storage::client_db::completion_proofs::refute(
        cell.routed(),
        &kept_value(cell.routed()),
        None,
        "refuted by fresh reads before SoFi Amendment S42",
    )
    .expect("a refutation recorded");
    assert_eq!(
        consumed_key_reading(&p, &set, &m.vault_id, &root),
        Err(dsm::route_chain::Missing::CompletionRefuted),
        "a proof refuted before S42 stays refuted"
    );
    assert_eq!(
        (
            admitted_position(&p.b),
            balance(&p.b, &m.era),
            balance(&p.b, &m.tkn),
        ),
        traded,
        "B's trade stands"
    );
}

/// The pair a vault commits is ordered bytewise (§28), and Rust orders it: a
/// pair named in either order makes the same vault shape, each reserve held
/// against its own token. A pair of one token twice is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_pair_named_in_either_order_holds_each_reserve_against_its_own_token() {
    let p = Pair::boot(500, 0).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let (low, high) = if era < tkn { (era, tkn) } else { (tkn, era) };
    // Named high first, with reserves that tell the two tokens apart.
    let vault = create_vault(&p.a, (high, 700), (low, 300)).await;
    let listed =
        match payload(&invoke(&p.a, "sofi.vaults", args(&generated::SofiVaultsRequest {})).await) {
            Payload::SofiVaultsResponse(r) => r,
            other => panic!("sofi.vaults answered {other:?}"),
        };
    let held = listed
        .vaults
        .iter()
        .find(|v| v.vault_id == vault.to_vec())
        .expect("the vault is listed");
    assert_eq!(
        (
            held.token_a_policy_commit.clone(),
            held.reserve_a,
            held.token_b_policy_commit.clone(),
            held.reserve_b
        ),
        (low.to_vec(), 300, high.to_vec(), 700)
    );

    let same = invoke(
        &p.a,
        "sofi.createVault",
        args(&generated::SofiCreateVaultRequest {
            token_a_policy_commit: era.to_vec(),
            token_b_policy_commit: era.to_vec(),
            reserve_a_entered: entered(&p.a, &era, 100),
            reserve_b_entered: entered(&p.a, &era, 100),
            fee_bps: 30,
            label: String::new(),
        }),
    )
    .await;
    assert!(!same.success, "a pair of one token was made");
    let message = same.error_message.expect("a refusal says why");
    assert!(
        message.contains("a pair is two different tokens"),
        "{message}"
    );
}

/// A succession proof naming `predecessor` as the device it tombstones and
/// `successor` as the device it binds, signed under `secret`, whose public
/// key is `authority`.
fn succession_proof_under(
    authority: &[u8],
    secret: &[u8],
    predecessor: &[u8; 32],
    successor: &[u8; 32],
) -> dsm::recovery::RecoverySuccessionProof {
    let named = crate::util::text_id::encode_base32_crockford(predecessor);
    let tombstone =
        dsm::recovery::create_tombstone_receipt(&[0x11; 32], 7, &[0x22; 32], &named, secret)
            .expect("a tombstone");
    let succession = dsm::recovery::create_succession_receipt(
        &tombstone.tombstone_hash,
        successor,
        &named,
        secret,
    )
    .expect("a succession");
    dsm::recovery::RecoverySuccessionProof {
        authority_pubkey: authority.to_vec(),
        tombstone,
        succession,
    }
}

/// SA-121. A device that makes a genesis of its own, anchors an authority of
/// its own under it, and posts a succession proof under that authority naming
/// one of B's contacts as the device it succeeds, is not that contact's
/// successor to B: the authority a recovery acts under is the one the
/// predecessor anchored, read under the genesis B pinned for it. The proof
/// under A's own anchored K_A is the one that counts.
/// MUTATION CONTROL: anchoring the proof's authority to the successor's own
/// genesis and device, as the guard did, admits M's proof and turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_succession_proof_counts_only_under_the_authority_its_predecessor_anchored() {
    use crate::sdk::recovery_sdk::RecoverySDK;
    let p = Pair::boot(0, 0).await;
    let mut m = TestDevice::create("M", 0x4D);
    m.boot(&p.fleet).await;

    p.a.enter();
    RecoverySDK::publish_authority_anchor()
        .await
        .expect("A anchors its recovery authority");
    let (k_a, k_a_secret) = RecoverySDK::get_cached_authority_keypair().expect("A's K_A");
    m.enter();
    RecoverySDK::publish_authority_anchor()
        .await
        .expect("M anchors an authority of its own");
    let (k_m, k_m_secret) = RecoverySDK::get_cached_authority_keypair().expect("M's authority");

    let cell = dsm::recovery::RecoveryCell::SuccessionProof {
        genesis: m.genesis,
        a_new: m.device_id,
    };
    let forged = succession_proof_under(&k_m, &k_m_secret, &p.a.device_id, &m.device_id);
    crate::sdk::recovery_store::put(&cell, &forged.to_bytes())
        .await
        .expect("M posts its proof");

    p.b.enter();
    let refused = RecoverySDK::succession_proof_anchored_by_predecessor(&m.genesis, &m.device_id)
        .await
        .expect_err("no proof under the authority A anchored is posted");
    assert!(refused.to_string().contains("none posted"), "{refused}");

    // The successor's proof lives in the successor's own cell: M posts it.
    m.enter();
    let honest = succession_proof_under(&k_a, &k_a_secret, &p.a.device_id, &m.device_id);
    crate::sdk::recovery_store::put(&cell, &honest.to_bytes())
        .await
        .expect("the proof under K_A");
    p.b.enter();
    let (found, predecessor) =
        RecoverySDK::succession_proof_anchored_by_predecessor(&m.genesis, &m.device_id)
            .await
            .expect("the proof under the authority A anchored");
    assert_eq!(predecessor, p.a.device_id);
    assert_eq!(found.to_bytes(), honest.to_bytes());
}

/// A device's recovery cells are its own (owner ruling, 2026-11-19: what a
/// person pays for is theirs). The 2026-11-19 core audit locked a device out of
/// recovery for good: a third device copied the device's published authority
/// anchor, changed its unsigned `authority_signature`, and appended it to the
/// anchor cell, which every member kept; every reader then counted two anchors
/// and found none. Now the cell is the anchor's route bound to the owner's cell
/// lock, and no member keeps a write the owner's lock did not sign: the copy,
/// sent with the third device's own lock or with no proof at all, is kept by no
/// member, and the owner's anchor still reads as anchored and can be published
/// again.
/// MUTATION CONTROL: letting `dsm::owned_cell::admit_cell_write` take an owned
/// cell's write unchecked lets every member keep the copy and turns the
/// "kept by no member" and "still anchored" assertions red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_copied_anchor_is_kept_by_no_member_of_its_owners_cell() {
    use crate::sdk::recovery_sdk::RecoverySDK;
    let p = Pair::boot(0, 0).await;
    let mut m = TestDevice::create("M", 0x4D);
    m.boot(&p.fleet).await;

    p.a.enter();
    RecoverySDK::publish_authority_anchor()
        .await
        .expect("A anchors its recovery authority");
    let (k_a, _) = RecoverySDK::get_cached_authority_keypair().expect("A's K_A");

    m.enter();
    let owner = dsm::recovery::CellOwner {
        genesis: p.a.genesis,
        device_id: p.a.device_id,
    };
    let cell = dsm::recovery::RecoveryCell::AuthorityAnchor {
        genesis: p.a.genesis,
    };
    let held = crate::sdk::recovery_store::entries(&owner, &cell)
        .await
        .expect("A's anchor cell");
    assert_eq!(held.len(), 1, "A's anchor is in A's cell");
    let mut copy = dsm::recovery::RecoveryAuthorityAnchor::from_bytes(&held[0]).expect("an anchor");
    copy.authority_signature = vec![0u8];
    let copy = copy.to_bytes();

    let a_lock = crate::sdk::recovery_store::cell_lock(&p.a.genesis, &p.a.device_id)
        .await
        .expect("A's published cell lock");
    let a_address = cell.address(&a_lock);
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("the pinned set");
    let client = crate::sdk::storage_node_sdk::SetClient::new(&set).expect("a set client");
    let m_lock = dsm::crypto::sphincs::generate_keypair_from_seed(
        dsm::owned_cell::CELL_LOCK_VARIANT,
        &[0x4D; 32],
    )
    .expect("M's lock");
    let (_, m_proof) = dsm::owned_cell::sign_owned_cell_write(
        dsm::recovery::RecoveryCell::namespace(),
        &cell.key(),
        &m_lock,
        &copy,
    )
    .expect("M signs its own write");
    let under_m_lock = client
        .put_proven_cell(
            dsm::recovery::RecoveryCell::namespace(),
            &a_address,
            &copy,
            &m_proof,
        )
        .await;
    let with_no_proof = client
        .put_cell(dsm::recovery::RecoveryCell::namespace(), &a_address, &copy)
        .await;
    assert_eq!(
        under_m_lock, 0,
        "the copy under M's lock is kept by no member"
    );
    assert_eq!(
        with_no_proof, 0,
        "the copy with no proof is kept by no member"
    );
    assert_eq!(
        crate::sdk::recovery_store::entries(&owner, &cell)
            .await
            .expect("A's anchor cell")
            .len(),
        1,
        "A's cell holds A's anchor alone"
    );

    p.b.enter();
    RecoverySDK::fetch_and_verify_authority_anchor(&p.a.genesis, &p.a.device_id, &k_a)
        .await
        .expect("B still reads A's authority as anchored");
    p.a.enter();
    RecoverySDK::publish_authority_anchor()
        .await
        .expect("A publishes its anchor again");
}

/// The trader authorizes, anyone delivers (owner, 2026-11-19: "only the owner
/// authorizes the economic transition, but anyone may deliver its
/// authenticated proof"; DSM Amendment A41). A's register cell is still
/// `K_root(G, DevID, q)`, with no lock in it. B writes junk there, and then a
/// claim B's own key signed naming A's device: no member keeps either, and
/// the cell reads open. Then A signs its claim and B, holding none of A's
/// keys, delivers those exact bytes along the route: every member keeps it
/// and it is final, the claim A authorized.
/// MUTATION CONTROL: taking a register write unchecked in
/// `dsm::owned_cell::admit_cell_write` keeps B's own claim and turns the
/// "kept by no member" assertion red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_register_keeps_the_claim_its_trader_authorized_whoever_delivers_it() {
    use crate::sdk::economic_registers::{
        register_economic_root, root_cell, root_claim_settlement, RootClaimSettlement,
    };
    use crate::sdk::signing_authority::{current_att_a, current_public_key, current_secret_key};
    let p = Pair::boot(0, 0).await;
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("the pinned set");
    let profile =
        dsm::economic::register::resolve_root_register_profile(NETWORK).expect("the register");
    let (position, parent) = (40u64, [0x7Au8; 32]);
    let cell = root_cell(
        &set,
        NETWORK,
        &p.a.genesis,
        &p.a.device_id,
        position,
        &parent,
    )
    .expect("A's cell at 40");
    assert_eq!(
        *cell.routed().key(),
        dsm::economic::register::economic_root_register_key(&p.a.genesis, &p.a.device_id, position),
        "the register's address is K_root itself: no lock enters it"
    );
    let body_by = |ak: Vec<u8>, att_a: [u8; 32]| {
        dsm::economic::claim::EconomicRootClaimBody::new(
            p.a.genesis,
            p.a.device_id,
            position,
            [0x0E; 32],
            [0x0F; 32],
            profile.storage_set_id,
            dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
            &ak,
            att_a,
            dsm::economic::lineage::activation_parent(),
        )
        .expect("a claim body")
    };
    let members_holding = |bytes: Vec<u8>| {
        let (set, cell) = (set.clone(), cell.clone());
        async move {
            let client = crate::sdk::storage_node_sdk::SetClient::new(&set).expect("a set client");
            client
                .held_at(
                    dsm::economic::register::economic_root_namespace(),
                    cell.routed().key(),
                )
                .await
                .into_iter()
                .filter(|held| {
                    held.as_ref().is_some_and(|values| {
                        values.iter().any(|v| {
                            dsm::route_chain::RouteEntry::decode(v)
                                .is_some_and(|entry| entry.value == bytes)
                        })
                    })
                })
                .count()
        }
    };

    p.b.enter();
    let junk = b"nobody authorized this".to_vec();
    let by_b = dsm::economic::claim_envelope::sign_economic_root_claim(
        &body_by(
            current_public_key().expect("B's AK"),
            current_att_a().expect("B's AttA"),
        ),
        &current_secret_key().expect("B's AK secret"),
    )
    .expect("B signs a claim naming A's device");
    // Straight at every member, past any client: each entry as the leader's.
    let client = crate::sdk::storage_node_sdk::SetClient::new(&set).expect("a set client");
    for value in [&junk, &by_b] {
        let entry = dsm::route_chain::RouteEntry::at_leader(
            dsm::economic::register::economic_root_namespace().to_vec(),
            *cell.routed().key(),
            value.clone(),
            cell.routed().route(),
        );
        assert_eq!(
            client
                .put_cell(
                    dsm::economic::register::economic_root_namespace(),
                    cell.routed().key(),
                    &entry.encode(),
                )
                .await,
            0,
            "no member keeps a register write A did not authorize"
        );
    }
    // And along the route, as B's own register writer sends it.
    if let Err(e) = register_economic_root(&set, &cell, &by_b).await {
        log::info!("B's own claim along the route: {e}");
    }
    assert_eq!(
        members_holding(junk).await,
        0,
        "the junk is kept by no member"
    );
    assert_eq!(
        members_holding(by_b.clone()).await,
        0,
        "B's own claim is kept by no member"
    );
    assert!(
        matches!(
            root_claim_settlement(&set, &cell, &by_b).await,
            Ok(RootClaimSettlement::Pending(..))
        ),
        "A's cell reads open"
    );

    p.a.enter();
    let by_a = dsm::economic::claim_envelope::sign_economic_root_claim(
        &body_by(
            current_public_key().expect("A's AK"),
            current_att_a().expect("A's AttA"),
        ),
        &current_secret_key().expect("A's AK secret"),
    )
    .expect("A authorizes its claim");
    p.b.enter();
    register_economic_root(&set, &cell, &by_a)
        .await
        .expect("B delivers A's claim along the route");
    assert_eq!(
        members_holding(by_a.clone()).await,
        set.len(),
        "every member keeps the claim A authorized, delivered by B"
    );
    assert_eq!(
        root_claim_settlement(&set, &cell, &by_a)
            .await
            .expect("the cell reads"),
        RootClaimSettlement::Final,
        "A's claim is final at A's cell"
    );
}

/// `device` takes in the tombstone notices posted for it, and whether it then
/// records `tombstoned` as tombstoned.
async fn records_tombstone_of(device: &TestDevice, tombstoned: &[u8; 32]) -> bool {
    let r = device
        .invoke("recovery.checkTombstones", &generated::ArgPack::default())
        .await;
    assert!(r.success, "{:?}", r.error_message);
    device.enter();
    let binding = crate::storage::client_db::get_connection().expect("conn");
    let conn = binding.lock().expect("lock");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM tombstoned_devices WHERE device_id = ?1",
            rusqlite::params![tombstoned.as_slice()],
            |row| row.get(0),
        )
        .expect("the tombstone record");
    count > 0
}

/// SA-117. A tombstone is signed under the recovery authority K_A, and a
/// contact verifies it under the authority the tombstoned device anchored. B
/// takes in a notice whose tombstone of A is signed under K_A and records A
/// as tombstoned; a notice signed under an authority M anchored for itself is
/// passed over. Verified under A's AK, as the check did, no tombstone the
/// recovery signs is ever taken in.
/// MUTATION CONTROL: verifying the tombstone under the contact's AK leaves A
/// unrecorded and turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_tombstone_is_taken_in_under_the_authority_the_device_anchored() {
    use crate::sdk::recovery_sdk::RecoverySDK;
    let p = Pair::boot(0, 0).await;
    let mut m = TestDevice::create("M", 0x4D);
    m.boot(&p.fleet).await;

    p.a.enter();
    RecoverySDK::publish_authority_anchor()
        .await
        .expect("A anchors its recovery authority");
    let (k_a, k_a_secret) = RecoverySDK::get_cached_authority_keypair().expect("A's K_A");
    m.enter();
    RecoverySDK::publish_authority_anchor()
        .await
        .expect("M anchors an authority of its own");
    let (k_m, k_m_secret) = RecoverySDK::get_cached_authority_keypair().expect("M's authority");

    let notices = dsm::recovery::RecoveryCell::TombstoneNotice {
        contact_device_id: p.b.device_id,
    };

    // A notice of A's tombstone lives in A's own cell: under same-identity
    // restore (DSM Amendment A40) the restored A writes it with A's cell lock,
    // and B reads it as A's contact. Both notices are A's writes, so what
    // passes the first over is the authority check, not the cell.
    p.a.enter();
    let forged = succession_proof_under(&k_m, &k_m_secret, &p.a.device_id, &m.device_id);
    crate::sdk::recovery_store::put(&notices, &forged.to_bytes())
        .await
        .expect("a notice under M's authority, in A's cell");
    assert!(
        !records_tombstone_of(&p.b, &p.a.device_id).await,
        "a tombstone under M's authority is not taken in"
    );

    p.a.enter();
    let honest = succession_proof_under(&k_a, &k_a_secret, &p.a.device_id, &m.device_id);
    crate::sdk::recovery_store::put(&notices, &honest.to_bytes())
        .await
        .expect("the notice under K_A");
    assert!(
        records_tombstone_of(&p.b, &p.a.device_id).await,
        "the tombstone under K_A is taken in"
    );
}

// ── Rows no suite exercised yet (CONFORMANCE §6.107) ───────────────────────

/// A pending trade as storage holds it: its F, the P that F names, and that
/// P's P(E).
type PendingObjects = (
    dsm::sofi::publication::Signed<TraderFulfillmentBody>,
    TraderPrecommitBody,
    dsm::sofi::wire::SettlementPreimage,
);

/// `d`'s pending trade, each object read back from storage by its identity.
async fn pending_objects_of(
    d: &TestDevice,
    set: &crate::sdk::storage_set::StorageSet,
) -> PendingObjects {
    d.enter();
    let head = d
        .router()
        .core_sdk
        .device_head()
        .expect("the device's head");
    let fulfillment_id = match head
        .pending_economic_admission()
        .map(|pending| pending.kind)
    {
        Some(dsm::economic::admission::PendingAdmissionKind::SofiFulfillment {
            fulfillment_id,
        }) => fulfillment_id,
        other => panic!("the pending admission is a fulfillment: {other:?}"),
    };
    let fulfillment = match crate::sdk::sofi_publish::fetch_fulfillment(set, &fulfillment_id)
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("F is stored under its id: {other:?}"),
    };
    let precommit = match fetch_precommit(set, fulfillment.body.precommit_id())
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("P is stored under its id: {other:?}"),
    };
    let preimage = match fetch_preimage(set, precommit.external_commitment())
        .await
        .expect("read")
    {
        Resolved::Kept(preimage) => preimage,
        other => panic!("P(E) is stored under its locator: {other:?}"),
    };
    (fulfillment, precommit, preimage)
}

/// B trades 10 ERA in the market with the leader of its next position pair
/// refusing the pair: its objects are published and nothing is at the pair
/// or the vault. The position and the root its cells are routed by.
async fn trade_held_at_its_pair(
    p: &Pair,
    m: &Market,
    set: &crate::sdk::storage_set::StorageSet,
) -> (u64, [u8; 32]) {
    let exhausted = generated::SofiPositionState::RetriesExhausted as i32;
    let q = admitted_position(&p.b) + 1;
    let (.., root) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let pair = position_cells(set, &p.b.genesis, &p.b.device_id, q, &root)
        .expect("B's next position pair");
    let pair_leader = member_name(pair.fulfillment().route().leader());
    p.nodes
        .refuse_cell_writes(
            &pair_leader,
            &[*pair.fulfillment().key(), *pair.root().routed().key()],
        )
        .await;
    let r = invoke(&p.b, "sofi.trade", args(&trade_request(p, m, 10))).await;
    assert_eq!(position_of(&r, "sofi.trade"), (q, exhausted));
    p.nodes.accept_cell_writes(&pair_leader).await;
    (q, root)
}

/// MR-SOFI-0142, SoFi Amendment S20 and storage spec §9: `K_root(q)` counts
/// only a claim naming it, so a precommit there counts as nothing. B trades
/// with its pair held, so its `P` is published and nothing is at the pair.
/// An honest leader refuses B's `P` at `K_root(q)` (DSM Amendment A41); a
/// hostile leader keeps it, first in its log. B's completion writes the pair
/// behind it, and the position realizes: `P` is still first at the leader
/// and took nothing.
///
/// MUTATION CONTROL: the leader rule reading the first value in the leader's
/// log whether or not it is recognized (`dsm::route_chain::first_at_leader`)
/// turns this test red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_precommit_first_at_its_root_cell_takes_nothing_from_the_position() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let realized = generated::SofiPositionState::Realized as i32;
    let (q, root) = trade_held_at_its_pair(&p, &m, &set).await;
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root).expect("pair");
    let root_cell = pair.root().routed();

    let (.., precommit, _) = pending_objects_of(&p.b, &set).await;
    let p_bytes = Publication::Precommit(&precommit)
        .object_bytes()
        .expect("P's envelope");
    assert!(
        dsm::economic::register::root_claim_naming(&p_bytes, root_cell.key()).is_none(),
        "P names no root cell"
    );
    let entry = RouteEntry::at_leader(
        root_cell.namespace().to_vec(),
        *root_cell.key(),
        p_bytes,
        root_cell.route(),
    );
    let clients = SetClient::new(&set).expect("the set's members");
    let leader = clients
        .members()
        .iter()
        .position(|member| member.member_id().as_bytes() == root_cell.route().leader())
        .expect("the cell's leader");
    // An honest leader refuses it: K_root(q) keeps only a claim its trader
    // signed (DSM Amendment A41).
    let honest = clients.members()[leader]
        .put_cells(&[(entry.namespace.clone(), entry.key, entry.encode())])
        .await;
    assert!(
        matches!(honest, Err(..)),
        "an honest leader keeps no P at K_root(q): {honest:?}"
    );
    // A hostile leader keeps it anyway; readers still count it as nothing.
    p.nodes
        .plant_cell(
            clients.members()[leader].member_id(),
            &entry.namespace,
            &entry.key,
            &entry.encode(),
        )
        .await;
    let first_at_leader = || async {
        clients
            .held_at(root_cell.namespace(), root_cell.key())
            .await[leader]
            .clone()
            .expect("the leader answers")
    };
    assert_eq!(
        first_at_leader().await,
        vec![entry.encode()],
        "P alone is at the leader"
    );

    assert!(
        matches!(complete(&p).await, Completion::Written(..)),
        "B's pair is written behind P"
    );
    assert_eq!(resolve(&p).await, (q, realized));
    assert_eq!(admitted_position(&p.b), q);
    let held = first_at_leader().await;
    assert_eq!(held[0], entry.encode(), "P is still first at the leader");
    assert!(held.len() > 1, "B's claim is behind it");
}

/// DSM Amendment A41 at `K_ful(q)`, on five storage nodes (owner,
/// 2026-11-20: "prove that a genuine third-party relay succeeds, while a
/// forged fulfillment, mismatched genesis, wrong position, or incorrect
/// destination is rejected", and "the genesis hint must be available
/// wherever storage-node admission is replayed or revalidated, including
/// persisted write records"). B trades with its pair held, so B's `F` and
/// `C_q` exist and nothing is at the pair. Straight at every member, past any
/// client, no member keeps at B's `K_ful(q)`: B's `F` with no genesis, with
/// A's genesis, or with a field changed after B signed it; an `F` A signed
/// naming B's device; B's own `F` for position `q + 1`; B's `F` put at
/// `K_ful(q + 1)`, or in an entry naming `K_ful(q)` put at `K_ful(q + 1)`.
/// Then A, holding none of B's keys, delivers B's `F` with B's genesis at
/// the leader alone and records the write as one that reached the leader; a
/// resumed write carries the genesis from its record to every later seat,
/// and every member keeps it. A then writes B's pair, and B's position reads
/// registered: the third party's relay succeeded.
/// MUTATION CONTROL: taking a fulfillment write unchecked in
/// `dsm::owned_cell::admit_cell_write` turns the "kept by no member"
/// assertions red; a resumed write that drops its recorded genesis turns the
/// "every member keeps it" assertion red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_fulfillment_cell_keeps_the_traders_f_with_its_genesis_whoever_delivers_it() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (q, root) = trade_held_at_its_pair(&p, &m, &set).await;
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root).expect("pair");
    let next = position_cells(&set, &p.b.genesis, &p.b.device_id, q + 1, &root).expect("next");
    let PendingTrade {
        fulfillment, claim, ..
    } = pending_trade(&p.b, &set).await;
    let f_bytes = Publication::Fulfillment {
        body: &fulfillment.body,
        signature: &fulfillment.signature,
    }
    .object_bytes()
    .expect("B's F");
    let cell = pair.fulfillment();
    let ns = cell.namespace().to_vec();
    let client = SetClient::new(&set).expect("the set's members");
    let entry_for = |at: &dsm::route_chain::RoutedCell, value: &[u8]| {
        RouteEntry::at_leader(ns.clone(), *at.key(), value.to_vec(), at.route()).encode()
    };
    let kept_by_members = |key: [u8; 32], entry: Vec<u8>, genesis: Vec<u8>| {
        let (client, ns) = (&client, ns.clone());
        async move {
            // How many members kept it, and each refusal as the member gave it.
            let mut kept = 0usize;
            let mut refusals = Vec::new();
            for member in client.members() {
                match member
                    .put_cells_proven(&[(ns.clone(), key, entry.clone(), genesis.clone())])
                    .await
                {
                    Ok(_records) => kept += 1,
                    Err(why) => refusals.push(format!("{}: {why}", member.member_id())),
                }
            }
            (kept, refusals)
        }
    };
    let holding = |key: [u8; 32], value: Vec<u8>| {
        let (client, ns) = (&client, ns.clone());
        async move {
            client
                .held_at(&ns, &key)
                .await
                .into_iter()
                .filter(|held| {
                    held.as_ref().is_some_and(|values| {
                        values
                            .iter()
                            .any(|v| RouteEntry::decode(v).is_some_and(|e| e.value == value))
                    })
                })
                .count()
        }
    };
    let b_genesis = p.b.genesis.to_vec();
    let k = *cell.key();

    let (kept, refusals) = kept_by_members(k, entry_for(cell, &f_bytes), Vec::new()).await;
    assert_eq!(kept, 0, "B's F with no genesis: {refusals:?}");
    let (kept, refusals) =
        kept_by_members(k, entry_for(cell, &f_bytes), p.a.genesis.to_vec()).await;
    assert_eq!(kept, 0, "B's F with a mismatched genesis: {refusals:?}");
    let altered = TraderFulfillmentBody::new(
        *fulfillment.body.precommit_id(),
        vec![[0x5D; 32]],
        fulfillment.body.attempts().to_vec(),
        q,
        fulfillment.body.signature_alg(),
        fulfillment.body.claimant_public_key(),
        *fulfillment.body.claimant_att_a(),
    )
    .expect("a well-formed F");
    let moved = Publication::Fulfillment {
        body: &altered,
        signature: &fulfillment.signature,
    }
    .object_bytes()
    .expect("an F envelope");
    let (kept, refusals) = kept_by_members(k, entry_for(cell, &moved), b_genesis.clone()).await;
    assert_eq!(
        kept, 0,
        "B's F with a field changed after B signed it: {refusals:?}"
    );
    p.a.enter();
    let a_key = crate::sdk::signing_authority::current_public_key().expect("A's AK");
    let a_secret = crate::sdk::signing_authority::current_secret_key().expect("A's AK secret");
    let forged_body = TraderFulfillmentBody::new(
        *fulfillment.body.precommit_id(),
        fulfillment.body.policy_fulfillment_set().to_vec(),
        fulfillment.body.attempts().to_vec(),
        q,
        fulfillment.body.signature_alg(),
        &a_key,
        *fulfillment.body.claimant_att_a(),
    )
    .expect("a well-formed F");
    let forged = Publication::Fulfillment {
        body: &forged_body,
        signature: &dsm::crypto::sphincs::sphincs_sign(
            &a_secret,
            &derive::fulfillment_signing_digest(&forged_body),
        )
        .expect("A signs"),
    }
    .object_bytes()
    .expect("an F envelope");
    let (kept, refusals) = kept_by_members(k, entry_for(cell, &forged), b_genesis.clone()).await;
    assert_eq!(kept, 0, "an F A signed naming B's device: {refusals:?}");
    let at_next_position = signed_by_b(
        &p,
        &fulfillment.body,
        &m.vault_id,
        q + 1,
        *fulfillment.body.precommit_id(),
    );
    let (kept, refusals) =
        kept_by_members(k, entry_for(cell, &at_next_position), b_genesis.clone()).await;
    assert_eq!(kept, 0, "B's own F for another position: {refusals:?}");
    let next_cell = next.fulfillment();
    let (kept, refusals) = kept_by_members(
        *next_cell.key(),
        entry_for(next_cell, &f_bytes),
        b_genesis.clone(),
    )
    .await;
    assert_eq!(kept, 0, "B's F at another position's cell: {refusals:?}");
    let (kept, refusals) = kept_by_members(
        *next_cell.key(),
        entry_for(cell, &f_bytes),
        b_genesis.clone(),
    )
    .await;
    assert_eq!(
        kept, 0,
        "an entry naming K_ful(q) put at K_ful(q + 1): {refusals:?}"
    );
    assert_eq!(
        holding(k, f_bytes.clone()).await,
        0,
        "nothing of B's F is at K_ful(q) yet"
    );

    // A, holding none of B's keys, delivers B's F at the leader, and its
    // write is recorded as one that reached the leader alone.
    p.a.enter();
    let leader = client
        .member(cell.route().leader())
        .expect("the cell's leader");
    let records = leader
        .put_cells_proven(&[(ns.clone(), k, entry_for(cell, &f_bytes), b_genesis.clone())])
        .await
        .expect("the leader keeps B's F, delivered by A with B's genesis");
    let [leader_record] = <[dsm::storage_cell::ArrivalRecord; 1]>::try_from(records)
        .expect("one record for one entry");
    crate::storage::client_db::route_writes::record_write(
        &ns,
        &k,
        &f_bytes,
        &b_genesis,
        cell.seed(),
        cell.committed_set_id(),
        &[dsm::route_chain::ChainSlot::Link(leader_record)],
    )
    .expect("the write is recorded");
    let recorded = crate::storage::client_db::route_writes::get_write(&ns, &k, &f_bytes)
        .expect("read the record")
        .expect("the write is recorded");
    assert_eq!(
        recorded.proof.as_slice(),
        p.b.genesis.as_slice(),
        "the record keeps the genesis"
    );
    crate::handlers::artifact_republish::continue_route_writes()
        .await
        .expect("the recorded write continues");
    assert_eq!(
        holding(k, f_bytes.clone()).await,
        set.len(),
        "every member keeps B's F, carried on from its record with its genesis"
    );

    // A writes B's pair, and B's position reads registered.
    crate::sdk::route_seats::write_recorded_position(&set, &pair, &f_bytes, &claim)
        .await
        .expect("A carries B's pair");
    let (own_a, parents_a) = standing_of(&p.a);
    let ctx = VerifierContext::new(&set, Some(own_a), parents_a.as_ref()).expect("a verifier");
    let registration = ctx
        .verifier()
        .read_registration(&p.b.genesis, &p.b.device_id, q, &root)
        .expect("read")
        .expect("decided")
        .into_registration();
    assert!(
        matches!(&registration, Registration::Registered(f) if f.body == fulfillment.body),
        "B's position is registered from what A carried: {registration:?}"
    );
}

/// DSM Amendment A41: a fulfillment write recorded without its genesis — as
/// a wallet recorded one before the genesis was recorded with the write — is
/// not continued without it. B's `F` holds `K_ful(q)`'s leader, recorded
/// with one slot and no genesis. The background continuation leaves it as
/// it is: no seat is asked, so none refuses it and its chain is not closed
/// short. The position's flow then derives the genesis from the position's
/// cells and carries the same chain to every member, and the record keeps
/// the genesis from then on.
/// MUTATION CONTROL: continuing such a write with its empty proof records
/// every later seat as no response and turns the "still one slot" assertion
/// red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_fulfillment_write_recorded_without_its_genesis_waits_for_its_flow() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (q, root) = trade_held_at_its_pair(&p, &m, &set).await;
    let pair = position_cells(&set, &p.b.genesis, &p.b.device_id, q, &root).expect("pair");
    let PendingTrade {
        fulfillment, claim, ..
    } = pending_trade(&p.b, &set).await;
    let f_bytes = Publication::Fulfillment {
        body: &fulfillment.body,
        signature: &fulfillment.signature,
    }
    .object_bytes()
    .expect("B's F");
    let cell = pair.fulfillment();
    let (ns, k) = (cell.namespace().to_vec(), *cell.key());
    let client = SetClient::new(&set).expect("the set's members");
    let holding = || async {
        client
            .held_at(&ns, &k)
            .await
            .into_iter()
            .filter(|held| {
                held.as_ref().is_some_and(|values| {
                    values
                        .iter()
                        .any(|v| RouteEntry::decode(v).is_some_and(|e| e.value == f_bytes))
                })
            })
            .count()
    };

    p.a.enter();
    let records = client
        .member(cell.route().leader())
        .expect("the cell's leader")
        .put_cells_proven(&[(
            ns.clone(),
            k,
            RouteEntry::at_leader(ns.clone(), k, f_bytes.clone(), cell.route()).encode(),
            p.b.genesis.to_vec(),
        )])
        .await
        .expect("the leader keeps B's F with B's genesis");
    let [leader_record] = <[dsm::storage_cell::ArrivalRecord; 1]>::try_from(records)
        .expect("one record for one entry");
    crate::storage::client_db::route_writes::record_write(
        &ns,
        &k,
        &f_bytes,
        &[],
        cell.seed(),
        cell.committed_set_id(),
        &[dsm::route_chain::ChainSlot::Link(leader_record)],
    )
    .expect("the write is recorded without its genesis");

    crate::handlers::artifact_republish::continue_route_writes()
        .await
        .expect("the continuation runs");
    let left = crate::storage::client_db::route_writes::get_write(&ns, &k, &f_bytes)
        .expect("read the record")
        .expect("the write is recorded");
    assert_eq!(left.slots.len(), 1, "still one slot: no seat was asked");
    assert_eq!(holding().await, 1, "the leader alone holds B's F");

    crate::sdk::route_seats::write_recorded_position(&set, &pair, &f_bytes, &claim)
        .await
        .expect("the position's flow carries the pair");
    assert_eq!(
        holding().await,
        set.len(),
        "every member keeps B's F, carried with the genesis from the position's cells"
    );
    let kept = crate::storage::client_db::route_writes::get_write(&ns, &k, &f_bytes)
        .expect("read the record")
        .expect("the write is recorded");
    assert_eq!(
        kept.proof,
        p.b.genesis.to_vec(),
        "the record keeps the genesis now"
    );
}

/// How often each member was asked for the root cell of B's `position`.
fn root_cell_reads(
    p: &Pair,
    set: &crate::sdk::storage_set::StorageSet,
    position: u64,
    routed_by: &[u8; 32],
) -> Vec<usize> {
    let cells = position_cells(set, &p.b.genesis, &p.b.device_id, position, routed_by)
        .expect("the position's pair");
    let key = crate::util::text_id::encode_base32_crockford(cells.root().routed().key());
    p.nodes
        .nodes
        .iter()
        .map(|node| {
            node.requests()
                .iter()
                .filter(|request| request.starts_with(&format!("GET /api/v2/cell/{key}")))
                .count()
        })
        .collect()
}

/// A trade verifies the claim its vault's setup names once: the draft, the
/// fulfillment and the settling of one operation share what they verified. B
/// trades twice through a vault it set up with, and a third trade asks each
/// member for the cell of that claim twice: one check of a position reads its
/// cell to find the claim, and again to decide it final on its route.
///
/// MUTATION CONTROL: `sofi_flow::settle` over a new `KeptReadings` turns this
/// red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_trade_verifies_its_setups_claim_once() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let first = realized_trade(&p, &m, 10).await;
    realized_trade(&p, &m, 10).await;
    let named = {
        p.b.enter();
        economic_lineage::get_admitted_at(first - 2)
            .expect("admitted history")
            .expect("the position B's setup names")
    };
    let AdmittedEconomicPosition::SingleRoot { economic_root, .. } = named else {
        panic!("B's setup names an ordinary position: {named:?}");
    };
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    realized_trade(&p, &m, 10).await;
    let reads = root_cell_reads(&p, &set, first - 2, &economic_root);
    assert_eq!(
        reads,
        vec![2; p.nodes.nodes.len()],
        "the claim is checked once for the whole trade"
    );
}

/// MR-SOFI-0145 and storage spec §9 rule 7: the bytes at `K_root(q)` are a
/// trader's own closure object only once they are final there. B's second
/// trade names its first, a conditional position, as its parent, so its
/// `P(E)` carries that position's `ConditionalClaim`; the trade is held at its
/// pair, so its objects are published and nothing more. With a restarted
/// device's empty memory and the last three seats of the first position's
/// `K_root` route down, the leader and one seat answer: B's claim is held
/// there one link short of final, and it is not a closure object. With the
/// seats back it is, and it is B's claim on the fulfillment B admitted there.
///
/// MUTATION CONTROL: `final_root_cell` taking a held claim at any chain
/// state (`dsm_sdk::sdk::sofi_advance`) turns this test red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_conditional_parent_claim_is_an_own_closure_object_only_once_final() {
    let mut p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (.., built_on) = {
        p.b.enter();
        economic_lineage::get_admitted_coordinate()
            .expect("read admitted")
            .expect("an admitted position")
    };
    let first = realized_trade(&p, &m, 10).await;
    let admitted_first = {
        p.b.enter();
        match economic_lineage::get_admitted_at(first).expect("admitted history") {
            Some(AdmittedEconomicPosition::ResolvedSofi { fulfillment_id, .. }) => fulfillment_id,
            other => panic!("B's first trade is a resolved conditional position: {other:?}"),
        }
    };
    trade_held_at_its_pair(&p, &m, &set).await;
    let (.., precommit, preimage) = pending_objects_of(&p.b, &set).await;
    let parent = precommit.parent_reference();
    assert!(
        matches!(
            parent,
            dsm::sofi::wire::ValidationRef::ConditionalClaim { position, .. } if position == first
        ),
        "the second trade's parent is the first: {parent:?}"
    );

    let first_cells = position_cells(&set, &p.b.genesis, &p.b.device_id, first, &built_on)
        .expect("the first position's pair");
    let down: Vec<String> = first_cells.root().routed().route().seats()[2..]
        .iter()
        .map(|seat| member_name(seat))
        .collect();
    crate::sdk::final_reads::forget_everything();
    p.nodes.take_down(&down).await;
    p.b.enter();
    let short = crate::sdk::sofi_advance::own_closure_objects(&set, &precommit, &preimage)
        .await
        .expect("B's own closure objects");
    p.nodes.bring_up(&down).await;
    assert_eq!(
        short.get(&parent),
        None,
        "a claim one link short of final is no closure object"
    );

    p.b.enter();
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let full = crate::sdk::sofi_advance::own_closure_objects(&set, &precommit, &preimage)
        .await
        .expect("B's own closure objects");
    // The first position's cells are routed by the root B's own admitted claim
    // states: the position before it is not verified over again for that.
    // MUTATION CONTROL: `own_root_before` without
    // `root_the_head_was_built_on` reads that position's cell here.
    assert_eq!(
        root_cell_reads(&p, &set, first - 1, &built_on),
        vec![0; p.nodes.nodes.len()],
        "the position before the parent is not read"
    );
    let bytes = full
        .get(&parent)
        .expect("the claim final at the first K_root");
    match dsm::economic::register::root_claim_naming(bytes, first_cells.root().routed().key()) {
        Some(dsm::economic::claim_envelope::RegisteredEconomicClaim::ConditionalSofi(claim, _)) => {
            assert_eq!(
                (claim.position, claim.fulfillment_id),
                (first, admitted_first),
                "B's claim on the fulfillment it admitted"
            );
        }
        other => panic!("the closure object is B's conditional claim: {other:?}"),
    }
}

/// MR-SOFI-0217, SoFi §17.4 and Rule T5: the position pair is written only
/// for an F that conforms. B trades with its pair held, so its P and P(E) are
/// published and nothing is at the pair. From those exact objects B installs
/// an F of its own, signed, whose position is not P's successor: the install
/// is refused as not conforming, and nothing is put at either cell of that
/// F's position.
///
/// MUTATION CONTROL: removing the install's refusal of an Invalid F
/// (`install_fulfillment`) turns this test red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_fulfillment_that_does_not_conform_is_not_installed() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let (q, ..) = trade_held_at_its_pair(&p, &m, &set).await;
    let (fulfillment, precommit, preimage) = pending_objects_of(&p.b, &set).await;

    p.b.enter();
    let (public_key, secret_key) =
        crate::sdk::signing_authority::current_keypair().expect("B's key");
    let att_a = crate::sdk::signing_authority::current_att_a().expect("B's AttA");
    let skipping = TraderFulfillmentBody::new(
        *fulfillment.body.precommit_id(),
        fulfillment.body.policy_fulfillment_set().to_vec(),
        fulfillment.body.attempts().to_vec(),
        q + 1,
        fulfillment.body.signature_alg(),
        &public_key,
        att_a,
    )
    .expect("a well-formed F");
    let signature = dsm::crypto::sphincs::sphincs_sign(
        &secret_key,
        &derive::fulfillment_signing_digest(&skipping),
    )
    .expect("B signs it");
    let own_objects = crate::sdk::sofi_advance::own_closure_objects(&set, &precommit, &preimage)
        .await
        .expect("B's own closure objects");
    let request = crate::sdk::sofi_register::InstallRequest {
        precommit: &precommit,
        preimage: &preimage,
        fulfillment: &skipping,
        fulfillment_signature: &signature,
        own_objects: &own_objects,
    };
    let cells = crate::sdk::sofi_register::cells_of(&set, &precommit, &skipping)
        .expect("the cells of F's position");
    let (own, parents) = standing_of(&p.b);
    let ctx = VerifierContext::new(&set, Some(own), parents.as_ref()).expect("a verifier");
    let evidence = match ctx
        .verifier()
        .acquire_conformance_evidence(&request.objects())
        .expect("evidence acquired")
    {
        dsm::sofi::resolve::Acquired::Complete(evidence) => evidence,
        dsm::sofi::resolve::Acquired::Exhausted(missing) => {
            panic!("evidence missing: {missing:?}")
        }
    };
    let installed =
        crate::sdk::sofi_register::install_fulfillment(&ctx.verifier(), &set, &request, &evidence)
            .await;
    assert!(
        matches!(
            installed,
            Err(crate::sdk::sofi_register::InstallError::NotConforming(
                FulfillmentConformanceError::PositionNotSuccessor { expected, got }
            )) if (expected, got) == (q, q + 1)
        ),
        "an F that is not P's successor: {installed:?}"
    );
    let client = SetClient::new(&set).expect("a client of the set");
    for cell in [cells.fulfillment(), cells.root().routed()] {
        let held = client.held_at(cell.namespace(), cell.key()).await;
        assert!(
            held.iter()
                .all(|values| matches!(values, Some(values) if values.is_empty())),
            "nothing of the pair is at any member: {held:?}"
        );
    }
}

/// Damage, in place, member `member_id`'s row of the object at `addr`: its
/// payload becomes `bytes`, as a store outside the fault model holds it.
async fn damage_object(p: &Pair, member_id: &str, addr: &[u8; 32], bytes: &[u8]) {
    let node = p
        .nodes
        .nodes
        .iter()
        .find(|node| node.member_id == member_id)
        .expect("a node of the set");
    let client = node.pool().get().await.expect("the member's database");
    let changed = client
        .execute(
            "UPDATE immutable_objects SET payload = $1 WHERE addr_b32 = $2",
            &[&bytes, &crate::util::text_id::encode_base32_crockford(addr)],
        )
        .await
        .expect("damage the row");
    assert_eq!(changed, 1, "{member_id} held the object");
}

/// MR-SOFI-0054, storage spec §5 rule 5 and SoFi §10: an object is read only
/// from bytes that re-hash to its address at three members. B's realized
/// trade stored its P at every member. Damaged in place at the first two
/// members a reader asks, P is still read, exactly, from the other three;
/// damaged at a third it is not established. It is never read as the damaged
/// bytes, though the members holding them answer first.
///
/// MUTATION CONTROL: with both the node's hash-on-read (`get_immutable`) and
/// the reader's re-hash (`dsm::sofi::storage::counts`) dropped, the damaged
/// bytes are read as P and this test is red; with either one in place it is
/// green, since each refuses the damaged bytes alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_object_damaged_at_its_members_is_never_read_as_other_bytes() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let q = realized_trade(&p, &m, 10).await;
    let fulfillment_id = {
        p.b.enter();
        match economic_lineage::get_admitted_at(q).expect("admitted history") {
            Some(AdmittedEconomicPosition::ResolvedSofi { fulfillment_id, .. }) => fulfillment_id,
            other => panic!("B's trade is a resolved conditional position: {other:?}"),
        }
    };
    let fulfillment = match crate::sdk::sofi_publish::fetch_fulfillment(&set, &fulfillment_id)
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("F is stored under its id: {other:?}"),
    };
    let precommit = match fetch_precommit(&set, fulfillment.body.precommit_id())
        .await
        .expect("read")
    {
        Resolved::Kept(signed) => signed,
        other => panic!("P is stored under its id: {other:?}"),
    };
    let stored = Publication::Precommit(&precommit)
        .object_bytes()
        .expect("P's envelope");
    let addr = dsm::storage_object::immutable_addr(TAG_DSM_SOFI_PRECOMMIT_OBJECT, &stored);
    let mut damaged = stored.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 0x01;
    let asked: Vec<String> = SetClient::new(&set)
        .expect("a client of the set")
        .members()
        .iter()
        .map(|member| member.member_id().to_string())
        .collect();

    for member_id in &asked[..2] {
        damage_object(&p, member_id, &addr, &damaged).await;
    }
    crate::sdk::final_reads::forget_everything();
    assert_eq!(
        crate::sdk::storage_io::read_stored_bytes(&set, &addr)
            .await
            .expect("read"),
        Some(stored),
        "P, from the three members that hold it"
    );

    damage_object(&p, &asked[2], &addr, &damaged).await;
    crate::sdk::final_reads::forget_everything();
    assert_eq!(
        crate::sdk::storage_io::read_stored_bytes(&set, &addr)
            .await
            .expect("read"),
        None,
        "two members hold P: it is not established, and never read as the damaged bytes"
    );
}

/// MR-SOFI-0202, SoFi Amendment S16 and storage spec §4: a vault's genesis is
/// the one its owner's creation carried, wherever it stands under its
/// locator. Before A creates its second vault, a genesis naming that vault,
/// A's first vault's state under the second's creation position, is put at
/// every member and listed first under the second vault's locator. A then
/// creates the vault, and a fresh verifier accepts A's own genesis, the one
/// holding the reserves A put in, not the one listed ahead of it.
///
/// MUTATION CONTROL: the SDK's scan returning only the first candidate under
/// the locator (`LiveSofiReads::vault_genesis_candidates`) turns this test
/// red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_genesis_listed_ahead_of_the_owners_is_passed_over() {
    use dsm::common::domain_tags::{
        TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR, TAG_DSM_SOFI_VAULT_GENESIS_OBJECT,
    };
    use dsm::sofi::resolve::VaultGenesis;

    let p = Pair::boot(500, 200).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let one = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let client = SetClient::new(&set).expect("a client of the set");
    let genesis_of = |vault_id: &[u8; 32]| {
        let ctx = VerifierContext::new(&set, None, None).expect("a verifier over the set");
        let read = ctx.verifier().vault_genesis(vault_id).expect("read");
        match read {
            VaultGenesis::Accepted(accepted) => accepted.preimage().clone(),
            other => panic!("the vault's genesis is accepted: {other:?}"),
        }
    };
    let first = genesis_of(&one);

    let create_position = admitted_position(&p.a) + 1;
    let two = derive::vault_id(&p.a.genesis, &p.a.device_id, create_position);
    let listed = dsm::sofi::wire::VaultGenesisPreimage {
        create_position,
        state: dsm::sofi::wire::VaultStateLeaf {
            create_position,
            ..first.state.clone()
        },
        ..first
    }
    .encode()
    .expect("a genesis preimage");
    assert_eq!(
        client
            .put_immutable(TAG_DSM_SOFI_VAULT_GENESIS_OBJECT, &listed)
            .await,
        5
    );
    assert_eq!(
        client
            .append_index(
                TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
                &derive::vault_genesis_locator(&two),
                &dsm::storage_object::immutable_addr(TAG_DSM_SOFI_VAULT_GENESIS_OBJECT, &listed),
            )
            .await,
        5
    );

    let created = create_vault(&p.a, (era, 120), (tkn, 1_000)).await;
    assert_eq!(created, two, "the vault its creation position derives");
    crate::sdk::final_reads::forget_everything();
    let accepted = genesis_of(&two);
    assert_ne!(
        accepted.encode().expect("the accepted genesis"),
        listed,
        "the genesis listed first is not accepted"
    );
    let reserves = if era < tkn {
        (120, 1_000)
    } else {
        (1_000, 120)
    };
    assert_eq!(
        (accepted.state.reserve_a, accepted.state.reserve_b),
        reserves,
        "the genesis of the reserves A put in"
    );
}

/// SoFi §28 and Amendment S38: a creation the device cannot fund
/// publishes nothing. A asks for a vault with more of a token than it holds:
/// refused, and no member holds a genesis under the vault's locator. A then
/// creates the vault it can fund at the same position, and one genesis
/// stands under it, so a refused creation leaves no second genesis beside
/// the one that follows it (beta, 2026-12-04).
///
/// MUTATION CONTROL: the balance check in `create_vault_carrying` removed,
/// the refused creation leaves its genesis under the locator: red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_creation_the_device_cannot_fund_publishes_no_genesis() {
    use dsm::common::domain_tags::TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR;

    let p = Pair::boot(500, 200).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let client = SetClient::new(&set).expect("a client of the set");
    let position = admitted_position(&p.a) + 1;
    let vault = derive::vault_id(&p.a.genesis, &p.a.device_id, position);
    let geneses = || async {
        let reads = client
            .read_index(
                TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
                &derive::vault_genesis_locator(&vault),
                16,
            )
            .await;
        reads
            .into_iter()
            .map(|read| read.expect("every member answers").addrs().len())
            .collect::<Vec<_>>()
    };

    let request = generated::SofiCreateVaultRequest {
        token_a_policy_commit: era.to_vec(),
        token_b_policy_commit: tkn.to_vec(),
        reserve_a_entered: entered(&p.a, &era, 100),
        reserve_b_entered: entered(&p.a, &tkn, 20_000),
        fee_bps: 30,
        label: String::new(),
    };
    let refused = invoke(&p.a, "sofi.createVault", args(&request)).await;
    let Some(why) = refused.error_message.clone() else {
        panic!("a creation past the balance is refused: {refused:?}");
    };
    assert!(why.contains("more than"), "refused for its reserve: {why}");
    assert!(
        geneses().await.iter().all(|n| *n == 0),
        "no member holds a genesis of the refused creation"
    );
    assert_eq!(
        admitted_position(&p.a) + 1,
        position,
        "nothing was admitted"
    );

    let created = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    assert_eq!(created, vault, "the vault its creation position derives");
    assert!(
        geneses().await.iter().all(|n| *n == 1),
        "one genesis stands under the vault's locator"
    );
}

/// The vault `vault_id` at its head, as `d` walks it now.
async fn vault_head(
    d: &TestDevice,
    set: &crate::sdk::storage_set::StorageSet,
    vault_id: &[u8; 32],
) -> dsm::sofi::wire::VaultStateLeaf {
    // The trades' proof records are published first: the walk starts at the
    // vault's newest record (SoFi Amendment S36).
    let (own, parents) = standing_of(d);
    let ctx = VerifierContext::new(set, Some(own), parents.as_ref()).expect("a verifier");
    let (head, ..) = crate::sdk::sofi_flow::vault_at_head(set, &ctx.verifier(), vault_id)
        .await
        .expect("the vault's head");
    head.state
}

/// What the read-only verifier tells a reader that is no party to `vault_id`,
/// over nothing kept: Core's own answers, in the order a reader asks for
/// them, and no judgement of them. With `locked`, the device entered is
/// locked first, so no seed is in the process while it verifies.
fn reader_reads(
    set: &crate::sdk::storage_set::StorageSet,
    vault_id: &[u8; 32],
    locked: Wallet,
) -> HeadRead {
    use dsm::sofi::resolve::VaultGenesis;
    crate::sdk::final_reads::forget_everything();
    match locked {
        Wallet::Locked => {
            crate::sdk::recovery_sdk::RecoverySDK::clear_wallet_seed_cache();
            crate::sdk::native_reserve::checkpoint_key()
                .expect_err("a locked wallet derives no checkpoint key");
        }
        Wallet::AsItIs => {}
    }
    let ctx = VerifierContext::read_only(set).expect("a read-only verifier over the set");
    let verifier = ctx.verifier();
    let genesis = match verifier.vault_genesis(vault_id) {
        Ok(VaultGenesis::Accepted(genesis)) => genesis,
        other => return HeadRead::NoGenesis(format!("{other:?}")),
    };
    let chain = match verifier.chain(vault_id) {
        Ok(chain) => chain,
        Err(failure) => return HeadRead::NoChain(failure.to_string()),
    };
    let Some((generation, root)) = chain.head() else {
        return HeadRead::NoChain("the walk established no generation".into());
    };
    // The state at the head: the accepted genesis's own where nothing
    // consumed it, else that of a proof record Core verifies back to the
    // accepted genesis and whose root is the head. A record at another root
    // says nothing of this one.
    let state = if root == *genesis.genesis_root() {
        Some(genesis.state().clone())
    } else {
        match verifier.header_records(vault_id, genesis.genesis_root()) {
            Ok(records) => records
                .iter()
                .find(|record| {
                    record.header().root == root && record.chain_start() == genesis.genesis_root()
                })
                .map(|record| record.tree().state.clone()),
            Err(failure) => return HeadRead::NoChain(format!("its header cell: {failure}")),
        }
    };
    HeadRead::Walked(Box::new(AtHead {
        genesis: genesis.state().clone(),
        generation,
        stopped_short: chain.not_complete().map(str::to_string),
        state,
    }))
}

/// Whether [`reader_reads`] locks the wallet before it verifies.
#[derive(Clone, Copy)]
enum Wallet {
    Locked,
    AsItIs,
}

/// What [`reader_reads`] was told.
#[derive(Debug)]
enum HeadRead {
    /// No genesis of the vault is accepted, and what Core said instead.
    NoGenesis(String),
    /// The chain, or the records at its head, could not be read.
    NoChain(String),
    Walked(Box<AtHead>),
}

/// A vault as far as a walk from its accepted genesis took a reader.
#[derive(Debug, Clone)]
struct AtHead {
    /// The state its accepted genesis funded it with.
    genesis: dsm::sofi::wire::VaultStateLeaf,
    /// The last generation the walk established.
    generation: u64,
    /// Why the walk stopped before the vault's head, when it did.
    stopped_short: Option<String>,
    /// The state Core verified at that generation, when one is in hand.
    state: Option<dsm::sofi::wire::VaultStateLeaf>,
}

impl HeadRead {
    /// The vault at its head, where everything a reader needs before it may
    /// call a vault open is established: an accepted genesis, a walk that
    /// reached the head, and a verified state there that is active.
    fn open(&self) -> Option<(&AtHead, &dsm::sofi::wire::VaultStateLeaf)> {
        let HeadRead::Walked(at) = self else {
            return None;
        };
        let state = at.state.as_ref()?;
        (at.stopped_short.is_none()
            && state.generation == at.generation
            && state.status == dsm::sofi::wire::VAULT_STATUS_ACTIVE)
            .then_some((at.as_ref(), state))
    }
}

/// The market's reserves `(era, tkn)` as a vault state orders them.
fn ordered(m: &Market, era: u64, tkn: u64) -> (u64, u64) {
    if m.era < m.tkn {
        (era, tkn)
    } else {
        (tkn, era)
    }
}

/// The read-only verifier, with the wallet locked, establishes an open vault
/// at its head: its genesis accepted as funded, its chain walked, and what
/// it holds there verified from the proof record at that head.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_reader_with_no_wallet_reads_an_open_vault_at_its_head() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    let set = canonical_set(NETWORK).expect("the pinned set");

    let read = reader_reads(&set, &m.vault_id, Wallet::Locked);
    let Some((at, state)) = read.open() else {
        panic!("an untraded vault is established at its genesis: {read:?}");
    };
    assert_eq!(at.generation, 0);
    assert_eq!(
        (state.reserve_a, state.reserve_b),
        ordered(&m, 100, 1_000),
        "what its owner funded it with"
    );

    let out = dsm::dlv::route_commit::constant_product_output(10, 100, 1_000, 30)
        .expect("the vault prices the trade");
    realized_trade(&p, &m, 10).await;
    let read = reader_reads(&set, &m.vault_id, Wallet::Locked);
    let Some((at, state)) = read.open() else {
        panic!("a traded vault is established at its head: {read:?}");
    };
    assert_eq!(at.generation, 1);
    assert_eq!(
        (at.genesis.reserve_a, at.genesis.reserve_b),
        ordered(&m, 100, 1_000),
        "its accepted genesis"
    );
    assert_eq!(
        (state.reserve_a, state.reserve_b),
        ordered(&m, 110, 1_000 - out),
        "what it holds after the trade"
    );
}

/// After its owner closes a vault, nothing the read-only verifier reports
/// establishes it as open. The walk reaches the generation the close made.
/// The newest proof record states the generation before it, and is not read
/// as the state at the head.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_closed_vault_is_never_established_as_open() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    realized_trade(&p, &m, 10).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    assert!(
        reader_reads(&set, &m.vault_id, Wallet::AsItIs)
            .open()
            .is_some(),
        "established open before its owner closes it"
    );

    realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    let read = reader_reads(&set, &m.vault_id, Wallet::Locked);
    assert!(
        read.open().is_none(),
        "a closed vault established as open: {read:?}"
    );
    let HeadRead::Walked(at) = &read else {
        panic!("the closed vault's genesis and chain are still read: {read:?}");
    };
    assert_eq!(at.generation, 2, "the generation its close made");
    // Where no record states the generation the close made, no state is
    // offered for it: the state the trade's record proves is one generation
    // old. Where one does, it is the retired state.
    if let Some(state) = &at.state {
        assert_eq!(state.status, dsm::sofi::wire::VAULT_STATUS_RETIRED);
        assert_eq!((state.reserve_a, state.reserve_b), (0, 0));
    }
}

/// A genesis published under a vault's locator that its owner never created
/// funds nothing: no genesis of that vault is accepted. The bytes are well
/// formed and name reserves; no creation of the owner's carried them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_genesis_its_owner_never_created_establishes_no_vault() {
    use dsm::common::domain_tags::{
        TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR, TAG_DSM_SOFI_VAULT_GENESIS_OBJECT,
        TAG_DSM_SOFI_VAULT_TOKEN_LOCATOR,
    };
    use dsm::sofi::resolve::VaultGenesis;

    let p = Pair::boot(500, 200).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let funded = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let client = SetClient::new(&set).expect("a client of the set");
    let first = {
        let ctx = VerifierContext::read_only(&set).expect("a read-only verifier");
        match ctx.verifier().vault_genesis(&funded).expect("read") {
            VaultGenesis::Accepted(accepted) => accepted.preimage().clone(),
            other => panic!("the funded vault's genesis is accepted: {other:?}"),
        }
    };

    // The same owner, the position after its last, and reserves nobody paid in.
    let create_position = admitted_position(&p.a) + 1;
    let unfunded = derive::vault_id(&p.a.genesis, &p.a.device_id, create_position);
    let listed = dsm::sofi::wire::VaultGenesisPreimage {
        create_position,
        state: dsm::sofi::wire::VaultStateLeaf {
            create_position,
            ..first.state.clone()
        },
        ..first
    }
    .encode()
    .expect("a genesis preimage");
    assert_eq!(
        client
            .put_immutable(TAG_DSM_SOFI_VAULT_GENESIS_OBJECT, &listed)
            .await,
        5
    );
    let addr = dsm::storage_object::immutable_addr(TAG_DSM_SOFI_VAULT_GENESIS_OBJECT, &listed);
    for (namespace, locator) in [
        (
            TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
            derive::vault_genesis_locator(&unfunded),
        ),
        (
            TAG_DSM_SOFI_VAULT_TOKEN_LOCATOR.source_bytes(),
            derive::vault_token_locator(&tkn),
        ),
    ] {
        assert_eq!(client.append_index(namespace, &locator, &addr).await, 5);
    }

    // It is discoverable: the token's index names it beside the funded one.
    {
        use dsm::sofi::resolve::SofiReads as _;
        let ctx = VerifierContext::read_only(&set).expect("a read-only verifier");
        let named = match ctx
            .verifier()
            .reads
            .vault_token_candidates(&tkn)
            .expect("the token's index")
        {
            dsm::sofi::storage::Discovered::Complete(found)
            | dsm::sofi::storage::Discovered::Partial(found) => found,
        };
        assert!(named.contains(&funded) && named.contains(&unfunded));
    }
    let read = reader_reads(&set, &unfunded, Wallet::Locked);
    let HeadRead::NoGenesis(told) = &read else {
        panic!("a genesis nobody funded was accepted: {read:?}");
    };
    assert!(
        told.contains("vault owner lineage"),
        "not accepted on its owner's lineage, which holds no such creation: {told}"
    );
    assert!(
        reader_reads(&set, &funded, Wallet::Locked).open().is_some(),
        "the vault its owner did fund is established open"
    );
}

/// A proof record that is missing, or older than the vault's head, is never
/// the state at the head. Two trades, each with its record; the record of
/// the second is then taken off every index. The newest record left is the
/// first trade's own: it verifies, and it states the vault as it stood one
/// trade ago. The walk still reaches the second trade's generation, and the
/// first trade's state is not offered as what the vault holds there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_stale_proof_record_is_never_the_state_at_the_vaults_head() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let mut states = Vec::new();
    let mut roots = Vec::new();
    for generation in 1..=2u64 {
        realized_trade(&p, &m, 10).await;
        let read = reader_reads(&set, &m.vault_id, Wallet::AsItIs);
        let Some((at, state)) = read.open() else {
            panic!("established open after trade {generation}: {read:?}");
        };
        assert_eq!(at.generation, generation);
        states.push(state.clone());
        let ctx = VerifierContext::read_only(&set).expect("a read-only verifier");
        let (_, root) = ctx
            .verifier()
            .chain(&m.vault_id)
            .expect("the chain")
            .head()
            .expect("its head");
        roots.push(root);
    }
    assert_ne!(states[0], states[1], "the second trade moved the vault");

    // The second trade's record travels in the trade (SoFi Amendment S36):
    // no index serves it, and a reader reaches it all the same.
    let read = reader_reads(&set, &m.vault_id, Wallet::Locked);
    let HeadRead::Walked(at) = &read else {
        panic!("the vault's genesis and chain are still read: {read:?}");
    };
    assert_eq!(at.generation, 2, "the walk still reaches the second trade");
    assert_ne!(
        at.state.as_ref(),
        Some(&states[0]),
        "the older record's state offered as the state at the head"
    );
    match &at.state {
        Some(state) => assert_eq!(state, &states[1], "only the head's own state"),
        None => assert!(read.open().is_none()),
    }
}

/// MR-DSM-0331 under SoFi Amendments S42 and S43: a reader that accepted a
/// vault's genesis keeps it, and establishes the vault from the header
/// leader's last entry, whose proof Core verifies back to that genesis. With
/// three other members down, the reader establishes exactly the generation
/// and state it established with every member up. With the leader and two
/// others down, though the vault was established open a moment before and
/// its genesis is kept, nothing establishes it as open: no other member's
/// copy stands in for the leader's, and the failure is a read that failed,
/// never a refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_vault_is_established_open_only_through_its_header_leader() {
    let mut p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    realized_trade(&p, &m, 10).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let every = reader_reads(&set, &m.vault_id, Wallet::AsItIs);
    let Some((head, state)) = every.open() else {
        panic!("open with every member up: {every:?}");
    };
    let (generation, state) = (head.generation, state.clone());

    let leader = {
        let members = crate::sdk::storage_set::as_ccb_members(&set).expect("the set's members");
        let ctx = VerifierContext::read_only(&set).expect("a read-only verifier over the set");
        let header = dsm::sofi::exercise::HeaderCell::new(
            &m.vault_id,
            &genesis_root_of(&ctx.verifier(), &m.vault_id),
            &members,
            &set.id(),
        )
        .expect("the vault's header cell");
        member_name(header.routed().route().leader())
    };
    let others: Vec<String> = p
        .nodes
        .members()
        .into_iter()
        .map(|(member_id, ..)| member_id)
        .filter(|member_id| *member_id != leader)
        .collect();

    p.nodes.take_down(&others[..3]).await;
    let read = reader_reads(&set, &m.vault_id, Wallet::Locked);
    let Some((at, at_state)) = read.open() else {
        panic!("the header leader alone establishes the vault: {read:?}");
    };
    assert_eq!(
        at.generation, generation,
        "the generation every member gave"
    );
    assert_eq!(at_state, &state, "the state every member gave");
    p.nodes.bring_up(&others[..3]).await;

    let down: Vec<String> = std::iter::once(leader)
        .chain(others[..2].iter().cloned())
        .collect();
    p.nodes.take_down(&down).await;
    let read = reader_reads(&set, &m.vault_id, Wallet::Locked);
    assert!(
        read.open().is_none(),
        "a vault established open without its header leader: {read:?}"
    );
    match &read {
        HeadRead::NoGenesis(why) => assert!(
            why.contains("Read("),
            "a failure to read, never a refusal: {why}"
        ),
        HeadRead::NoChain(why) => assert!(
            why.starts_with("read: "),
            "a failure to read, never a refusal: {why}"
        ),
        HeadRead::Walked(at) => assert!(
            at.stopped_short.is_some() || at.state.is_none(),
            "a walk without the header leader neither reached a head nor found its state: {at:?}"
        ),
    }
}

/// MR-SOFI-0069, SoFi §36 and storage spec §3: a vault's storage set is
/// frozen at its creation. A's vault is created over the pinned set; B
/// trades through it twice and A closes it. At every head the vault's state
/// names the set its genesis named, the set every position was routed over.
///
/// MUTATION CONTROL: a swap's post-state naming another set
/// (`dsm::sofi::validation::swap_vault_post`) turns this test red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_vault_keeps_the_storage_set_of_its_creation_through_trades_and_its_close() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    let set = canonical_set(NETWORK).expect("the pinned set");
    let genesis = {
        let ctx = VerifierContext::new(&set, None, None).expect("a verifier over the set");
        match ctx.verifier().vault_genesis(&m.vault_id).expect("read") {
            dsm::sofi::resolve::VaultGenesis::Accepted(accepted) => accepted.preimage().clone(),
            other => panic!("the vault's genesis is accepted: {other:?}"),
        }
    };
    assert_eq!(
        genesis.state.storage_set_id,
        set.id(),
        "created over the set"
    );

    let mut seen = Vec::new();
    realized_trade(&p, &m, 10).await;
    let head = vault_head(&p.a, &set, &m.vault_id).await;
    seen.push((head.generation, head.storage_set_id));
    realized_trade(&p, &m, 5).await;
    let head = vault_head(&p.a, &set, &m.vault_id).await;
    seen.push((head.generation, head.storage_set_id));
    realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    let head = vault_head(&p.a, &set, &m.vault_id).await;
    assert_eq!(
        head.status,
        dsm::sofi::wire::VAULT_STATUS_RETIRED,
        "the close retired the vault"
    );
    seen.push((head.generation, head.storage_set_id));
    assert_eq!(
        seen,
        vec![(1, set.id()), (2, set.id()), (3, set.id())],
        "every generation names the set of the vault's creation"
    );
}

/// What `vault_id` holds of `token`, as its owner's `sofi.vaults` lists it.
async fn vault_reserve(owner: &TestDevice, vault_id: &[u8; 32], token: &[u8; 32]) -> u64 {
    let vaults = match payload(
        &invoke(owner, "sofi.vaults", args(&generated::SofiVaultsRequest {})).await,
    ) {
        Payload::SofiVaultsResponse(r) => r.vaults,
        other => panic!("sofi.vaults answered {other:?}"),
    };
    let vault = vaults
        .iter()
        .find(|v| v.vault_id == vault_id)
        .expect("the owner lists the vault");
    if vault.token_a_policy_commit == token {
        vault.reserve_a
    } else {
        assert_eq!(
            vault.token_b_policy_commit, token,
            "the vault holds the token"
        );
        vault.reserve_b
    }
}

/// MR-SOFI-0307, SoFi §35 and DSM conservation: across trades and a close no
/// unit is created or destroyed anywhere. With the market open, ERA and TKN
/// are each counted over every holder, A, B and the vault's reserves, and
/// both sums are the same after B's two trades and after A closes the vault.
/// TKN's is its genesis supply.
///
/// MUTATION CONTROL: a swap that keeps one unit more in the vault than it was
/// paid (`dsm::sofi::validation::swap_vault_post`) passes every
/// per-operation check, which prices with that same function, and turns this
/// test red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn no_unit_is_created_or_destroyed_across_trades_and_a_close() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    set_up(&p.a, &m.vault_id).await;
    let total = |token: [u8; 32]| {
        let p = &p;
        let vault_id = m.vault_id;
        async move {
            balance(&p.a, &token)
                + balance(&p.b, &token)
                + vault_reserve(&p.a, &vault_id, &token).await
        }
    };
    let opened = (total(m.era).await, total(m.tkn).await);
    assert_eq!(opened.1, 10_000, "TKN's genesis supply, all of it held");

    let mut seen = Vec::new();
    realized_trade(&p, &m, 10).await;
    seen.push((total(m.era).await, total(m.tkn).await));
    realized_trade(&p, &m, 5).await;
    seen.push((total(m.era).await, total(m.tkn).await));
    realized_through(
        &p.a,
        "sofi.close",
        args(&generated::SofiCloseRequest {
            vault_id: m.vault_id.to_vec(),
        }),
    )
    .await;
    assert_eq!(vault_reserve(&p.a, &m.vault_id, &m.era).await, 0);
    seen.push((total(m.era).await, total(m.tkn).await));
    assert_eq!(
        seen,
        vec![opened; 3],
        "ERA and TKN, summed over every holder, after each trade and the close"
    );
}

/// MR-DSM-0194, SoFi §28: a vault pairs any two transferable tokens; no
/// token's policy names the pairs it may trade in. B creates TKB and pays A
/// in it; A pairs its own TKN with B's TKB, a pair neither policy mentions,
/// and B trades TKB for TKN through the vault and receives what it priced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_vault_pairs_two_device_tokens_of_two_creators() {
    let p = Pair::boot(500, 200).await;
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let tkb = create_token(&p.b, "TKB", 5_000).await;
    adopt(&p.a, &tkb).await;
    let sent = p.b.send_token(&p.a, "TKB", 2_000).await;
    assert!(sent.success, "B pays A in TKB: {:?}", sent.error_message);
    p.a.sync().await;
    assert_eq!(balance(&p.a, &tkb), 2_000);

    let vault_id = create_vault(&p.a, (tkn, 1_000), (tkb, 1_000)).await;
    adopt(&p.b, &tkn).await;
    set_up(&p.b, &vault_id).await;
    let m = Market {
        vault_id,
        era: tkb,
        tkn,
    };
    let out = dsm::dlv::route_commit::constant_product_output(10, 1_000, 1_000, 30)
        .expect("the vault prices the trade");
    realized_trade(&p, &m, 10).await;
    assert_eq!(balance(&p.b, &tkn), out, "B holds what the vault priced");
    assert_eq!(balance(&p.b, &tkb), 5_000 - 2_000 - 10);
}

/// Two-hop trades in a row over one pair of vaults leave both vaults tradable
/// (found on the rig, 2026-11-22). A opens a vault of ERA against MID and one
/// of MID against FAR. B trades as the rig's wallet did: one hop into MID,
/// then two hops through MID into FAR, five times over. A two-hop trade's leg
/// in one vault is established through the other vault's chain, and that
/// chain reaches only as far as this one stood when it was asked for: it is
/// asked for again once this one has moved on. B's next trade is drafted and
/// realizes, and so is one of A's own, against the head B's trades left.
///
/// MUTATION CONTROL: with a sibling's chain kept as first handed over
/// (`establish_siblings` passing over a vault it already holds a chain of),
/// the third round's two-hop trade is the last any verifier establishes: B's
/// trade after it is refused, `CoreDoesNotFold`, as the rig's wallet's was
/// (run 2026-11-22).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn two_hop_trades_in_a_row_over_one_pair_of_vaults_leave_both_tradable() {
    let p = Pair::boot(500, 200).await;
    let era = era();
    let mid = create_token(&p.a, "MID", 1_000_000).await;
    let far = create_token(&p.a, "FAR", 1_000_000).await;
    let first = create_vault(&p.a, (era, 2_000), (mid, 200_000)).await;
    let second = create_vault(&p.a, (mid, 100_000), (far, 5_000)).await;
    adopt(&p.b, &mid).await;
    adopt(&p.b, &far).await;
    let one_hop = |d: &TestDevice| {
        args(&generated::SofiTradeRequest {
            vault_id: first.to_vec(),
            token_in_policy_commit: era.to_vec(),
            amount_in_entered: entered(d, &era, 100),
            min_amount_out_entered: entered(d, &mid, 1),
            token_out_policy_commit: mid.to_vec(),
        })
    };
    let two_hops = |d: &TestDevice| {
        args(&generated::SofiRouteRequest {
            vault_ids: vec![first.to_vec(), second.to_vec()],
            token_in_policy_commit: era.to_vec(),
            amount_in_entered: entered(d, &era, 100),
            min_amount_out_entered: entered(d, &far, 1),
            token_out_policy_commit: far.to_vec(),
        })
    };
    for _round in 1..=5u32 {
        realized_through(&p.b, "sofi.trade", one_hop(&p.b)).await;
        realized_through(&p.b, "sofi.route", two_hops(&p.b)).await;
    }
    let held_far = balance(&p.b, &far);
    assert!(held_far > 0, "B holds what its five two-hop trades gave it");

    // B again, one hop, on the head its two-hop trades left.
    realized_through(&p.b, "sofi.trade", one_hop(&p.b)).await;
    // And another trader against the same head: the vaults' owner.
    realized_through(&p.a, "sofi.trade", one_hop(&p.a)).await;
}

/// A two-hop trade is judged through its other vault's chain at the parent
/// its leg there names, after that vault has moved on past it (rig,
/// 2026-11-24). B trades two hops through FIRST into SECOND: the first trade
/// either vault takes, so the leg in FIRST names FIRST's genesis root. FIRST
/// alone then moves on, by B's trades and by A's, each proven by a record of
/// its own, so FIRST's newest record starts well above its genesis. B's
/// record of SECOND never lands. A then trades on SECOND: its verifier
/// judges B's trade in full to establish SECOND's first generation, through
/// FIRST's chain up to FIRST's genesis, drafts against B's post state, and
/// realizes.
///
/// MUTATION CONTROL: with `proven_chain` asking for the newest record where
/// the chain is asked for until the genesis root, or `establish_siblings`
/// asking for FIRST's chain to its head (`chain_to_depth(.., None)`), FIRST's
/// chain never names its genesis: B's first leg is Unavailable, SECOND stays
/// at its genesis, and a trade drafted on it takes the next key there and is
/// held (`AttemptLiveness`), as the green board's wallet was on the rig
/// (position 209, 2026-11-24).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_two_hop_trade_is_judged_after_its_other_vault_moved_on() {
    let p = Pair::boot(500, 200).await;
    let era = era();
    let mid = create_token(&p.a, "MID", 1_000_000).await;
    let far = create_token(&p.a, "FAR", 1_000_000).await;
    let first = create_vault(&p.a, (era, 2_000), (mid, 200_000)).await;
    let second = create_vault(&p.a, (mid, 100_000), (far, 5_000)).await;
    adopt(&p.b, &mid).await;
    adopt(&p.b, &far).await;
    let on_first = |d: &TestDevice| {
        args(&generated::SofiTradeRequest {
            vault_id: first.to_vec(),
            token_in_policy_commit: era.to_vec(),
            amount_in_entered: entered(d, &era, 100),
            min_amount_out_entered: entered(d, &mid, 1),
            token_out_policy_commit: mid.to_vec(),
        })
    };
    realized_through(
        &p.b,
        "sofi.route",
        args(&generated::SofiRouteRequest {
            vault_ids: vec![first.to_vec(), second.to_vec()],
            token_in_policy_commit: era.to_vec(),
            amount_in_entered: entered(&p.b, &era, 100),
            min_amount_out_entered: entered(&p.b, &far, 1),
            token_out_policy_commit: far.to_vec(),
        }),
    )
    .await;
    for _ in 0..3 {
        realized_through(&p.b, "sofi.trade", on_first(&p.b)).await;
        realized_through(&p.a, "sofi.trade", on_first(&p.a)).await;
    }
    // FIRST's newest record is published, so a reader's chain of FIRST
    // starts at it, above FIRST's genesis.

    // This process forgets everything it read. A reader then establishes
    // SECOND's first generation afresh, from the record B's trade carries.
    crate::sdk::final_reads::forget_everything();
    realized_through(
        &p.a,
        "sofi.trade",
        args(&generated::SofiTradeRequest {
            vault_id: second.to_vec(),
            token_in_policy_commit: mid.to_vec(),
            amount_in_entered: entered(&p.a, &mid, 100),
            min_amount_out_entered: entered(&p.a, &far, 1),
            token_out_policy_commit: far.to_vec(),
        }),
    )
    .await;
}

/// What one online payment asks of each storage node, by kind: `METHOD /path`
/// with the path's variable tail left out. The sender's send and the
/// receiver's sync that takes the payment up, nothing else.
async fn asked_by_one_payment(
    p: &Pair,
    from: &TestDevice,
    to: &TestDevice,
) -> Vec<BTreeMap<String, usize>> {
    for node in &p.nodes.nodes {
        node.forget_requests();
    }
    let sent = from.send(to, 1).await;
    assert!(
        sent.success,
        "{} pays {}: {:?}",
        from.slot, to.slot, sent.error_message
    );
    let by_sender: Vec<usize> = p
        .nodes
        .nodes
        .iter()
        .map(|node| node.requests().len())
        .collect();
    to.sync().await;
    from.sync().await;
    println!("SCALE one payment: the sender asked each node {by_sender:?}");
    let kinds: Vec<BTreeMap<String, usize>> = p
        .nodes
        .nodes
        .iter()
        .map(|node| {
            let mut kinds = BTreeMap::new();
            for asked in node.requests() {
                let kind = asked
                    .split('/')
                    .take(5)
                    .map(|part| if part.len() > 24 { "<id>" } else { part })
                    .collect::<Vec<_>>()
                    .join("/");
                *kinds.entry(kind).or_insert(0) += 1;
            }
            kinds
        })
        .collect();
    println!(
        "SCALE one payment, by kind at the first node: {:?}",
        kinds.first()
    );
    kinds
}

/// An online payment asks the storage nodes the same whatever else the
/// network has carried (owner, 2026-11-22: show how it scales). A pays B once
/// and the requests each of the five nodes is asked are counted. Then the
/// network carries more: C and D join, each funded, and pay each other twenty
/// times, and A pays B ten times more. A's next payment to B stores exactly
/// what the earlier one stored at each node, and asks the five nodes no more
/// than 2% more reads: the work of a payment is its own relationship's, never
/// the network's history or the other wallets on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_online_payment_asks_the_nodes_the_same_whatever_else_the_network_carries() {
    let p = Pair::boot(500, 200).await;
    // The first payment of a relationship opens it; the one after is the measure.
    asked_by_one_payment(&p, &p.a, &p.b).await;
    let before = asked_by_one_payment(&p, &p.a, &p.b).await;

    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    let mut d = TestDevice::create("D", 0x0D);
    d.boot(&p.fleet).await;
    c.fund_admitted(100).await;
    d.fund_admitted(100).await;
    c.add_and_establish(&d).await;
    d.add_and_establish(&c).await;
    for n in 0..20 {
        let (x, y) = if n % 2 == 0 { (&c, &d) } else { (&d, &c) };
        let sent = x.send(y, 1).await;
        assert!(sent.success, "{:?}", sent.error_message);
        y.sync().await;
        x.sync().await;
    }
    for _ in 0..10 {
        let sent = p.a.send(&p.b, 1).await;
        assert!(sent.success, "{:?}", sent.error_message);
        p.b.sync().await;
        p.a.sync().await;
    }
    let after = asked_by_one_payment(&p, &p.a, &p.b).await;

    let total = |asked: &[BTreeMap<String, usize>]| -> usize {
        asked.iter().map(|node| node.values().sum::<usize>()).sum()
    };
    for (i, (was, now)) in before.iter().zip(&after).enumerate() {
        println!(
            "SCALE node {i}: {} requests before, {} after: {now:?}",
            was.values().sum::<usize>(),
            now.values().sum::<usize>()
        );
    }
    // Every write the same, at every node: a payment stores what it stored.
    for (i, (was, now)) in before.iter().zip(&after).enumerate() {
        let writes = |asked: &BTreeMap<String, usize>| -> Vec<(String, usize)> {
            asked
                .iter()
                .filter(|(kind, _)| kind.starts_with("POST"))
                .map(|(kind, n)| (kind.clone(), *n))
                .collect()
        };
        assert_eq!(
            writes(now),
            writes(was),
            "node {i} stored more for one payment"
        );
    }
    // The reads within 2%: a node is asked whether it holds a copy (HEAD)
    // according to which copies it already has, not to the network's size.
    let (was, now) = (total(&before), total(&after));
    assert!(
        now * 100 <= was * 102,
        "one payment asked the five nodes {now} times after the network grew, {was} before"
    );
}

/// Whether B's software puts each vault's pointer to its newest state, as
/// the trader that settled does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BsPointer {
    Put,
    Withheld,
}

/// What B signs of its one trade: the fulfillment its position takes, `F0`
/// beside it, or both with the trade then stated Realized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BSigns {
    OneFulfillment,
    TwoFulfillments,
    TwoFulfillmentsAndStatesItRealized,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn two_fulfillments_of_one_settlement_with_the_pointer_put() {
    one_settlement(BSigns::TwoFulfillments, BsPointer::Put).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn two_fulfillments_of_one_settlement_with_the_pointer_withheld() {
    one_settlement(BSigns::TwoFulfillments, BsPointer::Withheld).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn one_fulfillment_with_the_pointer_withheld() {
    one_settlement(BSigns::OneFulfillment, BsPointer::Withheld).await;
}

/// SoFi Amendment S51 at the receiver: B's position is Void, and B's software
/// states the trade Realized all the same. Its records include what each
/// vault's cell finally took, and at the second vault that is the other
/// fulfillment of the same settlement. C, new to B, refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_from_a_settlement_its_other_fulfillment_landed_is_never_accepted() {
    let answered = one_settlement(
        BSigns::TwoFulfillmentsAndStatesItRealized,
        BsPointer::Withheld,
    )
    .await
    .expect("C answers");
    super::counterfeit_acceptance_tests::refused_as_a_trade_that_never_landed(answered);
}

/// One trader, one two-vault trade, two fulfillments of it. B signs `P` over
/// both vaults of a pair, then `F0` at the keys (0, 0) and `F1` at (1, 0). B
/// writes `F0`'s exercise at both first keys itself and hands `F1` to the
/// wallet's own stages, which register it, write its exercise and resolve it.
/// A, an honest trader, then trades in the vault `F1` names at its first key,
/// and C, a device new to B, is paid from what `F1` gave B. No unit of either
/// token is made or lost by any of it, and one trade alone is Realized over
/// that vault's state (SoFi Amendment S51).
///
/// What C answers to a payment from the trade stated Realized, when `signs`
/// has B state it; `None` otherwise.
///
/// MUTATION CONTROL (run 2026-12-29): comparing a key's holder by the
/// settlement `E` turns the tests with two fulfillments red.
async fn one_settlement(signs: BSigns, pointer: BsPointer) -> Option<Result<(), String>> {
    let p = Pair::boot(500, 200).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    c.add_and_establish(&p.b).await;
    p.b.add_and_establish(&c).await;
    c.add_and_establish(&p.a).await;
    p.a.add_and_establish(&c).await;
    let era = era();
    let tkn = create_token(&p.a, "TKN", 10_000).await;
    let one = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    let two = create_vault(&p.a, (era, 100), (tkn, 1_000)).await;
    adopt(&p.b, &tkn).await;
    adopt(&c, &tkn).await;
    for vault in [one, two] {
        set_up(&p.a, &vault).await;
        set_up(&p.b, &vault).await;
    }
    crate::test_support::two_device::carries_settled().await;
    let count = || {
        let (p, c) = (&p, &c);
        async move {
            let mut sums = Vec::new();
            for token in [tkn, era] {
                let held = [
                    balance(&p.a, &token),
                    balance(&p.b, &token),
                    balance(c, &token),
                ];
                let vaults = [
                    vault_reserve(&p.a, &one, &token).await,
                    vault_reserve(&p.a, &two, &token).await,
                ];
                sums.push(held.iter().chain(&vaults).sum::<u64>());
            }
            sums
        }
    };
    let opened = count().await;

    // B's one draft, by the wallet's own producer.
    let set = canonical_set(NETWORK).expect("the pinned set");
    p.b.enter();
    let core = p.b.router().core_sdk.clone();
    let accepted = dsm::sofi::resolve::AcceptedGeneses::default();
    let kept = crate::sdk::sofi_reads::KeptReadings::default();
    let standing = crate::sdk::sofi_flow::standing(&core).expect("B's standing");
    let verifying = standing
        .context_kept(&set, &accepted, &kept)
        .expect("a verifier");
    let verifier = verifying.verifier();
    let intent = crate::sdk::sofi_flow::TradeIntent {
        vault_ids: vec![one, two],
        token_in_policy_commit: era,
        token_out_policy_commit: tkn,
        amount_in: 60,
        min_amount_out: 1,
    };
    let draft = crate::sdk::sofi_flow::draft_trade(&core, &set, &intent, &standing, &verifier)
        .await
        .expect("a draft");
    let evidence = match verifier
        .acquire_evidence(draft.precommit(), draft.preimage(), &draft.carried())
        .expect("the evidence reads")
    {
        dsm::sofi::resolve::Acquired::Complete(evidence) => evidence,
        dsm::sofi::resolve::Acquired::Exhausted(missing) => panic!("in hand: {missing:?}"),
    };
    let checked = crate::sdk::sofi_sdk::check_draft(draft, &evidence).expect("a valid draft");
    let (_, secret_key) = crate::sdk::signing_authority::current_keypair().expect("B's key");
    let att_a = crate::sdk::signing_authority::current_att_a().expect("B's AttA");
    let precommit = checked.precommit().clone();
    let preimage = checked.preimage().clone();
    let (moved, reopened) = (precommit.legs()[0].vault_id, precommit.legs()[1].vault_id);
    let q = precommit.position() + 1;

    // Its two fulfillments, each signed by B.
    let signed = |attempts: [u64; 2]| {
        let produced = crate::sdk::sofi_sdk::build_fulfillment(
            &checked,
            &[(moved, attempts[0]), (reopened, attempts[1])],
            att_a,
        )
        .expect("the producer builds F");
        let signature = dsm::crypto::sphincs::sphincs_sign(&secret_key, produced.signs.bytes())
            .expect("B signs F");
        let body = produced
            .publish
            .iter()
            .find_map(|item| match item {
                crate::sdk::sofi_sdk::ToPublish::Fulfillment(body) => Some(body.clone()),
                _ => None,
            })
            .expect("the producer's F");
        (produced, body, signature)
    };
    let (_, f0, f0_signature) = signed([0, 0]);
    let (produced, f1, f1_signature) = signed(match signs {
        BSigns::OneFulfillment => [0, 0],
        BSigns::TwoFulfillments | BSigns::TwoFulfillmentsAndStatesItRealized => [1, 0],
    });
    crate::sdk::sofi_publish::publish_produced(&set, &produced, &f1_signature)
        .await
        .expect("published");
    let own = crate::sdk::sofi_advance::own_closure_objects(&set, &precommit, &preimage)
        .await
        .expect("B's own closure objects");

    // F0's exercise, with its own proof, written at both first keys.
    if signs != BSigns::OneFulfillment {
        let first = crate::sdk::sofi_register::InstallRequest {
            precommit: &precommit,
            preimage: &preimage,
            fulfillment: &f0,
            fulfillment_signature: &f0_signature,
            own_objects: &own,
        };
        let evidence = match verifier
            .acquire_conformance_evidence(&first.objects())
            .expect("acquire")
        {
            dsm::sofi::resolve::Acquired::Complete(evidence) => evidence,
            dsm::sofi::resolve::Acquired::Exhausted(missing) => panic!("in hand: {missing:?}"),
        };
        let records = tokio::task::block_in_place(|| {
            crate::sdk::sofi_advance::leg_records(&verifier, &first.objects())
        })
        .expect("F0's proof");
        let exercise =
            dsm::sofi::exercise::exercise_from_objects(&first.objects(), &evidence, records)
                .expect("F0's exercise");
        let recognized = recognize_exercise(&exercise.encode()).expect("Core recognizes it");
        let written = write_exercise(&set, &exercise, &recognized)
            .await
            .expect("the nodes answer");
        assert_eq!(
            written.iter().map(|w| w.attempt).collect::<Vec<_>>(),
            vec![0, 0],
            "F0 is written at both first keys"
        );
    }

    // The leaders of the two vaults' header cells, where a pointer goes.
    let members = crate::sdk::storage_set::as_ccb_members(&set).expect("members");
    let mut headers = Vec::new();
    for leg in precommit.legs() {
        let start = genesis_root_of(&verifier, &leg.vault_id);
        let cell = dsm::sofi::exercise::HeaderCell::new(&leg.vault_id, &start, &members, &set.id())
            .expect("the header cell");
        let leader = member_name(cell.routed().route().leader());
        headers.push((leader, *cell.routed().key(), leg.vault_id));
    }
    if pointer == BsPointer::Withheld {
        for (leader, key, _) in &headers {
            p.nodes.refuse_cell_writes(leader, &[*key]).await;
        }
    }

    // What B's software keeps to state the trade its own way.
    p.b.enter();
    let held_before = balance(&p.b, &tkn);
    let admitted = crate::sdk::economic_admission_flow::validated_root_or_activate(&core)
        .expect("B's admitted root");
    let (tree, pre_state) =
        crate::sdk::economic_admission_flow::producer_tree_and_pre_state(&admitted)
            .expect("B's tree");
    let posts = dsm::sofi::validation::trader_post_states(&precommit, &preimage, &evidence)
        .expect("the trade's result");

    // F1, by the wallet's own stages: the transition, then `sofi.resolve`.
    crate::sdk::sofi_advance::fulfill(
        &core,
        &set,
        &crate::sdk::sofi_advance::FulfillRequest {
            precommit: &precommit,
            preimage: &preimage,
            fulfillment: &f1,
            fulfillment_signature: &f1_signature,
            own_objects: &own,
        },
    )
    .await
    .expect("B's transition");
    let pending = match signs {
        BSigns::TwoFulfillmentsAndStatesItRealized => Some(pending_trade(&p.b, &set).await),
        BSigns::OneFulfillment | BSigns::TwoFulfillments => None,
    };
    p.b.enter();
    let answer = invoke(
        &p.b,
        "sofi.resolve",
        args(&generated::SofiResolveRequest {}),
    )
    .await;
    let (position, b_state) = position_of(&answer, "sofi.resolve");
    assert_eq!(position, q);
    crate::test_support::two_device::carries_settled().await;
    // B's software never puts the pointers: it owes none, and the nodes take
    // every write again.
    let mut withheld = Vec::new();
    if pointer == BsPointer::Withheld {
        p.b.enter();
        withheld =
            crate::storage::client_db::sofi_vault_head::owed_headers().expect("B's own store");
        for (leader, _, vault) in &headers {
            crate::storage::client_db::sofi_vault_head::header_paid(vault, 1)
                .expect("B's own store");
            p.nodes.accept_cell_writes(leader).await;
        }
        assert_eq!(
            crate::storage::client_db::sofi_vault_head::owed_headers().expect("B's own store"),
            Vec::new()
        );
    }
    // A and C read the nodes, never what this process read for B.
    crate::sdk::storage_node_sdk::forget_served();

    // A trades in the reopened vault through the wallet's own route.
    let request = generated::SofiTradeRequest {
        vault_id: reopened.to_vec(),
        token_in_policy_commit: era.to_vec(),
        amount_in_entered: entered(&p.a, &era, 30),
        min_amount_out_entered: entered(&p.a, &tkn, 1),
        token_out_policy_commit: tkn.to_vec(),
    };
    let traded = invoke(&p.a, "sofi.trade", args(&request)).await;
    let (_, a_state) = position_of(&traded, "sofi.trade");
    crate::test_support::two_device::carries_settled().await;

    if let Some(pending) = pending {
        // B's records include what each vault's cell finally took.
        p.b.enter();
        let files =
            crate::sdk::econ_proof::store::Files::of_this_device().expect("B's prover store");
        let siblings = crate::sdk::econ_proof::history::from_bytes(
            &crate::sdk::econ_proof::store::at(&files, |s| s.history_for(q))
                .expect("read")
                .expect("the history witness"),
        )
        .expect("siblings");
        let taken = precommit
            .legs()
            .iter()
            .zip([1, 0])
            .map(|(leg, attempt)| {
                let cell = crate::sdk::sofi_exercise::attempt_cell(
                    &set,
                    &leg.vault_id,
                    &leg.parent_root,
                    attempt,
                )
                .expect("the leg's cell");
                crate::storage::client_db::completion_proofs::slots_at(cell.routed())
                    .expect("read")
                    .expect("B's own wallet keeps what holds the cell")
            })
            .collect();
        crate::sdk::storage_node_sdk::forget_served();
        return Some(
            super::counterfeit_acceptance_tests::paid_from_a_trade_stated_realized(
                &p.b,
                &c,
                tkn,
                super::counterfeit_acceptance_tests::StatedRealized {
                    q,
                    exercise: recognize_exercise(&pending.exercise.encode())
                        .expect("Core recognizes B's own exercise"),
                    claim: pending.claim,
                    posts,
                    tree,
                    pre_state,
                    siblings,
                    held_before,
                    finalizations: vec![taken],
                },
            )
            .await,
        );
    }

    // B pays C, new to B, everything the trade gave it.
    crate::sdk::storage_node_sdk::forget_served();
    let gained = balance(&p.b, &tkn);
    if gained > 0 {
        let sent = p.b.send_token(&c, "TKN", gained).await;
        assert!(sent.success, "B pays C: {:?}", sent.error_message);
    }
    c.enter();
    c.sync().await;
    assert_eq!(balance(&c, &tkn), gained, "C holds what B paid it");
    // A pays C, new to A too, from what its own trade gave it.
    crate::sdk::storage_node_sdk::forget_served();
    let sent = p.a.send_token(&c, "TKN", 7).await;
    assert!(sent.success, "A pays C: {:?}", sent.error_message);
    c.enter();
    c.sync().await;
    assert_eq!(balance(&c, &tkn), gained + 7, "C holds what A paid it too");

    // The pointers B withheld are put now, so each vault is counted at the
    // newest state a trade made of it. Any party may put them.
    p.a.enter();
    for (_, _, operation) in withheld {
        let recognized = recognize_exercise(&operation).expect("B's exercise");
        let unanswered = crate::sdk::sofi_exercise::write_headers(&set, &recognized, &operation)
            .await
            .expect("the writes run to their end");
        assert_eq!(
            unanswered,
            Vec::<[u8; 32]>::new(),
            "every pointer is put or moot"
        );
    }
    crate::sdk::storage_node_sdk::forget_served();
    let after = count().await;
    assert_eq!(after, opened, "units were made or lost");
    // One of the two trades holds the reopened vault's state, never both.
    let (void, realized) = (
        generated::SofiPositionState::Void as i32,
        generated::SofiPositionState::Realized as i32,
    );
    assert_eq!(
        (b_state, a_state),
        match signs {
            BSigns::OneFulfillment => (realized, void),
            BSigns::TwoFulfillments | BSigns::TwoFulfillmentsAndStatesItRealized =>
                (void, realized),
        }
    );
    None
}
