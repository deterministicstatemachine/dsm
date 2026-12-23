// SPDX-License-Identifier: MIT OR Apache-2.0

//! Liquidity and escrow steps a person asks for on an application's page
//! (DSM Amendment A43), on storage nodes.
//!
//! R is an application's account (an index's page) and A is the person's
//! wallet, connected to R. R carries what the person entered and nothing
//! more. No grant covers any of these steps: each waits on A, shown whole,
//! and only the person's approval runs it, through A's own route. Declined,
//! nothing moves. Every step is a production route on the device that takes
//! it; the test's relay carries only signed bytes between them.

use dsm::types::proto as generated;
use generated::connect_app_request_intent_v1::Kind;
use generated::connect_reply_v1::Reply;
use generated::envelope::Payload;
use serial_test::serial;

use super::connect_e2e_tests::{args_raw, outcome, query, reply, request, status, ForwardRelay};
use super::connect_escrow_e2e_tests::{connect, game, offer, sync};
use super::node_e2e_tests::{args, balance, create_token, era, invoke, payload};
use crate::sdk::connect::wallet::short;
use crate::economic_fixtures::whole_era;
use crate::test_support::two_device::{Pair, TestDevice};

/// The one request waiting on `wallet`.
async fn waiting(wallet: &TestDevice) -> generated::ConnectPendingV1 {
    let Reply::Pending(list) = reply(&query(wallet, "connect.pending", Vec::new()).await) else {
        panic!("connect.pending answered another reply");
    };
    assert_eq!(list.pending.len(), 1, "{:?}", list.pending);
    list.pending.into_iter().next().expect("one waits")
}

/// The person's decision on request `seq`.
async fn respond(
    wallet: &TestDevice,
    sid: &[u8; 32],
    seq: u64,
    decision: generated::ConnectDecision,
) -> generated::ConnectDecidedV1 {
    let answered = invoke(
        wallet,
        "connect.respond",
        args(&generated::ConnectRespondRequestV1 {
            session_id: sid.to_vec(),
            seq,
            decision: decision as i32,
            escrow_terms: None,
        }),
    )
    .await;
    let Reply::Decided(decided) = reply(&answered) else {
        panic!("connect.respond answered another reply");
    };
    decided
}

/// R takes every answer the relay kept.
async fn take_answers(r: &TestDevice, relay: &ForwardRelay) {
    let answers = std::mem::take(&mut relay.held().responses);
    for answer in answers {
        reply(&invoke(r, "connect.app.respond", args_raw(answer)).await);
    }
}

/// R asks for `kind`; it reaches A and waits there, and R sees it waiting.
async fn asked_and_waiting(
    r: &TestDevice,
    a: &TestDevice,
    relay: &ForwardRelay,
    sid: &[u8; 32],
    kind: Kind,
) -> (u64, generated::ConnectPendingV1) {
    let seq = request(r, relay, sid, kind).await;
    assert_eq!(sync(a, r, relay).await, "");
    let early = status(r, sid, seq).await;
    assert_eq!(outcome(&early), generated::ConnectOutcome::AwaitingApproval);
    let held = waiting(a).await;
    assert_eq!(held.seq, seq);
    (seq, held)
}

/// What the wallet's signed answer to `seq` says it did, as R read it.
async fn answered(
    r: &TestDevice,
    relay: &ForwardRelay,
    sid: &[u8; 32],
    seq: u64,
) -> Option<generated::app_response_body_v1::Result> {
    take_answers(r, relay).await;
    let s = status(r, sid, seq).await;
    assert_eq!(
        outcome(&s),
        generated::ConnectOutcome::CarriedOut,
        "{}",
        s.reason
    );
    assert_eq!(
        s.fact,
        generated::ConnectFact::None as i32,
        "the step is the person's: the application establishes nothing from it"
    );
    use prost::Message;
    generated::AppResponseBodyV1::decode(s.answer_body.as_slice())
        .expect("the wallet's answer body")
        .result
}

async fn owned_vaults(d: &TestDevice) -> Vec<generated::SofiOwnedVaultV1> {
    match payload(&invoke(d, "sofi.vaults", args(&generated::SofiVaultsRequest {})).await) {
        Payload::SofiVaultsResponse(r) => r.vaults,
        other => panic!("sofi.vaults answered {other:?}"),
    }
}

/// A vault R asks to open waits on A, shown whole; declined, nothing moves;
/// approved, A's own `sofi.createVault` opens it with the reserves as entered.
/// A close R asks for waits the same way, and approved, the reserves come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_vault_is_opened_and_closed_only_on_the_persons_approval() {
    let p = Pair::boot(100, 100).await;
    let tkn = create_token(&p.a, "TKN", 1_000).await;
    let r = game(&p).await;
    let relay = ForwardRelay::start().await;
    let code = offer(&r, &relay).await;
    let sid = connect(&r, &p.a, &relay, &code).await;
    let era = era();
    let before = (balance(&p.a, &era), balance(&p.a, &tkn));

    // What a screen could not show the same way it is parsed is never signed.
    let odd = invoke(
        &r,
        "connect.app.request",
        args(&generated::ConnectAppRequestIntentV1 {
            session_id: sid.to_vec(),
            kind: Some(Kind::VaultOpen(generated::ConnectVaultOpenV1 {
                token_a_policy_commit: era.to_vec(),
                token_b_policy_commit: tkn.to_vec(),
                reserve_a_entered: "1e3".into(),
                reserve_b_entered: "100".into(),
                fee_bps: 30,
            })),
        }),
    )
    .await;
    assert!(!odd.success);
    let why = odd.error_message.expect("a refusal says why");
    assert!(why.contains("digits with at most one point"), "{why}");

    let open = generated::ConnectVaultOpenV1 {
        token_a_policy_commit: era.to_vec(),
        token_b_policy_commit: tkn.to_vec(),
        reserve_a_entered: "10".into(),
        reserve_b_entered: "100".into(),
        fee_bps: 30,
    };

    // Declined: nothing opens.
    let (no, held) = asked_and_waiting(&r, &p.a, &relay, &sid, Kind::VaultOpen(open.clone())).await;
    assert_eq!(
        held.summary,
        format!(
            "Open a liquidity vault of yours with 10 ERA {} and 100 TKN {}, at a fee of 0.30%",
            short(&era),
            short(&tkn)
        )
    );
    assert!(
        held.reason.contains("only you can open or close"),
        "{}",
        held.reason
    );
    let declined = respond(&p.a, &sid, no, generated::ConnectDecision::Decline).await;
    assert_eq!(declined.outcome, generated::ConnectOutcome::Declined as i32);
    assert_eq!((balance(&p.a, &era), balance(&p.a, &tkn)), before);
    assert!(owned_vaults(&p.a).await.is_empty());

    // Approved: A's own route opens it.
    let (yes, _) = asked_and_waiting(&r, &p.a, &relay, &sid, Kind::VaultOpen(open)).await;
    let approved = respond(&p.a, &sid, yes, generated::ConnectDecision::Approve).await;
    assert_eq!(
        approved.outcome,
        generated::ConnectOutcome::CarriedOut as i32,
        "{}",
        approved.line
    );
    assert_eq!(balance(&p.a, &era), before.0 - whole_era(10));
    let Some(generated::app_response_body_v1::Result::VaultOpen(opened)) =
        answered(&r, &relay, &sid, yes).await
    else {
        panic!("the wallet's answer names no vault it opened");
    };
    let vaults = owned_vaults(&p.a).await;
    assert_eq!(vaults.len(), 1);
    assert_eq!(
        vaults[0].vault_id, opened.vault_id,
        "the vault A's answer named"
    );

    // Close: waits, then the reserves come back.
    let vault_id: [u8; 32] = opened.vault_id.as_slice().try_into().expect("32 bytes");
    let (close, held) = asked_and_waiting(
        &r,
        &p.a,
        &relay,
        &sid,
        Kind::VaultClose(generated::ConnectVaultCloseV1 {
            vault_id: vault_id.to_vec(),
        }),
    )
    .await;
    assert_eq!(
        held.summary,
        format!(
            "Close your liquidity vault {}: everything in it comes back to you",
            short(&vault_id)
        )
    );
    let closed = respond(&p.a, &sid, close, generated::ConnectDecision::Approve).await;
    assert_eq!(
        closed.outcome,
        generated::ConnectOutcome::CarriedOut as i32,
        "{}",
        closed.line
    );
    assert_eq!((balance(&p.a, &era), balance(&p.a, &tkn)), before);
    let Some(generated::app_response_body_v1::Result::VaultClose(step)) =
        answered(&r, &relay, &sid, close).await
    else {
        panic!("the wallet's answer names no vault it closed");
    };
    assert_eq!(step.vault_id, vault_id.to_vec());
}

/// An escrow A decides alone and that pays A back: R asks A to decide it and
/// then to collect it; each waits on A, and approved, A's own `escrow.sign`,
/// `escrow.adjudicate` and `escrow.release` do it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_escrow_is_decided_and_collected_only_on_the_persons_approval() {
    let p = Pair::boot(100, 100).await;
    let r = game(&p).await;
    let relay = ForwardRelay::start().await;
    let code = offer(&r, &relay).await;
    let sid = connect(&r, &p.a, &relay, &code).await;
    let era = era();
    let (a, b) = (p.a.device_id, p.b.device_id);

    // A locks 5 ERA by hand: "refund" decided by A pays A, "delivered" decided
    // by A pays B.
    let lock = generated::EscrowLockRequest {
        external: b"order 7".to_vec(),
        token_policy_commit: era.to_vec(),
        amount_entered: "5".into(),
        outcomes: vec![
            generated::EscrowLockOutcomeV1 {
                outcome: b"refund".to_vec(),
                decided_by: vec![a.to_vec()],
                pays: a.to_vec(),
            },
            generated::EscrowLockOutcomeV1 {
                outcome: b"delivered".to_vec(),
                decided_by: vec![a.to_vec()],
                pays: b.to_vec(),
            },
        ],
        counterpart_vault_id: Vec::new(),
    };
    let created = match payload(&invoke(&p.a, "escrow.lock", args(&lock)).await) {
        Payload::EscrowCreatedResponse(c) => c,
        other => panic!("escrow.lock answered {other:?}"),
    };
    let vault_id: [u8; 32] = created.vault_id.as_slice().try_into().expect("32 bytes");
    assert_eq!(balance(&p.a, &era), whole_era(95));
    // The vault's creation is read from the wallet's proof of it.
    crate::test_support::two_device::carries_settled().await;

    // Decide: waits, then A signs and writes the verdict.
    let (decide, held) = asked_and_waiting(
        &r,
        &p.a,
        &relay,
        &sid,
        Kind::EscrowDecide(generated::ConnectEscrowDecideV1 {
            vault_id: vault_id.to_vec(),
            outcome: b"refund".to_vec(),
        }),
    )
    .await;
    assert_eq!(
        held.summary,
        format!("Decide escrow {} as \"refund\"", short(&vault_id))
    );
    assert!(
        held.reason.contains("only you can decide or collect"),
        "{}",
        held.reason
    );
    let decided = respond(&p.a, &sid, decide, generated::ConnectDecision::Approve).await;
    assert_eq!(
        decided.outcome,
        generated::ConnectOutcome::CarriedOut as i32,
        "{}",
        decided.line
    );
    let Some(generated::app_response_body_v1::Result::EscrowDecide(verdict)) =
        answered(&r, &relay, &sid, decide).await
    else {
        panic!("the wallet's answer says nothing of the verdict");
    };
    assert_eq!(verdict.verdict_cell, created.verdict_cell);
    assert_eq!(verdict.outcome, b"refund".to_vec(), "{verdict:?}");
    assert!(verdict.waiting.is_empty(), "{verdict:?}");

    // Collect: waits, then A's own release pays A back.
    let (collect, held) = asked_and_waiting(
        &r,
        &p.a,
        &relay,
        &sid,
        Kind::EscrowCollect(generated::ConnectEscrowCollectV1 {
            vault_id: vault_id.to_vec(),
        }),
    )
    .await;
    assert_eq!(
        held.summary,
        format!(
            "Collect escrow {}: what it pays you comes to you",
            short(&vault_id)
        )
    );
    let collected = respond(&p.a, &sid, collect, generated::ConnectDecision::Approve).await;
    assert_eq!(
        collected.outcome,
        generated::ConnectOutcome::CarriedOut as i32,
        "{}",
        collected.line
    );
    assert_eq!(balance(&p.a, &era), whole_era(100));
    let Some(generated::app_response_body_v1::Result::EscrowCollect(released)) =
        answered(&r, &relay, &sid, collect).await
    else {
        panic!("the wallet's answer names no vault it released");
    };
    assert_eq!(released.released[0].vault_id, vault_id.to_vec());
}
