// SPDX-License-Identifier: MIT OR Apache-2.0

//! A token a person asks to add on an application's page (DSM Amendment A44),
//! on storage nodes.
//!
//! R is an application's account (an index's page) and A is the person's
//! wallet, connected to R. B issued the token: neither R nor A did. No grant
//! adds a token: the request waits on A with the token's whole address, and
//! only the person's approval runs A's own `tokens.addByAnchor`. Declined, A
//! adopts nothing. Every step is a production route on the device that takes
//! it; the test's relay carries only signed bytes between them.

use dsm::types::proto as generated;
use generated::connect_app_request_intent_v1::Kind;
use generated::connect_reply_v1::Reply;
use serial_test::serial;

use super::connect_e2e_tests::{args_raw, outcome, query, reply, request, status, ForwardRelay};
use super::connect_escrow_e2e_tests::{connect, game, offer, sync};
use super::node_e2e_tests::{args, create_token, invoke};
use crate::storage::client_db::token_registry::get_token_by_policy_commit;
use crate::test_support::two_device::{Pair, TestDevice};
use crate::util::text_id::encode_base32_crockford;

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

/// Whether A's registry holds `token`.
fn adopted_by(a: &TestDevice, token: &[u8; 32]) -> bool {
    a.enter();
    get_token_by_policy_commit(token)
        .expect("the registry")
        .is_some()
}

/// A token another device issued, which R asks A to add: it waits on A with
/// its whole address; declined, A adopts nothing; approved, A's own
/// `tokens.addByAnchor` adds it, and R reads the wallet's word that it did.
/// MUTATION CONTROL: deciding `TokenAdd` as in scope runs it without the
/// person, so nothing waits and `asked_and_waiting` turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_token_is_added_only_on_the_persons_approval_whoever_issued_it() {
    let p = Pair::boot(100, 100).await;
    let theirs = create_token(&p.b, "THIRD", 5).await;
    let r = game(&p).await;
    let relay = ForwardRelay::start().await;
    let code = offer(&r, &relay).await;
    let sid = connect(&r, &p.a, &relay, &code).await;
    let add = Kind::TokenAdd(generated::ConnectTokenAddV1 {
        anchor: theirs.to_vec(),
    });
    assert!(!adopted_by(&p.a, &theirs));

    // Declined: A adopts nothing.
    let (no, held) = asked_and_waiting(&r, &p.a, &relay, &sid, add.clone()).await;
    assert_eq!(
        held.summary,
        format!(
            "Add token {} to your wallet, so it can hold and receive it",
            encode_base32_crockford(&theirs)
        )
    );
    assert!(
        held.reason.contains("only you choose which tokens"),
        "{}",
        held.reason
    );
    let declined = respond(&p.a, &sid, no, generated::ConnectDecision::Decline).await;
    assert_eq!(declined.outcome, generated::ConnectOutcome::Declined as i32);
    assert!(!adopted_by(&p.a, &theirs), "a declined token was adopted");

    // Approved: A's own route adds it.
    let (yes, _) = asked_and_waiting(&r, &p.a, &relay, &sid, add).await;
    let approved = respond(&p.a, &sid, yes, generated::ConnectDecision::Approve).await;
    assert_eq!(
        approved.outcome,
        generated::ConnectOutcome::CarriedOut as i32,
        "{}",
        approved.line
    );
    assert!(adopted_by(&p.a, &theirs), "the approved token is not held");

    // R reads the wallet's word, and establishes nothing from it.
    let answers = std::mem::take(&mut relay.held().responses);
    for answer in answers {
        reply(&invoke(&r, "connect.app.respond", args_raw(answer)).await);
    }
    let s = status(&r, &sid, yes).await;
    assert_eq!(
        outcome(&s),
        generated::ConnectOutcome::CarriedOut,
        "{}",
        s.reason
    );
    assert_eq!(s.fact, generated::ConnectFact::None as i32);
}
