// SPDX-License-Identifier: MIT OR Apache-2.0

//! Escrow terms a person typed into an application's page (DSM Amendment
//! A42), on storage nodes.
//!
//! Three devices on the pinned set's nodes: R is an application's account (an
//! index's page), A is the person's wallet, connected to R under a grant that
//! holds an escrow scope, and B is A's contact, the other party. R carries the
//! terms the person typed and nothing more. No grant covers them: the request
//! waits on A, whose escrow screen opens with exactly what was typed, and only
//! the person's approval locks a stake, on the terms they approved, through
//! A's own `escrow.lock`. Every step is a production route on the device that
//! takes it; the test's relay carries only signed bytes between them.

use dsm::types::proto as generated;
use generated::connect_app_request_intent_v1::Kind;
use generated::connect_reply_v1::Reply;
use generated::envelope::Payload;
use serial_test::serial;

use super::connect_e2e_tests::{
    args_raw, carried_out, fact, outcome, query, reply, request, status, ForwardRelay,
};
use super::connect_escrow_e2e_tests::{connect, game, offer, sync};
use super::node_e2e_tests::{args, balance, era, invoke, payload};
use crate::economic_fixtures::whole_era;
use crate::test_support::two_device::{Pair, TestDevice};

/// One outcome as the person typed it: its label, who decides it, who it pays.
type Typed<'a> = (&'a [u8], Vec<[u8; 32]>, [u8; 32]);

/// The terms the person typed into R's page: `amount` ERA, as entered.
fn typed(
    external: &[u8],
    amount: &str,
    outcomes: Vec<Typed<'_>>,
) -> generated::ConnectEscrowTermsV1 {
    generated::ConnectEscrowTermsV1 {
        external: external.to_vec(),
        token_policy_commit: era().to_vec(),
        amount_entered: amount.into(),
        outcomes: outcomes
            .into_iter()
            .map(|(label, decided_by, pays)| generated::EscrowLockOutcomeV1 {
                outcome: label.to_vec(),
                decided_by: decided_by.iter().map(|d| d.to_vec()).collect(),
                pays: pays.to_vec(),
            })
            .collect(),
    }
}

/// The same terms as `escrow.lock` takes them: what the escrow screen opens with.
fn as_lock(t: &generated::ConnectEscrowTermsV1) -> generated::EscrowLockRequest {
    generated::EscrowLockRequest {
        external: t.external.clone(),
        token_policy_commit: t.token_policy_commit.clone(),
        amount_entered: t.amount_entered.clone(),
        outcomes: t.outcomes.clone(),
        counterpart_vault_id: Vec::new(),
    }
}

/// The one request waiting on `wallet`.
async fn waiting(wallet: &TestDevice) -> generated::ConnectPendingV1 {
    let Reply::Pending(list) = reply(&query(wallet, "connect.pending", Vec::new()).await) else {
        panic!("connect.pending answered another reply");
    };
    assert_eq!(list.pending.len(), 1, "{:?}", list.pending);
    list.pending.into_iter().next().expect("one waits")
}

/// The person's decision on request `seq`, with the terms they approved.
async fn respond(
    wallet: &TestDevice,
    sid: &[u8; 32],
    seq: u64,
    decision: generated::ConnectDecision,
    terms: Option<generated::EscrowLockRequest>,
) -> crate::bridge::AppResult {
    invoke(
        wallet,
        "connect.respond",
        args(&generated::ConnectRespondRequestV1 {
            session_id: sid.to_vec(),
            seq,
            decision: decision as i32,
            escrow_terms: terms,
        }),
    )
    .await
}

/// R takes every answer the relay kept.
async fn take_answers(r: &TestDevice, relay: &ForwardRelay) {
    let answers = std::mem::take(&mut relay.held().responses);
    for answer in answers {
        reply(&invoke(r, "connect.app.respond", args_raw(answer)).await);
    }
}

fn refusal(r: &crate::bridge::AppResult) -> String {
    assert!(!r.success, "the route was expected to refuse");
    r.error_message.clone().expect("a refusal says why")
}

/// R carries the terms; the grant's escrow scope does not cover them; A's
/// escrow screen opens with exactly what was typed; the person changes the
/// amount and who decides the refund, and those terms are what A locks. R's
/// answer names the vault and its verdict cell and establishes nothing. A
/// second request, declined, locks nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn escrow_terms_wait_on_the_device_and_lock_only_what_the_person_approved() {
    let p = Pair::boot(100, 100).await;
    let r = game(&p).await;
    let relay = ForwardRelay::start().await;
    let code = offer(&r, &relay).await;
    let sid = connect(&r, &p.a, &relay, &code).await;
    let (a, b) = (p.a.device_id, p.b.device_id);

    // Terms the wallet could never read are not signed for the relay.
    let unreadable = invoke(
        &r,
        "connect.app.request",
        args(&generated::ConnectAppRequestIntentV1 {
            session_id: sid.to_vec(),
            kind: Some(Kind::EscrowTerms(typed(b"order 1042", "5", Vec::new()))),
        }),
    )
    .await;
    let why = refusal(&unreadable);
    assert!(
        why.contains("escrow terms list 1 to 16 outcomes, not 0"),
        "{why}"
    );

    let sent = typed(
        b"order 1042: 3 crates",
        "5",
        vec![(b"delivered", vec![a], b), (b"refund", vec![b], a)],
    );
    let asked = request(&r, &relay, &sid, Kind::EscrowTerms(sent.clone())).await;
    // The escrow scope locks up to 30 ERA a time without asking; it covers no
    // escrow terms: they wait on the device.
    assert_eq!(sync(&p.a, &r, &relay).await, "");
    assert_eq!(balance(&p.a, &era()), whole_era(100));
    let early = status(&r, &sid, asked).await;
    assert_eq!(outcome(&early), generated::ConnectOutcome::AwaitingApproval);
    assert_eq!(
        fact(&early),
        generated::ConnectFact::None,
        "{}",
        early.fact_detail
    );
    assert!(early.escrow_terms.is_none());

    // The escrow screen opens with exactly what was typed.
    let held = waiting(&p.a).await;
    assert_eq!(held.seq, asked);
    assert_eq!(held.escrow_terms, Some(as_lock(&sent)));
    assert_eq!(
        held.summary,
        "Lock an escrow in ERA with 2 outcomes: check every term on your escrow screen"
    );
    assert!(
        held.reason.contains("only you can lock an escrow"),
        "{}",
        held.reason
    );

    // An approval without the terms the person approved locks nothing, and
    // terms come with nothing but such an approval.
    let bare = respond(&p.a, &sid, asked, generated::ConnectDecision::Approve, None).await;
    let why = refusal(&bare);
    assert!(
        why.contains("approved with the terms you approved on the escrow screen"),
        "{why}"
    );
    let declined_with = respond(
        &p.a,
        &sid,
        asked,
        generated::ConnectDecision::Decline,
        Some(as_lock(&sent)),
    )
    .await;
    let why = refusal(&declined_with);
    assert!(
        why.contains("escrow terms come only with the approval"),
        "{why}"
    );
    assert_eq!(
        waiting(&p.a).await.seq,
        asked,
        "it still waits for the person"
    );
    assert_eq!(balance(&p.a, &era()), whole_era(100));

    // The person locks 7 ERA, not 5, and has the refund decided by both.
    let mut mine = as_lock(&sent);
    mine.amount_entered = "7".into();
    mine.outcomes[1].decided_by = vec![a.to_vec(), b.to_vec()];
    let approved = respond(
        &p.a,
        &sid,
        asked,
        generated::ConnectDecision::Approve,
        Some(mine.clone()),
    )
    .await;
    let Reply::Decided(decided) = reply(&approved) else {
        panic!("connect.respond answered another reply");
    };
    assert_eq!(
        decided.outcome,
        generated::ConnectOutcome::CarriedOut as i32,
        "{}",
        decided.line
    );
    carried_out(&p.a, &sid, asked).await;
    // The vault's creation is read from the wallet's proof of it.
    crate::test_support::two_device::carries_settled().await;
    assert_eq!(balance(&p.a, &era()), whole_era(93));

    // R reads the wallet's word: the vault and its verdict cell, and no fact.
    take_answers(&r, &relay).await;
    let answered = status(&r, &sid, asked).await;
    assert_eq!(outcome(&answered), generated::ConnectOutcome::CarriedOut);
    assert_eq!(
        fact(&answered),
        generated::ConnectFact::None,
        "the terms are the person's: the application establishes nothing from them"
    );
    let said = answered
        .escrow_terms
        .expect("the vault and its verdict cell");

    // The vault A holds is the one it named, on the terms the person approved.
    let Payload::EscrowVaultsResponse(mine_now) = payload(
        &invoke(
            &p.a,
            "escrow.vaults",
            args(&generated::EscrowVaultsRequest {}),
        )
        .await,
    ) else {
        panic!("escrow.vaults answered another payload");
    };
    let vault = mine_now
        .vaults
        .iter()
        .find(|v| v.vault_id == said.vault_id)
        .expect("A holds the vault its answer named");
    assert_eq!(vault.verdict_cell, said.verdict_cell);
    assert_eq!(vault.external_commitment, said.external_commitment);
    assert_eq!(vault.amount, whole_era(7));
    let outcome_of = |label: &[u8]| {
        vault
            .outcomes
            .iter()
            .find(|o| o.outcome == label)
            .expect("the outcome is in the vault's terms")
    };
    let delivered = outcome_of(b"delivered");
    assert_eq!(delivered.recipient_device_id, b.to_vec());
    assert_eq!(delivered.signers.len(), 1);
    assert!(delivered.decided_by_this_device);
    let refund = outcome_of(b"refund");
    assert_eq!(refund.recipient_device_id, a.to_vec());
    assert_eq!(
        refund.signers.len(),
        2,
        "decided by both, as the person approved"
    );
    assert!(refund.decided_by_this_device);

    // Declined, the same terms lock nothing.
    let again = request(&r, &relay, &sid, Kind::EscrowTerms(sent)).await;
    assert_eq!(sync(&p.a, &r, &relay).await, "");
    assert_eq!(waiting(&p.a).await.seq, again);
    let Reply::Decided(no) =
        reply(&respond(&p.a, &sid, again, generated::ConnectDecision::Decline, None).await)
    else {
        panic!("connect.respond answered another reply");
    };
    assert_eq!(no.outcome, generated::ConnectOutcome::Declined as i32);
    take_answers(&r, &relay).await;
    let refused = status(&r, &sid, again).await;
    assert_eq!(outcome(&refused), generated::ConnectOutcome::Declined);
    assert!(refused.escrow_terms.is_none());
    assert_eq!(balance(&p.a, &era()), whole_era(93));
}
