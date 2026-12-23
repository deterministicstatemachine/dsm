// SPDX-License-Identifier: MIT OR Apache-2.0

//! A computed match staked and played through DSM Connect (SoFi Amendment
//! S22), on storage nodes.
//!
//! Three devices on the pinned set's nodes: R is a game's own account, A and
//! B are two players' wallets, each connected to R under a grant holding a
//! duel scope: ERA stakes up to a cap, in matches decided by the
//! `wildstate-duel` program. R asks each wallet for its session key, builds
//! the setup, and asks each to lock, to ready, to sign each of its moves, to
//! settle and to collect. Every one of those runs under the grant without the
//! player. R relays only what the wallets answered, and counts each lock, the
//! Start, the settlement and the collection only from the cells and vaults its
//! own account reads.

use dsm::sofi::computed;
use dsm::sofi::wire::{EntryKind, MatchSide, TranscriptEntry};
use dsm::types::proto as generated;
use generated::connect_app_request_intent_v1::Kind;
use generated::app_response_body_v1::Result as Answer;
use generated::connect_reply_v1::Reply;
use prost::Message;
use serial_test::serial;

use super::computed_escrow_e2e_tests::{frozen, issue_team, salt, setup_with_answers};
use super::connect_e2e_tests::{
    args_raw, carried_out, fact, reply, request, status, wallet_log, ForwardRelay, FREE_REQUESTS,
};
use super::node_e2e_tests::{args, balance, era, invoke};
use crate::economic_fixtures::whole_era;
use crate::test_support::two_device::{Pair, TestDevice};

type D32 = [u8; 32];

async fn game(p: &Pair) -> TestDevice {
    let mut r = TestDevice::create("R", 0x0C);
    r.boot(&p.fleet).await;
    r
}

/// R's offer: a duel scope staking up to 30 ERA a time and 60 ERA in all, in
/// matches the registered `wildstate-duel` decides, and holdings proofs of
/// the players' `creatures`.
async fn offer(r: &TestDevice, relay: &ForwardRelay, creatures: &[D32]) -> String {
    let made = invoke(
        r,
        "connect.app.offer",
        args(&generated::ConnectAppOfferRequestV1 {
            display_name: "Wildstate".into(),
            endpoint: relay.endpoint.clone(),
            cert_pin: relay.pin.to_vec(),
            scopes: vec![
                generated::ConnectScopeV1 {
                    kind: generated::ConnectScopeKind::Duel as i32,
                    policy_commits: Vec::new(),
                    caps: vec![generated::ConnectCapV1 {
                        policy_commit: era().to_vec(),
                        per_request: whole_era(30),
                        total: whole_era(60),
                    }],
                    programs: vec![wildstate_duel::program_hash().to_vec()],
                },
                generated::ConnectScopeV1 {
                    kind: generated::ConnectScopeKind::Holdings as i32,
                    policy_commits: creatures.iter().map(|c| c.to_vec()).collect(),
                    caps: Vec::new(),
                    programs: Vec::new(),
                },
            ],
            token_anchors: Vec::new(),
            free_requests: FREE_REQUESTS,
        }),
    )
    .await;
    let Reply::Offer(offer) = reply(&made) else {
        panic!("connect.app.offer answered another reply");
    };
    let digest: D32 = offer.offer_digest.as_slice().try_into().expect("a digest");
    relay.held().offer = Some((digest, offer.offer.clone()));
    offer.code
}

async fn connect(r: &TestDevice, wallet: &TestDevice, relay: &ForwardRelay, code: &str) -> D32 {
    let previewed = super::connect_e2e_tests::query(
        wallet,
        "connect.preview",
        args(&generated::ConnectPreviewRequestV1 { code: code.into() }),
    )
    .await;
    let Reply::Preview(preview) = reply(&previewed) else {
        panic!("connect.preview answered another reply");
    };
    assert_eq!(
        preview.scope_lines.len(),
        3,
        "the duel scope, the creatures' holdings and the requests that spend nothing"
    );
    assert_eq!(
        preview.scope_lines[2],
        format!(
            "Up to {FREE_REQUESTS} requests that spend nothing; after them, each waits for you"
        )
    );
    assert!(
        preview.scope_lines[0].starts_with(
            "Stake up to 30.00 ERA a time, 60.00 ERA in all, in battles decided by program \
             wildstate-duel v2 ("
        ),
        "{}",
        preview.scope_lines[0]
    );
    let approved = invoke(
        wallet,
        "connect.approve",
        args(&generated::ConnectApproveRequestV1 {
            offer_digest: preview.offer_digest.clone(),
            granted: Vec::new(),
        }),
    )
    .await;
    let Reply::Session(wallet_side) = reply(&approved) else {
        panic!("connect.approve answered another reply");
    };
    let accept = relay
        .held()
        .accepts
        .pop()
        .expect("the wallet posted its accept");
    let Reply::Session(_) = reply(&invoke(r, "connect.app.accept", args_raw(accept)).await) else {
        panic!("connect.app.accept answered another reply");
    };
    wallet_side
        .session_id
        .as_slice()
        .try_into()
        .expect("a session id")
}

/// R asks `wallet` for `kind`; the wallet syncs and carries it out under its
/// grant; R takes the answer. What R's account then establishes.
async fn ask(
    r: &TestDevice,
    wallet: &TestDevice,
    relay: &ForwardRelay,
    sid: &D32,
    kind: Kind,
) -> generated::ConnectAppStatusV1 {
    let seq = request(r, relay, sid, kind).await;
    let Reply::Sessions(synced) = reply(&invoke(wallet, "connect.sync", Vec::new()).await) else {
        panic!("connect.sync answered another reply");
    };
    for s in &synced.sessions {
        assert_eq!(s.last_error, "", "the sync did not complete");
    }
    let answers = std::mem::take(&mut relay.held().responses);
    for answer in answers {
        reply(&invoke(r, "connect.app.respond", args_raw(answer)).await);
    }
    carried_out(wallet, sid, seq).await;
    // The other player and the game read what this wallet did from its proof.
    crate::test_support::two_device::carries_settled().await;
    status(r, sid, seq).await
}

/// R relays one entry: `wallet` signs it after `preceding`. The signed entry.
async fn play(
    r: &TestDevice,
    wallet: &TestDevice,
    relay: &ForwardRelay,
    sid: &D32,
    cell: &D32,
    preceding: &[generated::ConnectDuelSignedEntryV1],
    entry: Vec<u8>,
) -> generated::ConnectDuelSignedEntryV1 {
    let s = ask(
        r,
        wallet,
        relay,
        sid,
        Kind::DuelSign(generated::ConnectDuelSignV1 {
            match_cell: cell.to_vec(),
            preceding: preceding.to_vec(),
            entry: entry.clone(),
        }),
    )
    .await;
    let Answer::DuelSign(signed) = answered(&s) else {
        panic!("the wallet answered another result");
    };
    generated::ConnectDuelSignedEntryV1 {
        entry,
        signature: signed.signature,
    }
}

/// The result the wallet answered with, read from its signed answer body.
/// R asks `wallet` to sign `entry`, an entry its grant does not cover: the
/// request waits for the player, who approves it, and the wallet answers with
/// the signed entry.
async fn approved_by_the_player(
    r: &TestDevice,
    wallet: &TestDevice,
    relay: &ForwardRelay,
    sid: &D32,
    cell: &D32,
    entry: Vec<u8>,
) -> generated::ConnectDuelSignedEntryV1 {
    let seq = request(
        r,
        relay,
        sid,
        Kind::DuelSign(generated::ConnectDuelSignV1 {
            match_cell: cell.to_vec(),
            preceding: Vec::new(),
            entry: entry.clone(),
        }),
    )
    .await;
    let deliver = || async {
        reply(&invoke(wallet, "connect.sync", Vec::new()).await);
        let answers = std::mem::take(&mut relay.held().responses);
        for answer in answers {
            reply(&invoke(r, "connect.app.respond", args_raw(answer)).await);
        }
    };
    deliver().await;
    let Reply::Pending(waiting) =
        reply(&super::connect_e2e_tests::query(wallet, "connect.pending", Vec::new()).await)
    else {
        panic!("connect.pending answered another reply");
    };
    assert_eq!(waiting.pending.len(), 1, "the entry waits for the player");
    reply(
        &invoke(
            wallet,
            "connect.respond",
            args(&generated::ConnectRespondRequestV1 {
                session_id: sid.to_vec(),
                seq,
                decision: generated::ConnectDecision::Approve as i32,
                escrow_terms: None,
            }),
        )
        .await,
    );
    deliver().await;
    let Answer::DuelSign(signed) = answered(&status(r, sid, seq).await) else {
        panic!("the wallet answered another result");
    };
    generated::ConnectDuelSignedEntryV1 {
        entry,
        signature: signed.signature,
    }
}

fn answered(s: &generated::ConnectAppStatusV1) -> Answer {
    generated::AppResponseBodyV1::decode(s.answer_body.as_slice())
        .expect("the wallet's answer")
        .result
        .expect("a result")
}

fn entry(index: u32, side: MatchSide, kind: EntryKind) -> Vec<u8> {
    TranscriptEntry::new(index, side, kind)
        .expect("an entry")
        .encode()
}

/// The game stakes, starts and plays a match through both grants; B resigns
/// after a turn, A settles, and A collects both stakes. R establishes each
/// lock, the Start, the outcome and the collection from DSM itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_match_decided_by_the_program_is_played_and_paid_through_the_grant() {
    let p = Pair::boot(100, 100).await;
    let r = game(&p).await;
    let relay = ForwardRelay::start().await;
    let (body, _) = frozen();
    let team_a = issue_team(&p.a, body.a(), "CRA").await;
    let team_b = issue_team(&p.b, body.b(), "CRB").await;
    let anchors = |team: &[wildstate_duel::CreatureStateV1]| -> Vec<D32> {
        team.iter().map(|c| *c.anchor()).collect()
    };
    let creatures = [anchors(&team_a), anchors(&team_b)].concat();
    // Each player connects through a code of their own: an offer connects
    // one wallet (SA-79).
    let code_a = offer(&r, &relay, &creatures).await;
    let sid_a = connect(&r, &p.a, &relay, &code_a).await;
    let code_b = offer(&r, &relay, &creatures).await;
    let sid_b = connect(&r, &p.b, &relay, &code_b).await;
    let stake = whole_era(25);
    let nonce = [0x41; 32];

    let key = |s: generated::ConnectAppStatusV1| match answered(&s) {
        Answer::DuelSessionKey(k) => (
            k.session_public_key,
            <D32>::try_from(k.start_commitment.as_slice()).expect("a start commitment"),
        ),
        other => panic!("the wallet answered {other:?}"),
    };
    let session_key = Kind::DuelSessionKey(generated::ConnectDuelSessionKeyV1 {
        match_nonce: nonce.to_vec(),
    });
    let key_a = key(ask(&r, &p.a, &relay, &sid_a, session_key.clone()).await);
    let key_b = key(ask(&r, &p.b, &relay, &sid_b, session_key).await);
    let (a_start, b_start) = (balance(&p.a, &era()), balance(&p.b, &era()));
    // Each wallet proves it holds its team, and R relays each proof to the
    // other wallet's lock.
    let proof = |s: generated::ConnectAppStatusV1| match answered(&s) {
        Answer::Holdings(proof) => proof,
        other => panic!("the wallet answered {other:?}"),
    };
    let holdings = |team: Vec<D32>| {
        Kind::Holdings(generated::ConnectHoldingsV1 {
            policy_commits: team.iter().map(|c| c.to_vec()).collect(),
        })
    };
    let proof_b = proof(ask(&r, &p.b, &relay, &sid_b, holdings(anchors(&team_b))).await);
    let setup = setup_with_answers(
        &p.a,
        &p.b,
        nonce,
        (&key_a.0, &key_a.1, &team_a),
        (&key_b.0, &key_b.1, &team_b),
    );

    let lock = |side: u32,
                opponent: &TestDevice,
                counterpart: Vec<u8>,
                opponent_holdings: generated::HoldingsProofV1| {
        Kind::DuelLock(generated::ConnectDuelLockV1 {
            setup: setup.clone(),
            side,
            policy_commit: era().to_vec(),
            amount: stake,
            opponent_genesis: opponent.genesis.to_vec(),
            opponent_device_id: opponent.device_id.to_vec(),
            counterpart_vault_id: counterpart,
            memo: "arena".into(),
            opponent_holdings: Some(opponent_holdings),
        })
    };
    let locked_a = ask(&r, &p.a, &relay, &sid_a, lock(1, &p.b, Vec::new(), proof_b)).await;
    assert_eq!(
        fact(&locked_a),
        generated::ConnectFact::DuelLocked,
        "{}",
        locked_a.fact_detail
    );
    let a_vault = locked_a.escrow_vault_ids[0].clone();
    let cell: D32 = locked_a
        .escrow_verdict_cell
        .as_slice()
        .try_into()
        .expect("the match cell");
    let proof_a = proof(ask(&r, &p.a, &relay, &sid_a, holdings(anchors(&team_a))).await);
    let locked_b = ask(
        &r,
        &p.b,
        &relay,
        &sid_b,
        lock(2, &p.a, a_vault.clone(), proof_a),
    )
    .await;
    assert_eq!(
        fact(&locked_b),
        generated::ConnectFact::DuelLocked,
        "{}",
        locked_b.fact_detail
    );
    assert_eq!(locked_b.escrow_verdict_cell, cell.to_vec());
    let b_vault = locked_b.escrow_vault_ids[0].clone();
    assert!(wallet_log(&p.a, &sid_a, 2)
        .await
        .summary
        .starts_with("Stake 25.00 ERA in a battle decided by program wildstate-duel v2 ("));

    // A readies; B readies with A's ready and writes the Start.
    let ready = |opponent_ready: Vec<u8>, opponent_reveal: Vec<u8>| {
        Kind::DuelReady(generated::ConnectDuelReadyV1 {
            match_cell: cell.to_vec(),
            opponent_ready,
            opponent_reveal,
        })
    };
    let ready_a = ask(&r, &p.a, &relay, &sid_a, ready(Vec::new(), Vec::new())).await;
    assert_eq!(
        fact(&ready_a),
        generated::ConnectFact::None,
        "{}",
        ready_a.fact_detail
    );
    let Answer::DuelReady(ready_a) = answered(&ready_a) else {
        panic!("A answered another result");
    };
    let started = ask(
        &r,
        &p.b,
        &relay,
        &sid_b,
        ready(ready_a.ready_signature, ready_a.reveal),
    )
    .await;
    assert_eq!(
        fact(&started),
        generated::ConnectFact::DuelStarted,
        "{}",
        started.fact_detail
    );

    // One turn, each entry signed by its own wallet under the grant.
    let (_, turns) = frozen();
    let (move_a, move_b) = (turns[0].a.encode(), turns[0].b.encode());
    let commit = |index: u32, side: MatchSide, played: &[u8]| {
        entry(
            index,
            side,
            EntryKind::Commit {
                commitment: computed::move_commitment(&salt(1, side), played),
            },
        )
    };
    let reveal = |index: u32, side: MatchSide, played: &[u8]| {
        entry(
            index,
            side,
            EntryKind::Reveal {
                salt: salt(1, side),
                played: played.to_vec(),
            },
        )
    };
    let e1 = play(
        &r,
        &p.a,
        &relay,
        &sid_a,
        &cell,
        &[],
        commit(1, MatchSide::A, &move_a),
    )
    .await;
    let e2 = play(
        &r,
        &p.b,
        &relay,
        &sid_b,
        &cell,
        &[e1],
        commit(2, MatchSide::B, &move_b),
    )
    .await;
    let e3 = play(
        &r,
        &p.a,
        &relay,
        &sid_a,
        &cell,
        &[e2],
        reveal(3, MatchSide::A, &move_a),
    )
    .await;
    let e4 = play(
        &r,
        &p.b,
        &relay,
        &sid_b,
        &cell,
        &[e3],
        reveal(4, MatchSide::B, &move_b),
    )
    .await;
    // B's resignation ends the match against B, so it is B's to make: the
    // game's request for it waits for B, who approves it (SA-102).
    let resign = entry(5, MatchSide::B, EntryKind::Resign);
    let e5 = approved_by_the_player(&r, &p.b, &relay, &sid_b, &cell, resign).await;

    // A settles with B's last entries; R reads a-wins from the match cell.
    let settled = ask(
        &r,
        &p.a,
        &relay,
        &sid_a,
        Kind::DuelSettle(generated::ConnectDuelSettleV1 {
            match_cell: cell.to_vec(),
            entries: vec![e4, e5],
        }),
    )
    .await;
    assert_eq!(
        fact(&settled),
        generated::ConnectFact::DuelSettled,
        "{}",
        settled.fact_detail
    );
    let cells = settled.duel_cells.expect("the match's cells");
    assert_eq!(cells.outcome, b"a-wins".to_vec());
    assert_eq!(
        cells.outcome_state,
        generated::EscrowVerdictState::Final as i32
    );
    // B settles from its own wallet too, with nothing from the game: the match
    // cell holds the outcome B's own kept transcript decides (SA-77).
    let Reply::Duel(b_view) = reply(
        &invoke(
            &p.b,
            "connect.duelSettle",
            args(&generated::ConnectDuelSettleV1 {
                match_cell: cell.to_vec(),
                entries: Vec::new(),
            }),
        )
        .await,
    ) else {
        panic!("connect.duelSettle answered another reply");
    };
    assert_eq!(b_view.outcome, b"a-wins".to_vec());

    // A collects both stakes; R establishes the release from the vaults.
    let collected = ask(
        &r,
        &p.a,
        &relay,
        &sid_a,
        Kind::DuelCollect(generated::ConnectDuelCollectV1 {
            vault_ids: vec![a_vault, b_vault],
        }),
    )
    .await;
    assert_eq!(
        fact(&collected),
        generated::ConnectFact::EscrowReleased,
        "{}",
        collected.fact_detail
    );
    assert_eq!(balance(&p.a, &era()), a_start + stake);
    assert_eq!(balance(&p.b, &era()), b_start - stake);
}

/// What `wallet` did with `kind` when the application `q` asked for it: its
/// log's outcome and detail.
async fn refused(
    q: &TestDevice,
    wallet: &TestDevice,
    relay: &ForwardRelay,
    sid: &D32,
    kind: Kind,
) -> String {
    let seq = request(q, relay, sid, kind).await;
    reply(&invoke(wallet, "connect.sync", Vec::new()).await);
    let entry = wallet_log(wallet, sid, seq).await;
    assert_eq!(
        generated::ConnectOutcome::try_from(entry.outcome),
        Ok(generated::ConnectOutcome::Failed),
        "request {seq} ({}) was carried out: {}",
        entry.summary,
        entry.detail
    );
    entry.detail
}

/// A computed match is the application's that staked it (SA-59). Another
/// application connected to the same wallet under the same duel grant cannot
/// have the wallet name the match's session key for it, ready the match,
/// sign a move in it, withdraw from it, settle it or collect from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn another_application_cannot_drive_a_match_it_did_not_stake() {
    let p = Pair::boot(100, 100).await;
    let r = game(&p).await;
    let relay = ForwardRelay::start().await;
    let (body, turns) = frozen();
    let team_a = issue_team(&p.a, body.a(), "CRA").await;
    let team_b = issue_team(&p.b, body.b(), "CRB").await;
    let anchors = |team: &[wildstate_duel::CreatureStateV1]| -> Vec<D32> {
        team.iter().map(|c| *c.anchor()).collect()
    };
    let creatures = [anchors(&team_a), anchors(&team_b)].concat();
    // Each player connects through a code of their own: an offer connects
    // one wallet (SA-79).
    let code_a = offer(&r, &relay, &creatures).await;
    let sid_a = connect(&r, &p.a, &relay, &code_a).await;
    let code_b = offer(&r, &relay, &creatures).await;
    let sid_b = connect(&r, &p.b, &relay, &code_b).await;
    let nonce: [u8; 32] = rand::random();
    let key = |s: generated::ConnectAppStatusV1| match answered(&s) {
        Answer::DuelSessionKey(k) => (
            k.session_public_key,
            <D32>::try_from(k.start_commitment.as_slice()).expect("a start commitment"),
        ),
        other => panic!("the wallet answered {other:?}"),
    };
    let session_key = Kind::DuelSessionKey(generated::ConnectDuelSessionKeyV1 {
        match_nonce: nonce.to_vec(),
    });
    let key_a = key(ask(&r, &p.a, &relay, &sid_a, session_key.clone()).await);
    let key_b = key(ask(&r, &p.b, &relay, &sid_b, session_key.clone()).await);
    let proof = |s: generated::ConnectAppStatusV1| match answered(&s) {
        Answer::Holdings(proof) => proof,
        other => panic!("the wallet answered {other:?}"),
    };
    let holdings = |team: Vec<D32>| {
        Kind::Holdings(generated::ConnectHoldingsV1 {
            policy_commits: team.iter().map(|c| c.to_vec()).collect(),
        })
    };
    let proof_b = proof(ask(&r, &p.b, &relay, &sid_b, holdings(anchors(&team_b))).await);
    let setup = setup_with_answers(
        &p.a,
        &p.b,
        nonce,
        (&key_a.0, &key_a.1, &team_a),
        (&key_b.0, &key_b.1, &team_b),
    );
    let lock = |side: u32,
                opponent: &TestDevice,
                counterpart: Vec<u8>,
                opponent_holdings: generated::HoldingsProofV1| {
        Kind::DuelLock(generated::ConnectDuelLockV1 {
            setup: setup.clone(),
            side,
            policy_commit: era().to_vec(),
            amount: whole_era(25),
            opponent_genesis: opponent.genesis.to_vec(),
            opponent_device_id: opponent.device_id.to_vec(),
            counterpart_vault_id: counterpart,
            memo: "arena".into(),
            opponent_holdings: Some(opponent_holdings),
        })
    };
    let locked_a = ask(&r, &p.a, &relay, &sid_a, lock(1, &p.b, Vec::new(), proof_b)).await;
    let a_vault = locked_a.escrow_vault_ids[0].clone();
    let cell: D32 = locked_a
        .escrow_verdict_cell
        .as_slice()
        .try_into()
        .expect("the match cell");
    let proof_a = proof(ask(&r, &p.a, &relay, &sid_a, holdings(anchors(&team_a))).await);
    ask(
        &r,
        &p.b,
        &relay,
        &sid_b,
        lock(2, &p.a, a_vault.clone(), proof_a),
    )
    .await;
    let ready = |opponent_ready: Vec<u8>, opponent_reveal: Vec<u8>| {
        Kind::DuelReady(generated::ConnectDuelReadyV1 {
            match_cell: cell.to_vec(),
            opponent_ready,
            opponent_reveal,
        })
    };
    let Answer::DuelReady(ready_a) =
        answered(&ask(&r, &p.a, &relay, &sid_a, ready(Vec::new(), Vec::new())).await)
    else {
        panic!("A answered another result");
    };
    ask(
        &r,
        &p.b,
        &relay,
        &sid_b,
        ready(ready_a.ready_signature, ready_a.reveal),
    )
    .await;

    // Q: another game, connected to wallet A under the same grant.
    let mut q = TestDevice::create("Q", 0x0D);
    q.boot(&p.fleet).await;
    let relay_q = ForwardRelay::start().await;
    let code_q = offer(&q, &relay_q, &creatures).await;
    let sid_q = connect(&q, &p.a, &relay_q, &code_q).await;
    let commit = entry(
        1,
        MatchSide::A,
        EntryKind::Commit {
            commitment: computed::move_commitment(&salt(1, MatchSide::A), &turns[0].a.encode()),
        },
    );
    let refused_key = refused(&q, &p.a, &relay_q, &sid_q, session_key).await;
    assert!(
        refused_key.contains("belongs to another application's match"),
        "{refused_key}"
    );
    for kind in [
        ready(Vec::new(), Vec::new()),
        Kind::DuelSign(generated::ConnectDuelSignV1 {
            match_cell: cell.to_vec(),
            preceding: Vec::new(),
            entry: commit.clone(),
        }),
        Kind::DuelWithdraw(generated::ConnectDuelWithdrawV1 {
            match_cell: cell.to_vec(),
        }),
        Kind::DuelSettle(generated::ConnectDuelSettleV1 {
            match_cell: cell.to_vec(),
            entries: Vec::new(),
        }),
        Kind::DuelCollect(generated::ConnectDuelCollectV1 {
            vault_ids: vec![a_vault.clone()],
        }),
    ] {
        let detail = refused(&q, &p.a, &relay_q, &sid_q, kind).await;
        assert!(
            detail.contains("was not staked through this application"),
            "{detail}"
        );
    }

    // The game that staked it still plays it: A signs its first move for R.
    play(&r, &p.a, &relay, &sid_a, &cell, &[], commit).await;
}

/// SA-77. A stake does not wait on the game that took it. Both players stake
/// through the game, which then goes silent: no Ready, no request. Each player
/// withdraws and collects from their own wallet. A's Withdraw holds the start
/// cell, voiding the match, and each stake returns to its owner, with nothing
/// asked of the game.
/// MUTATION CONTROL: the player routes removed leave a stake reachable only
/// through the game's requests: red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_player_withdraws_and_collects_a_stake_without_the_game() {
    let p = Pair::boot(100, 100).await;
    let r = game(&p).await;
    let relay = ForwardRelay::start().await;
    let (body, _) = frozen();
    let team_a = issue_team(&p.a, body.a(), "CRA").await;
    let team_b = issue_team(&p.b, body.b(), "CRB").await;
    let anchors = |team: &[wildstate_duel::CreatureStateV1]| -> Vec<D32> {
        team.iter().map(|c| *c.anchor()).collect()
    };
    let creatures = [anchors(&team_a), anchors(&team_b)].concat();
    let code_a = offer(&r, &relay, &creatures).await;
    let sid_a = connect(&r, &p.a, &relay, &code_a).await;
    let code_b = offer(&r, &relay, &creatures).await;
    let sid_b = connect(&r, &p.b, &relay, &code_b).await;
    let nonce = [0x43; 32];
    let key = |s: generated::ConnectAppStatusV1| match answered(&s) {
        Answer::DuelSessionKey(k) => (
            k.session_public_key,
            <D32>::try_from(k.start_commitment.as_slice()).expect("a start commitment"),
        ),
        other => panic!("the wallet answered {other:?}"),
    };
    let session_key = Kind::DuelSessionKey(generated::ConnectDuelSessionKeyV1 {
        match_nonce: nonce.to_vec(),
    });
    let key_a = key(ask(&r, &p.a, &relay, &sid_a, session_key.clone()).await);
    let key_b = key(ask(&r, &p.b, &relay, &sid_b, session_key).await);
    let (a_start, b_start) = (balance(&p.a, &era()), balance(&p.b, &era()));
    let proof = |s: generated::ConnectAppStatusV1| match answered(&s) {
        Answer::Holdings(proof) => proof,
        other => panic!("the wallet answered {other:?}"),
    };
    let holdings = |team: Vec<D32>| {
        Kind::Holdings(generated::ConnectHoldingsV1 {
            policy_commits: team.iter().map(|c| c.to_vec()).collect(),
        })
    };
    let proof_b = proof(ask(&r, &p.b, &relay, &sid_b, holdings(anchors(&team_b))).await);
    let setup = setup_with_answers(
        &p.a,
        &p.b,
        nonce,
        (&key_a.0, &key_a.1, &team_a),
        (&key_b.0, &key_b.1, &team_b),
    );
    let lock = |side: u32,
                opponent: &TestDevice,
                counterpart: Vec<u8>,
                opponent_holdings: generated::HoldingsProofV1| {
        Kind::DuelLock(generated::ConnectDuelLockV1 {
            setup: setup.clone(),
            side,
            policy_commit: era().to_vec(),
            amount: whole_era(25),
            opponent_genesis: opponent.genesis.to_vec(),
            opponent_device_id: opponent.device_id.to_vec(),
            counterpart_vault_id: counterpart,
            memo: "arena".into(),
            opponent_holdings: Some(opponent_holdings),
        })
    };
    let locked_a = ask(&r, &p.a, &relay, &sid_a, lock(1, &p.b, Vec::new(), proof_b)).await;
    let a_vault = locked_a.escrow_vault_ids[0].clone();
    let cell: D32 = locked_a
        .escrow_verdict_cell
        .as_slice()
        .try_into()
        .expect("the match cell");
    let proof_a = proof(ask(&r, &p.a, &relay, &sid_a, holdings(anchors(&team_a))).await);
    let locked_b = ask(
        &r,
        &p.b,
        &relay,
        &sid_b,
        lock(2, &p.a, a_vault.clone(), proof_a),
    )
    .await;
    let b_vault = locked_b.escrow_vault_ids[0].clone();
    assert_eq!(balance(&p.a, &era()), a_start - whole_era(25));

    // The game goes silent. A withdraws from its own wallet.
    let Reply::Duel(withdrawn) = reply(
        &invoke(
            &p.a,
            "connect.duelWithdraw",
            args(&generated::ConnectDuelWithdrawV1 {
                match_cell: cell.to_vec(),
            }),
        )
        .await,
    ) else {
        panic!("connect.duelWithdraw answered another reply");
    };
    assert_eq!(
        withdrawn.start,
        generated::ConnectDuelStart::Withdrawn as i32,
        "A's Withdraw holds the start cell"
    );
    // Each player collects its own stake from its own wallet.
    for (wallet, vault) in [(&p.a, &a_vault), (&p.b, &b_vault)] {
        let Reply::Released(released) = reply(
            &invoke(
                wallet,
                "connect.duelCollect",
                args(&generated::ConnectDuelCollectV1 {
                    vault_ids: vec![vault.clone()],
                }),
            )
            .await,
        ) else {
            panic!("connect.duelCollect answered another reply");
        };
        assert_eq!(released.released.len(), 1);
    }
    assert_eq!(balance(&p.a, &era()), a_start, "A's stake returned");
    assert_eq!(balance(&p.b, &era()), b_start, "B's stake returned");
}
