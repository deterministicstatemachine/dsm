// SPDX-License-Identifier: MIT OR Apache-2.0

//! A trader's resolved SoFi position carried by its own wallet (DSM Amendment A47), end to end on storage nodes with
//! every device's own prover: when B's trade resolves, B's prover proves the position's conditional carry from B's
//! live objects (the third program, discharged through its ladder) and publishes it under locator(G, D, q); A, holding
//! B's step at P, takes q only through that carry and keeps the conditional head it binds; B pays A from q, its debit
//! proven over the conditional carry as its parent, and A accepts the payment. A restored B recovers its conditional
//! head from the published carry and pays from it. A signed escrow position that resolves Void (its verdict cell holds
//! the verdict on another outcome) is carried the same way, at its void root.

use dsm::economic::provenance::PeerLineageFailure;
use dsm::economic::provenance::ProvenanceResolver;
use serial_test::serial;

use super::node_e2e_tests::{admitted_position, args, invoke, open_market, position_of, realized_trade};
use super::restore_from_phrase_tests::{back_up, restore};
use crate::economic_fixtures::{foreign_walk, test_mnemonic, NETWORK};
use crate::sdk::econ_proof::{job, store, transport};
use crate::sdk::storage_set::canonical_set;
use crate::test_support::two_device::{carries_settled, Pair, TestDevice};

/// The prover's row for `position` on the entered device: role, verdict, reason, proofs, peak RSS, carry and record
/// bytes.
fn row_at(d: &TestDevice, position: u64) -> (String, String, String, i64, Option<i64>, i64, i64) {
    d.enter();
    let files = store::Files::of_this_device().expect("the device's prover store");
    let conn = rusqlite::Connection::open(&files.db).expect("the prover store opens");
    conn.query_row(
        "SELECT role, verdict, reason, proofs, peak_rss_kb, carry_bytes, bundle_bytes FROM econ_metrics
         WHERE position = ?1 ORDER BY seq DESC LIMIT 1",
        [i64::try_from(position).expect("a position")],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
    )
    .expect("a row for the position")
}

/// The stages of the job at `position` as its row lists them (`store::stages_text`).
fn stages_at(d: &TestDevice, position: u64) -> String {
    d.enter();
    let files = store::Files::of_this_device().expect("the device's prover store");
    let conn = rusqlite::Connection::open(&files.db).expect("the prover store opens");
    conn.query_row(
        "SELECT stages FROM econ_metrics WHERE position = ?1 ORDER BY seq DESC LIMIT 1",
        [i64::try_from(position).expect("a position")],
        |r| r.get(0),
    )
    .expect("a row for the position")
}

/// The kind of carry the entered device keeps at `position`.
fn kept_kind(d: &TestDevice, position: u64) -> Option<String> {
    d.enter();
    let files = store::Files::of_this_device().expect("the device's prover store");
    store::at(&files, |s| s.carry_of(position)).expect("the store reads").map(|(kind, _)| kind)
}

/// The root `d` admitted at its resolved SoFi position `q`, and the fulfillment it was resolved by.
fn resolved_at(d: &TestDevice, q: u64) -> ([u8; 32], [u8; 32]) {
    d.enter();
    match crate::storage::client_db::economic_lineage::get_admitted_at(q).expect("the admitted position reads") {
        Some(dsm::economic::lineage::AdmittedEconomicPosition::ResolvedSofi { selected_root, fulfillment_id, .. }) => {
            (selected_root, fulfillment_id)
        }
        other => panic!("position {q} is not a resolved SoFi position: {other:?}"),
    }
}

/// The conditional carry records published under `trader`'s locator at `q`, each verified as Core verifies it: the
/// root each states.
async fn published_conditional(trader: &TestDevice, q: u64) -> Vec<[u8; 32]> {
    let set = canonical_set(NETWORK).expect("the pinned set");
    let found = transport::conditional_candidates(&set, &transport::locator(&trader.genesis, &trader.device_id, q))
        .await
        .expect("the locator reads");
    found
        .records
        .iter()
        .map(|((_, _, record), _)| {
            dsm::economic::payer_carry::verified_conditional_carry(record, &trader.genesis, &trader.device_id, q)
                .expect("Core verifies the published conditional carry")
                .0
                .root
        })
        .collect()
}

/// `checker`'s step check of `trader` at `position`, as a receiver makes it (`validated_peer_transition`).
async fn peer_check(checker: &TestDevice, trader: &TestDevice, position: u64) -> Result<(), PeerLineageFailure> {
    checker.enter();
    let (g, d) = (trader.genesis, trader.device_id);
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let set = canonical_set(NETWORK).expect("the pinned set");
        let resolver = crate::sdk::economic_registers::LiveRegisterResolver {
            set: &set,
            runtime: handle,
            expected_network_id: NETWORK.to_vec(),
            checkpoint: crate::sdk::native_reserve::Checkpoint::Sealed,
        };
        resolver.validated_peer_transition(&g, &d, position).map(|_| ())
    })
    .await
    .expect("join")
}

/// B trades in A's market and the position resolves Realized: B's prover proves the position's conditional carry from
/// B's own objects, keeps it as `conditional` and publishes it, and Core verifies the published record at the root the
/// resolution selected. A, holding B's step at P, takes q through that carry alone (a conditional position has no
/// transition: Unresolved, the head bound through the carry kept at q). B pays A from q: B's debit carry is proven over
/// the conditional carry as its parent, and A accepts the payment.
/// MUTATION CONTROL: without the conditional job (`econ_proof::resolved_sofi`), B keeps no carry at q, its payment's
/// job fails on the missing parent, nothing is published at q, and A takes neither: red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_resolved_trade_is_carried_and_the_peer_accepts_it_and_the_payment_after_it() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    carries_settled().await;
    let q = realized_trade(&p, &m, 10).await;
    let proving = std::time::Instant::now();
    carries_settled().await;
    let settled_ms = proving.elapsed().as_millis();
    assert_eq!(admitted_position(&p.b), q, "B's head is the resolved position");

    // B's own conditional carry, kept and published.
    let (role, verdict, reason, proofs, peak_kb, carry_bytes, record_bytes) = row_at(&p.b, q);
    eprintln!(
        "CONDITIONAL JOB position {q}: {role} {verdict} ({reason}); {proofs} proofs, peak RSS {peak_kb:?} KiB, carry \
         {carry_bytes} bytes, record {record_bytes} bytes, settled {settled_ms} ms after the trade answered"
    );
    assert_eq!((role.as_str(), verdict.as_str()), ("conditional", "PASS"), "B's conditional job: {reason}");
    eprintln!("CONDITIONAL JOB position {q} stages: {}", stages_at(&p.b, q));
    assert_eq!(kept_kind(&p.b, q).as_deref(), Some(job::KIND_CONDITIONAL));
    let (selected, fulfillment) = resolved_at(&p.b, q);
    assert_eq!(published_conditional(&p.b, q).await, vec![selected], "one record, at the selected root");

    // A takes B's step at P, then q only through B's conditional carry.
    p.a.enter();
    foreign_walk(p.b.genesis, p.b.device_id, q - 1).await;
    match peer_check(&p.a, &p.b, q).await {
        Err(PeerLineageFailure::Unresolved(why)) => eprintln!("A's check of B at {q}: no transition ({why})"),
        other => panic!("a conditional position has no transition, only its kept head: {other:?}"),
    }
    p.a.enter();
    let kept = crate::storage::client_db::economic_lineage::kept_state_below(&p.b.genesis, &p.b.device_id, q + 1)
        .expect("A's kept states read")
        .expect("A keeps a state of B");
    assert_eq!(
        (kept.economic_position(), *kept.economic_root(), kept.accepted().clone()),
        (q, selected, dsm::sofi::wire::ParentClaimRef::Conditional { fulfillment_id: fulfillment }),
        "A keeps B's head at q as its conditional carry binds it"
    );
    assert!(kept.kept_carry().is_some(), "A keeps the head with its carry, for B's next step to continue");

    // B pays A from q; A accepts the payment.
    let a_before = p.a.era_balance();
    let paid = p.b.send(&p.a, 5).await;
    assert!(paid.success, "B pays A: {:?}", paid.error_message);
    p.a.sync().await;
    assert_eq!(p.a.era_balance(), a_before + 5, "A accepted B's payment through B's carry");
    let (role, verdict, reason, ..) = row_at(&p.b, q + 1);
    assert_eq!((role.as_str(), verdict.as_str()), ("payer", "PASS"), "B's payment over its conditional carry: {reason}");
}

/// B trades and its position resolves; B backs up and its phone is lost, and its prover's store with it. Restored
/// from its words, B recovers the conditional carry at q from what it published (verified by Core before it is kept)
/// and the history witness for q + 1, and pays A from there: A accepts the payment.
/// MUTATION CONTROL: without the conditional job nothing is published at q, the restored B recovers no carry at its
/// head, its payment's job fails on the missing parent, and A takes nothing: red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_restored_trader_recovers_its_conditional_head_from_the_published_carry() {
    let p = Pair::boot(500, 200).await;
    let m = open_market(&p).await;
    let q = realized_trade(&p, &m, 10).await;
    carries_settled().await;
    let (_, verdict, reason, ..) = row_at(&p.b, q);
    assert_eq!(verdict, "PASS", "B's conditional job: {reason}");
    back_up(&p.b, 1).await;

    let mut restored = p.b.on_a_new_device("B-restored");
    let answer = restore(&test_mnemonic(p.b.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&p.fleet);
    assert_eq!(admitted_position(&restored), q, "the register's head");
    assert_eq!(kept_kind(&restored, q).as_deref(), Some(job::KIND_CONDITIONAL), "the conditional head recovered");
    restored.enter();
    let files = store::Files::of_this_device().expect("the store");
    let witness = store::at(&files, |s| s.history_for(q + 1)).expect("the store reads");
    assert!(witness.is_some(), "the history witness for the next position was recovered");

    let a_before = p.a.era_balance();
    let paid = restored.send(&p.a, 5).await;
    assert!(paid.success, "the restored B pays A: {:?}", paid.error_message);
    p.a.sync().await;
    assert_eq!(p.a.era_balance(), a_before + 5, "A accepted the restored B's payment through its carry");
    let (role, verdict, reason, ..) = row_at(&restored, q + 1);
    assert_eq!((role.as_str(), verdict.as_str()), ("payer", "PASS"), "the payment over the recovered carry: {reason}");
}

/// A and B lock a stake each against one match, and the referee's verdict is on a-wins. B releases its own vault on
/// b-wins (past its producer's check): Core resolves the position Void, the verdict lost. B's prover proves its
/// conditional carry at the void root and publishes it; A, holding B's step at P, takes q only through that carry and
/// keeps the head it binds; B pays A from q, and A accepts the payment.
/// MUTATION CONTROL: with capture leaving every Void unproven (`resolved::capture`), B keeps no carry at q, its
/// payment's job fails on the missing parent, nothing is published at q, and A takes neither: red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_signed_escrow_position_resolved_void_is_carried_and_the_peer_accepts_it_and_the_payment_after_it() {
    use super::escrow_e2e_tests::{adjudicate, open_match, referee};
    use crate::sdk::sofi_flow::PositionState;
    let p = Pair::boot(100, 100).await;
    let r = referee(&p).await;
    let m = open_match(&p, &r, b"match v: A v B, 25 ERA each, referee R").await;
    let decided = adjudicate(&r, &m.a_vault, b"a-wins").await;
    assert!(decided.success, "the referee's verdict: {:?}", decided.error_message);
    carries_settled().await;

    p.b.enter();
    let set = canonical_set(NETWORK).expect("the pinned set");
    let built = crate::sdk::escrow_flow::exercise_release(&p.b.router().core_sdk, &set, &m.b_vault, b"b-wins".to_vec())
        .await
        .expect("B's release on b-wins is a well-formed position");
    let q = built.position;
    let state = match built.state {
        PositionState::RetriesExhausted => {
            let resolved = invoke(&p.b, "sofi.resolve", args(&dsm::types::proto::SofiResolveRequest {})).await;
            let (position, state) = position_of(&resolved, "sofi.resolve");
            assert_eq!(position, q);
            state
        }
        PositionState::Realized => dsm::types::proto::SofiPositionState::Realized as i32,
        PositionState::Void => dsm::types::proto::SofiPositionState::Void as i32,
        PositionState::Invalid => dsm::types::proto::SofiPositionState::Invalid as i32,
    };
    assert_eq!(state, dsm::types::proto::SofiPositionState::Void as i32, "the verdict is on another outcome: Void");
    let proving = std::time::Instant::now();
    carries_settled().await;
    let settled_ms = proving.elapsed().as_millis();
    assert_eq!(admitted_position(&p.b), q, "B's head is the resolved position");

    // B's own conditional carry at the void root, kept and published.
    let (role, verdict, reason, proofs, peak_kb, carry_bytes, record_bytes) = row_at(&p.b, q);
    eprintln!(
        "CONDITIONAL JOB (void) position {q}: {role} {verdict} ({reason}); {proofs} proofs, peak RSS {peak_kb:?} KiB, \
         carry {carry_bytes} bytes, record {record_bytes} bytes, settled {settled_ms} ms after the release answered"
    );
    assert_eq!((role.as_str(), verdict.as_str()), ("conditional", "PASS"), "B's conditional job: {reason}");
    assert_eq!(kept_kind(&p.b, q).as_deref(), Some(job::KIND_CONDITIONAL));
    let (selected, fulfillment) = resolved_at(&p.b, q);
    assert_eq!(published_conditional(&p.b, q).await, vec![selected], "one record, at the void root");

    // A takes B's step at P, then q only through B's conditional carry.
    p.a.enter();
    foreign_walk(p.b.genesis, p.b.device_id, q - 1).await;
    match peer_check(&p.a, &p.b, q).await {
        Err(PeerLineageFailure::Unresolved(why)) => eprintln!("A's check of B at {q}: no transition ({why})"),
        other => panic!("a conditional position has no transition, only its kept head: {other:?}"),
    }
    p.a.enter();
    let kept = crate::storage::client_db::economic_lineage::kept_state_below(&p.b.genesis, &p.b.device_id, q + 1)
        .expect("A's kept states read")
        .expect("A keeps a state of B");
    assert_eq!(
        (kept.economic_position(), *kept.economic_root(), kept.accepted().clone()),
        (q, selected, dsm::sofi::wire::ParentClaimRef::Conditional { fulfillment_id: fulfillment }),
        "A keeps B's head at q as its conditional carry binds it"
    );

    // B pays A from q; A accepts the payment.
    let a_before = p.a.era_balance();
    let paid = p.b.send(&p.a, 5).await;
    assert!(paid.success, "B pays A: {:?}", paid.error_message);
    p.a.sync().await;
    assert_eq!(p.a.era_balance(), a_before + 5, "A accepted B's payment through B's carry");
    let (role, verdict, reason, ..) = row_at(&p.b, q + 1);
    assert_eq!((role.as_str(), verdict.as_str()), ("payer", "PASS"), "B's payment over its conditional carry: {reason}");
}
