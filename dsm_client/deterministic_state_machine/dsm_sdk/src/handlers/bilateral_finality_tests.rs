// SPDX-License-Identifier: MIT OR Apache-2.0
//! Online bilateral finality — protocol tests over the two-device harness.
//!
//! Every test drives PRODUCTION code end to end: the real `wallet.send`, the
//! real `storage.sync` on each side, the network's pinned set of storage
//! nodes in between; every fault is a node that stops serving. See
//! `test_support::two_device` for the harness contract (strictly serialized;
//! one device active at a time — every assertion helper below reads the
//! database of whichever device is currently entered).
//!
//! An online payment is final at its sender once a storage quorum takes it
//! into the recipient's inbox; nothing comes back to finish it. The
//! recipient's countersign rides with the recipient's next step to the
//! sender, which records the recipient's heads from it before taking that
//! step up. R1 (role reversal) pins that. R5/R6 live beside the code they pin
//! (`storage_routes` / `core_sdk`).

use crate::economic_fixtures::whole_era;
use crate::storage::client_db as cdb;
use crate::test_support::two_device::{assert_incomplete, Pair, TestDevice};
use dsm::types::proto as generated;
use prost::Message;
use serial_test::serial;

/// The rows of `table` for `rel` on the ENTERED device's database that
/// belong to steps moving value: a lifecycle step's rows are not counted.
fn rows_for_relationship(table: &str, rel: &[u8; 32]) -> i64 {
    let binding = cdb::get_connection().expect("conn");
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    // A relationship's lifecycle steps (DSM Amendment A33) are journaled as
    // moving no value; the counts here are of the steps that move value.
    conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM {table} t WHERE t.relationship_key = ?1 AND NOT EXISTS \
             (SELECT 1 FROM acceptance_fold_journal j WHERE j.relationship_key = \
             t.relationship_key AND j.parent_tip = t.parent_tip AND j.moves_value = 0)"
        ),
        rusqlite::params![rel.as_slice()],
        |r| r.get::<_, i64>(0),
    )
    .expect("count")
}

/// Every sender proposal status for `rel` on the ENTERED device, in
/// insertion order.
fn proposal_statuses(rel: &[u8; 32]) -> Vec<String> {
    let binding = cdb::get_connection().expect("conn");
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    let mut stmt = conn
        .prepare(
            // A lifecycle step's proposal names no token (DSM Amendment A33).
            "SELECT status FROM sender_online_proposal WHERE relationship_key = ?1 \
             AND token_id != '' ORDER BY rowid",
        )
        .expect("prepare");
    stmt.query_map(rusqlite::params![rel.as_slice()], |r| r.get::<_, String>(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

/// Every sender proposal's canonical CHILD for `rel` on the ENTERED device,
/// in insertion order — the heads this device signed its sends under.
fn proposal_children(rel: &[u8; 32]) -> Vec<[u8; 32]> {
    let binding = cdb::get_connection().expect("conn");
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    let mut stmt = conn
        .prepare(
            "SELECT canonical_child FROM sender_online_proposal WHERE relationship_key = ?1 \
             AND token_id != '' ORDER BY rowid",
        )
        .expect("prepare");
    stmt.query_map(rusqlite::params![rel.as_slice()], |r| {
        let v: Vec<u8> = r.get(0)?;
        Ok(<[u8; 32]>::try_from(v.as_slice()).expect("32"))
    })
    .expect("query")
    .map(|r| r.expect("row"))
    .collect()
}

/// The signed A-side PARENT of every canonical apply on `rel` on the ENTERED
/// device — the head the sender signed under, as the recipient pinned it.
fn applied_signed_parents(rel: &[u8; 32]) -> Vec<[u8; 32]> {
    let binding = cdb::get_connection().expect("conn");
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    let mut stmt = conn
        .prepare(
            // The transfers' applies: a lifecycle step (DSM Amendment A33) is
            // journaled as moving no value.
            "SELECT t.parent_tip FROM canonical_apply_identity t WHERE t.relationship_key = ?1 \
             AND NOT EXISTS (SELECT 1 FROM acceptance_fold_journal j WHERE \
             j.relationship_key = t.relationship_key AND j.parent_tip = t.parent_tip \
             AND j.moves_value = 0) ORDER BY t.rowid",
        )
        .expect("prepare");
    stmt.query_map(rusqlite::params![rel.as_slice()], |r| {
        let v: Vec<u8> = r.get(0)?;
        Ok(<[u8; 32]>::try_from(v.as_slice()).expect("32"))
    })
    .expect("query")
    .map(|r| r.expect("row"))
    .collect()
}

/// Every sender outbox status for `rel` on the ENTERED device.
fn outbox_statuses(rel: &[u8; 32]) -> Vec<String> {
    let binding = cdb::get_connection().expect("conn");
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    let mut stmt = conn
        // A lifecycle step's outbox row (DSM Amendment A33) is its proposal's,
        // which names no token: only the transfers' rows are counted.
        .prepare(
            "SELECT o.status FROM sender_outbox o WHERE o.relationship_key = ?1 AND NOT \
             EXISTS (SELECT 1 FROM sender_online_proposal p WHERE p.relationship_key = \
             o.relationship_key AND p.commitment = o.commitment AND p.token_id = '') \
             ORDER BY o.rowid",
        )
        .expect("prepare");
    stmt.query_map(rusqlite::params![rel.as_slice()], |r| r.get::<_, String>(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

/// The state of every staged pair still in flight on the ENTERED device. A
/// finished pair is released, so it is not listed.
fn staging_states() -> Vec<String> {
    let binding = cdb::get_connection().expect("conn");
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    let mut stmt = conn
        .prepare("SELECT state FROM recipient_pair ORDER BY rowid")
        .expect("prepare");
    stmt.query_map([], |r| r.get::<_, String>(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

/// Whether the ENTERED device holds a pending online gate toward `peer`.
fn gate_present(peer: &TestDevice) -> bool {
    cdb::get_pending_online_outbox(&peer.device_id)
        .expect("gate")
        .is_some()
}

/// The ENTERED device's send-status authority for `peer`.
fn send_status(peer: &TestDevice) -> generated::RelationshipSendStatus {
    crate::handlers::relationship_status::derive_local_send_status_for_device_id(&peer.device_id)
}

/// One complete generation `from → to`: the real send — final at the sender
/// once it reaches the recipient's inbox — the recipient's sync (stage →
/// verify → apply → converge) and the sender's sync. Asserts each step so a
/// later failure is never mistaken for a fixture that never got this far.
async fn generation(from: &TestDevice, to: &TestDevice, amount: u64) {
    let rel = from.rel_key_with(to);
    let from_before = from.era_balance();
    let to_before = to.era_balance();
    let applied_before = {
        to.enter();
        rows_for_relationship("canonical_apply_identity", &rel)
    };
    let proposals_before = {
        from.enter();
        proposal_statuses(&rel).len()
    };

    let sent = from.send(to, amount).await;
    assert!(
        sent.success,
        "{}->{} wallet.send failed: {:?}",
        from.slot, to.slot, sent.error_message
    );
    assert_eq!(
        from.era_balance(),
        from_before - amount,
        "{} debited once",
        from.slot
    );
    from.enter();
    let statuses = proposal_statuses(&rel);
    assert_eq!(statuses.len(), proposals_before + 1);
    assert_eq!(
        statuses.last().map(String::as_str),
        Some(cdb::PROPOSAL_FINALIZED),
        "{}'s proposal is final once delivered",
        from.slot
    );
    assert!(
        !gate_present(to),
        "{}'s gate went with the delivery",
        from.slot
    );
    assert_eq!(
        outbox_statuses(&rel).last().map(String::as_str),
        Some(cdb::OUTBOX_GC_PENDING)
    );

    let to_sync = to.sync().await;
    assert!(to_sync.success, "{:?}", to_sync.errors);
    assert_eq!(
        to.era_balance(),
        to_before + amount,
        "{} credited once",
        to.slot
    );
    assert_eq!(
        rows_for_relationship("canonical_apply_identity", &rel),
        applied_before + 1,
        "exactly one new canonical apply on {}",
        to.slot
    );

    let from_sync = from.sync().await;
    assert!(from_sync.success, "{:?}", from_sync.errors);
    assert_eq!(
        from.era_balance(),
        from_before - amount,
        "{}'s sync moves nothing more",
        from.slot
    );
}

/// The harness itself must carry a full A→B generation through the shipped
/// pipeline. Every other test builds on this loop, so it is pinned first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn harness_carries_one_generation_a_to_b_through_production_code() {
    let p = Pair::boot(1_000, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    generation(&p.a, &p.b, 10).await;
    p.b.enter();
    assert_eq!(
        rows_for_relationship("acceptance_fold_journal", &rel),
        1,
        "B journaled its acceptance"
    );

    // Locator honesty (3.5b correction C): the frozen envelope's economic
    // locators are OUTPUTS of the sender's built admission — the wire must
    // name exactly the position the sender's lineage admitted for this debit,
    // and THE debit mutation index of a pure-debit write set.
    p.a.enter();
    let (admitted_pos, _) = cdb::economic_lineage::get_admitted_coordinate()
        .expect("admitted read")
        .expect("the send admission is terminal before delivery");
    let envelope_bytes: Vec<u8> = {
        let binding = cdb::get_connection().expect("conn");
        let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
        conn.query_row(
            "SELECT envelope_bytes FROM sender_outbox \
             WHERE relationship_key = ?1 ORDER BY rowid DESC LIMIT 1",
            rusqlite::params![rel.as_slice()],
            |r| r.get(0),
        )
        .expect("outbox envelope")
    };
    // The outbox holds the full b0x envelope: Envelope → UniversalTx →
    // Invoke → ArgPack.body IS the OnlineTransferRequest.
    let outer = dsm::types::proto::Envelope::decode(envelope_bytes.as_slice())
        .expect("outbox envelope decodes");
    let Some(dsm::types::proto::envelope::Payload::UniversalTx(tx)) = outer.payload else {
        panic!("expected a UniversalTx payload");
    };
    let Some(dsm::types::proto::universal_op::Kind::Invoke(invoke)) =
        tx.ops.first().and_then(|op| op.kind.clone())
    else {
        panic!("expected an Invoke op");
    };
    let body = invoke.args.expect("arg pack").body;
    let env = dsm::types::proto::OnlineTransferRequest::decode(body.as_slice())
        .expect("transfer decodes");
    assert_eq!(
        env.sender_economic_position, admitted_pos,
        "the wire locator names the admitted position of THIS debit"
    );
    assert_eq!(
        env.sender_debit_mutation_index, 0,
        "a pure-debit write set has exactly one mutation — index 0 is a builder fact"
    );
}

// =====================================================================
// R1 — ROLE REVERSAL. A→B, A→B, then B→A on the SAME relationship.
//
// The hardware failure this stack exists for: A's pin for B's head used to be
// derived from what A had APPLIED (nothing), so it fell back to the genesis
// seed while B's local lineage had advanced B0→B1→B2 by applying A's two
// transfers — B signed parent=B2, A saw Conflict, B's 5 ERA were stuck. Now
// the peer's head is ONE authority (`counterparty_canonical_heads`) advanced
// from both roles: A learns B1 and B2 from B's sig_b-authenticated deltas,
// which ride with B's reverse step and are taken in before it.
// =====================================================================

/// How many of its peer's countersigns the ENTERED device recorded on `rel`.
fn countersigns_recorded(rel: &[u8; 32]) -> i64 {
    let binding = cdb::get_connection().expect("conn");
    let conn = binding.lock().expect("lock");
    conn.query_row(
        "SELECT COUNT(*) FROM sender_outbox_artifacts \
         WHERE relationship_key = ?1 AND role = 'countersign_b'",
        rusqlite::params![rel.as_slice()],
        |r| r.get(0),
    )
    .expect("countersign rows")
}

/// The ENTERED device's pinned canonical head for its peer on `rel`.
fn peer_head(rel: &[u8; 32]) -> Option<[u8; 32]> {
    cdb::load_counterparty_canonical_head(rel).expect("head")
}

/// The ENTERED device's journaled B pair for its most recent apply on `rel`.
fn last_applied_pair(rel: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let binding = cdb::get_connection().expect("conn");
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    conn.query_row(
        "SELECT applied_parent_tip_b, applied_child_tip_b FROM acceptance_fold_journal \
         WHERE relationship_key = ?1 ORDER BY rowid DESC LIMIT 1",
        rusqlite::params![rel.as_slice()],
        |r| {
            let p: Vec<u8> = r.get(0)?;
            let c: Vec<u8> = r.get(1)?;
            Ok((
                <[u8; 32]>::try_from(p.as_slice()).expect("32"),
                <[u8; 32]>::try_from(c.as_slice()).expect("32"),
            ))
        },
    )
    .expect("journal pair")
}

/// R1: the peer's canonical head is authenticated on every generation, so
/// B→A after A→B ×2 applies exactly once on A and finalizes on B. Mutation M1
/// (skip the peer-pair CAS in the sender's countersign record) turns this
/// red: A would still pin the genesis seed for B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn r1_role_reversal_applies_once_on_a_and_finalizes_on_b() {
    // B originates on the reverse leg, and under 3.5b a send debits the
    // sender's ADMITTED economic balance — received-but-unadmitted credits
    // cannot fund it until PR4 lands recipient admission. So B boots with its
    // own faucet-funded 100 to send from; the received 20 rides on the head.
    let p = Pair::boot(1_000, 100).await;
    let rel = p.a.rel_key_with(&p.b);
    generation(&p.a, &p.b, 10).await;
    generation(&p.a, &p.b, 10).await;
    assert_eq!(p.b.era_balance(), whole_era(100) + 20);

    // B's head after its second apply is the parent B will sign under. A
    // has not learned it yet: B's deltas wait for B's next step to A.
    let b_pair_2 = {
        p.b.enter();
        last_applied_pair(&rel)
    };
    p.a.enter();
    assert_ne!(
        peer_head(&rel),
        Some(b_pair_2.1),
        "A learns B's head only from B's deltas"
    );
    assert_eq!(
        countersigns_recorded(&rel),
        0,
        "no countersign of B's reached A before B's next step"
    );
    // And B pins A's head at A's signed child of send #2 (learned on apply).
    let a_child_2 = {
        p.a.enter();
        proposal_children(&rel)
            .last()
            .copied()
            .expect("A's proposals")
    };
    p.b.enter();
    assert_eq!(
        peer_head(&rel),
        Some(a_child_2),
        "B pins A's second signed child"
    );

    generation(&p.b, &p.a, 5).await;

    assert_eq!(
        p.a.era_balance(),
        whole_era(1_000) - 20 + 5,
        "A credited exactly once"
    );
    assert_eq!(p.b.era_balance(), whole_era(100) + 20 - 5);
    p.a.enter();
    assert_eq!(rows_for_relationship("canonical_apply_identity", &rel), 1);
    assert_eq!(
        countersigns_recorded(&rel),
        2,
        "both of B's countersigns, taken in with B's reverse step"
    );
    assert_eq!(
        staging_states(),
        Vec::<String>::new(),
        "the applied pair was finished and released in the same pass"
    );
    assert_eq!(
        applied_signed_parents(&rel),
        vec![b_pair_2.1],
        "B signed the reverse leg under exactly the head A pinned"
    );
    p.b.enter();
    assert_eq!(rows_for_relationship("canonical_apply_identity", &rel), 2);
    assert_eq!(
        proposal_statuses(&rel),
        vec![cdb::PROPOSAL_FINALIZED.to_string()]
    );
    // And the relationship keeps working in BOTH directions afterwards.
    generation(&p.a, &p.b, 1).await;
    generation(&p.b, &p.a, 1).await;
}

// =====================================================================
// R3 — NOT FINAL SHORT OF THE DELIVERY QUORUM. A's send reaches fewer spools
// than the quorum: it is debited, left to the re-drive, NOT final, and A's
// gate toward B stays armed, so a second A→B is refused, and refused as a
// step in flight, never as a lost head. Once the fleet returns, A's sweep
// delivers the frozen send once and it is final; the next send goes.
// (Mutation: finalize before the quorum answers, or drop the pending-head
// term from wallet.send's head-loss check → red.)
// =====================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn r3_a_send_short_of_the_delivery_quorum_stays_unfinal_and_gated() {
    let p = Pair::boot(1_000, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    let down = crate::economic_fixtures::members_to_break_quorum();
    p.nodes.refuse_spool_writes(&down).await;
    let sent = p.a.send(&p.b, 10).await;
    let said = crate::test_support::two_device::committed_send_message(&sent);
    assert!(
        p.a.send_left_to_the_redrive(&p.b),
        "debited, its delivery left to the re-drive: {said}"
    );
    p.a.enter();
    assert_ne!(
        proposal_statuses(&rel),
        vec![cdb::PROPOSAL_FINALIZED.to_string()],
        "not final short of the quorum"
    );
    assert!(gate_present(&p.b), "the gate stays armed");
    assert!(!send_status(&p.b).send_ready);

    let refused = p.a.send(&p.b, 1).await;
    assert!(!refused.success, "a second A->B waits for the first");
    let msg = refused.error_message.expect("a refusal says why");
    assert!(
        !msg.contains("resync"),
        "a step in flight is not a lost head: {msg}"
    );
    p.a.enter();
    assert!(
        !cdb::cert_resync_blocks_send(&rel).expect("resync state"),
        "the relationship is not marked for resync"
    );
    assert_eq!(p.a.era_balance(), whole_era(1_000) - 10, "no second debit");

    p.nodes.take_spool_writes(&down).await;
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    p.a.enter();
    assert_eq!(
        proposal_statuses(&rel),
        vec![cdb::PROPOSAL_FINALIZED.to_string()],
        "final once the quorum took it"
    );
    assert!(!gate_present(&p.b), "the gate cleared at delivery");
    assert_eq!(
        outbox_statuses(&rel),
        vec![cdb::OUTBOX_GC_PENDING.to_string()]
    );
    let ok = p.a.send(&p.b, 1).await;
    assert!(ok.success, "{:?}", ok.error_message);
    // The second rides the route of the tip the first one made: B reads it
    // on the sync after the one that applied the first.
    for _ in 0..2 {
        let b_sync = p.b.sync().await;
        assert!(b_sync.success, "{:?}", b_sync.errors);
    }
    assert_eq!(p.b.era_balance(), 11, "B applied both, once each");
}

// =====================================================================
// R4 — CALIBRATION IS NOT A RELEASE. With A's send left to the re-drive,
// asking the calibration route what it can observe, twice, clears nothing:
// only the delivery to a quorum does.
// =====================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn r4_calibration_cannot_release_the_sender_gate() {
    let p = Pair::boot(1_000, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    let down = crate::economic_fixtures::members_to_break_quorum();
    p.nodes.refuse_spool_writes(&down).await;
    let sent = p.a.send(&p.b, 10).await;
    let said = crate::test_support::two_device::committed_send_message(&sent);
    assert!(p.a.send_left_to_the_redrive(&p.b), "{said}");

    p.a.enter();
    for _ in 0..2 {
        let calibrated =
            p.a.router()
                .calibrate_local_relationship_send_status(&p.b.device_id)
                .await;
        assert!(gate_present(&p.b), "calibration must not clear the gate");
        assert!(!calibrated.send_ready, "{calibrated:?}");
    }
    assert_ne!(
        proposal_statuses(&rel),
        vec![cdb::PROPOSAL_FINALIZED.to_string()]
    );

    p.nodes.take_spool_writes(&down).await;
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    p.a.enter();
    assert!(!gate_present(&p.b), "the delivery cleared it");
    assert_eq!(
        proposal_statuses(&rel),
        vec![cdb::PROPOSAL_FINALIZED.to_string()]
    );
}

// =====================================================================
// R9 — RELATIONSHIP-LOCAL, NEVER WALLET-GLOBAL. A's gate toward B, armed by
// a send left to the re-drive, leaves A↔C and B↔C free. (Mutation: make the
// gate's status wallet-global → red.)
// =====================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn r9_the_gate_is_relationship_local() {
    let p = Pair::boot(1_000, 500).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    // Value moves only on an established relationship (DSM Amendment A33).
    for (x, y) in [(&p.a, &c), (&p.b, &c)] {
        x.add_and_establish(y).await;
        y.add_and_establish(x).await;
    }
    let c_sync = c.sync().await;
    assert!(c_sync.success, "{:?}", c_sync.errors);

    let down = crate::economic_fixtures::members_to_break_quorum();
    p.nodes.refuse_spool_writes(&down).await;
    let sent = p.a.send(&p.b, 10).await;
    let said = crate::test_support::two_device::committed_send_message(&sent);
    assert!(p.a.send_left_to_the_redrive(&p.b), "{said}");
    p.a.enter();
    assert!(gate_present(&p.b), "A's gate toward B is armed");
    assert!(!send_status(&p.b).send_ready, "A is blocked toward B");
    assert!(send_status(&c).send_ready, "A is free toward C");
    p.b.enter();
    assert!(send_status(&c).send_ready, "B is free toward C");

    p.nodes.take_spool_writes(&down).await;
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    p.a.enter();
    assert!(!gate_present(&p.b), "A's send to B is final once delivered");
    generation(&p.a, &c, 3).await;
    generation(&p.b, &c, 2).await;
    assert_eq!(c.era_balance(), 5);
}

/// A delivered step is not a lost head. A's first transfer is signed with a
/// per-step EK that waits, pending, until the step is final; the delivery
/// that makes it final promotes it to A's Local head in the same
/// transaction. A second send right after the first chains from that key —
/// the relationship is never marked as needing a cert-chain resync, which
/// would block it until a joint resync — and B applies both, once each.
/// (Mutation: leave the pending key unpromoted at delivery → the second send
/// finds no Local head, marks a resync and this goes red.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_send_right_after_a_delivered_step_chains_from_its_key_never_marked_for_resync() {
    let p = Pair::boot(1_000, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);

    let next = p.a.send(&p.b, 1).await;
    assert!(next.success, "{:?}", next.error_message);
    p.a.enter();
    assert!(
        !cdb::cert_resync_blocks_send(&rel).expect("resync state"),
        "the relationship is not marked for resync"
    );
    assert_eq!(
        proposal_statuses(&rel),
        vec![cdb::PROPOSAL_FINALIZED.to_string(); 2],
        "both sends final on delivery"
    );
    assert_eq!(
        p.a.era_balance(),
        whole_era(1_000) - 11,
        "each debited once"
    );

    // The second rides the route of the tip the first one made: B reads it
    // on the sync after the one that applied the first.
    for _ in 0..2 {
        let b_sync = p.b.sync().await;
        assert!(b_sync.success, "{:?}", b_sync.errors);
    }
    assert_eq!(p.b.era_balance(), 11, "B applied both, once each");
    p.b.enter();
    assert_eq!(rows_for_relationship("canonical_apply_identity", &rel), 2);
}

// =====================================================================
// THE HARNESS HOLDS THE BACKGROUND POLLER OFF. A test once failed on CI when
// the process's background poller — started by an earlier test's send, woken
// by a calibration's `resume_poller` — ran a sync of A between A's own sync
// and the read of the state it left, and collected A's outbox row
// (gc_pending → complete).
// =====================================================================
/// While a pair lives, a wake of the background poller starts no sync: the
/// send's wake and a wake inside the window after A's send are deferred, and
/// the state A's send left is the state read. Released, the deferred start
/// runs: the poller's first cycle syncs the entered device and collects the
/// row — the wake was deferred, not lost.
/// MUTATION CONTROL: letting `start_poller` run while the hold stands turns
/// this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn the_harness_defers_the_background_poller_while_a_pair_lives() {
    use crate::sdk::inbox_poller::{
        poller_running, poller_start_deferred, poller_stopping, put_back_the_stop, resume_poller,
        stop_poller_and_wait, POLLER_CYCLE_DONE,
    };
    let stopping_before = poller_stopping();
    let mut p = Pair::boot(1_000, 0).await;
    let rel = p.a.rel_key_with(&p.b);
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    assert!(
        !poller_running() && poller_start_deferred(),
        "the send's wake started a poller while the pair lives"
    );
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    p.a.enter();
    assert_eq!(
        outbox_statuses(&rel),
        vec![cdb::OUTBOX_GC_PENDING.to_string()]
    );

    // The wake a calibration issues, in the window between A's send and the
    // read of the state it left.
    resume_poller();
    assert!(!poller_running(), "a poller started inside the window");
    assert_eq!(
        outbox_statuses(&rel),
        vec![cdb::OUTBOX_GC_PENDING.to_string()],
        "a sync entered the window"
    );

    // Released, the deferred start runs; its first cycle syncs A (entered)
    // and collects the row.
    let cycle = POLLER_CYCLE_DONE.notified();
    tokio::pin!(cycle);
    cycle.as_mut().enable();
    p.release_background_poller();
    assert!(poller_running(), "the deferred start was lost");
    tokio::time::timeout(std::time::Duration::from_secs(60), cycle)
        .await
        .expect("the released poller's first cycle");
    stop_poller_and_wait().expect("the released poller stops");
    put_back_the_stop(stopping_before);
    p.a.enter();
    assert_eq!(
        outbox_statuses(&rel),
        vec![cdb::OUTBOX_COMPLETE.to_string()],
        "the released poller's sync did not collect the row"
    );
}

/// Two online sends that cross both settle (owner ruling, 2026-10-29: "both
/// settle"). A sends to B and B sends to A, each before either device sees
/// the other's transfer: every spool has failed, so neither preflight pulls
/// anything and each send's delivery is left to the re-drive. Each transfer
/// consumes its own sender's parent. Once the spools serve again, each
/// re-drive delivers its send — final at its sender, its gate released —
/// and both transfers apply; each balance moved by both amounts, both
/// devices hold one relationship tip, and the relationship takes the next
/// transfer in each direction. (The defect this pins: both transfers applied
/// and neither side's step settled, so the relationship took no further
/// step, online or offline.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn two_online_sends_that_cross_both_settle_and_the_relationship_moves_on() {
    let p = Pair::boot(1_000, 1_000).await;
    let rel = p.a.rel_key_with(&p.b);
    let members = crate::economic_fixtures::canonical_member_ids();
    let (a0, b0) = (p.a.era_balance(), p.b.era_balance());

    p.nodes.refuse_spool_writes(&members).await;
    for (from, to, amount) in [(&p.a, &p.b, 10), (&p.b, &p.a, 7)] {
        let sent = from.send(to, amount).await;
        let said = crate::test_support::two_device::committed_send_message(&sent);
        assert!(
            from.send_left_to_the_redrive(to),
            "{}: debited, its delivery left to the re-drive: {said}",
            from.slot
        );
    }
    p.nodes.take_spool_writes(&members).await;

    let mut rounds = 0;
    loop {
        let a_sync = p.a.sync().await;
        let b_sync = p.b.sync().await;
        if crossing_settled(&p, &rel) {
            break;
        }
        rounds += 1;
        assert!(
            rounds < 6,
            "the crossing did not settle: A {:?}; B {:?}",
            a_sync.errors,
            b_sync.errors
        );
    }

    assert_eq!(p.a.era_balance(), a0 - 10 + 7, "A paid 10 and was paid 7");
    assert_eq!(p.b.era_balance(), b0 + 10 - 7, "B was paid 10 and paid 7");
    let mut tips = Vec::new();
    for (me, peer) in [(&p.a, &p.b), (&p.b, &p.a)] {
        me.enter();
        assert_eq!(
            proposal_statuses(&rel),
            vec![cdb::PROPOSAL_FINALIZED.to_string()],
            "{}'s send finalized",
            me.slot
        );
        assert_eq!(
            rows_for_relationship("canonical_apply_identity", &rel),
            1,
            "{} applied the crossing transfer once",
            me.slot
        );
        assert!(send_status(peer).send_ready, "{} is send-ready", me.slot);
        tips.push(
            cdb::get_contact_chain_tip(&peer.device_id)
                .expect("read the tip")
                .expect("the peer is a contact"),
        );
    }
    assert_eq!(tips[0], tips[1], "both devices hold one relationship tip");

    generation(&p.a, &p.b, 5).await;
    generation(&p.b, &p.a, 3).await;
}

// =====================================================================
// CROSSING SENDS (owner ruling, 2026-10-29: "both settle") — adversarial.
// Each test crosses two online sends as the permanent crossing test does,
// then disturbs the settlement one way, and requires both to settle exactly
// once.
// =====================================================================

/// A sends `a_amount` to B and B sends `b_amount` to A while every spool
/// refuses new entries, so each preflight reads its inboxes and finds nothing
/// of the other's transfer; the spools take entries again on return.
async fn crossed(p: &Pair, a_amount: u64, b_amount: u64) {
    let members = crate::economic_fixtures::canonical_member_ids();
    p.nodes.refuse_spool_writes(&members).await;
    for (from, to, amount) in [(&p.a, &p.b, a_amount), (&p.b, &p.a, b_amount)] {
        let sent = from.send(to, amount).await;
        let said = crate::test_support::two_device::committed_send_message(&sent);
        assert!(
            from.send_left_to_the_redrive(to),
            "{}: debited, its delivery left to the re-drive: {said}",
            from.slot
        );
    }
    p.nodes.take_spool_writes(&members).await;
}

/// Whether both of the crossing's sends are final at their senders, with
/// their gates released, and each device applied the other's transfer.
fn crossing_settled(p: &Pair, rel: &[u8; 32]) -> bool {
    [(&p.a, &p.b), (&p.b, &p.a)].iter().all(|(me, peer)| {
        me.enter();
        !gate_present(peer)
            && proposal_statuses(rel) == vec![cdb::PROPOSAL_FINALIZED.to_string()]
            && rows_for_relationship("canonical_apply_identity", rel) == 1
    })
}

/// B's send waits undelivered while A sends twice, each final at its delivery:
/// B's transfer was composed two tips behind A's. All three still apply, once
/// each, and the relationship moves on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_send_that_crosses_two_final_sends_still_settles() {
    let p = Pair::boot(1_000, 1_000).await;
    let members = crate::economic_fixtures::canonical_member_ids();
    let (a0, b0) = (p.a.era_balance(), p.b.era_balance());

    p.nodes.refuse_spool_writes(&members).await;
    let sent = p.b.send(&p.a, 7).await;
    let said = crate::test_support::two_device::committed_send_message(&sent);
    assert!(p.b.send_left_to_the_redrive(&p.a), "{said}");
    p.nodes.take_spool_writes(&members).await;

    for amount in [10, 20] {
        let sent = p.a.send(&p.b, amount).await;
        assert!(sent.success, "{:?}", sent.error_message);
    }
    let mut said = Vec::new();
    for _ in 0..6 {
        let b = p.b.sync().await;
        let a = p.a.sync().await;
        said.push((a.errors, b.errors));
    }
    assert_eq!(
        (p.a.era_balance(), p.b.era_balance()),
        (a0 - 30 + 7, b0 + 30 - 7),
        "all three applied once each: {said:?}"
    );
    for (me, peer) in [(&p.a, &p.b), (&p.b, &p.a)] {
        me.enter();
        assert_eq!(
            cdb::relationship_slots::open_step_parents(&peer.device_id).expect("the steps to read"),
            Vec::<[u8; 32]>::new(),
            "{} has read every step it moved past",
            me.slot
        );
    }
    generation(&p.a, &p.b, 5).await;
    generation(&p.b, &p.a, 3).await;
}

/// A pays B three times before B reads once: each is final at delivery, and
/// B takes them in their order, the later ones waiting on the spool for the
/// one before. None is passed over. (Mutation: judge a later payment's key
/// against the head before the first → it is passed over for good.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn payments_sent_before_the_receiver_reads_are_each_credited_in_order() {
    let p = Pair::boot(1_000, 0).await;
    let (a0, b0) = (p.a.era_balance(), p.b.era_balance());
    for amount in [10, 20, 30] {
        let sent = p.a.send(&p.b, amount).await;
        assert!(sent.success, "{:?}", sent.error_message);
    }
    assert_eq!(p.a.era_balance(), a0 - 60, "each is final at A");
    let mut credited = Vec::new();
    for _ in 0..3 {
        let synced = p.b.sync().await;
        assert!(synced.success, "{:?}", synced.errors);
        credited.push(p.b.era_balance() - b0);
    }
    assert_eq!(credited, vec![10, 30, 60], "one step a read, in order");
}

/// A send whose inbox could not be read is refused before anything is debited
/// (owner, 2026-12-21: "you sync, and you can't be behind people"), and goes
/// once the members answer again. (Mutation: send past an incomplete preflight
/// sync → red.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_send_that_could_not_catch_up_is_refused_with_nothing_debited() {
    let p = Pair::boot(1_000, 0).await;
    let before = p.a.era_balance();
    let down = crate::economic_fixtures::members_to_break_quorum();
    p.nodes.fail_spools(&down).await;
    let refused = p.a.send(&p.b, 10).await;
    assert!(!refused.success, "sent without having caught up");
    let why = refused.error_message.expect("a refusal says why");
    assert!(why.contains("could not catch up first"), "{why}");
    p.a.enter();
    assert!(!gate_present(&p.b), "no gate was armed");
    assert!(!p.a.admission_held(), "nothing was staged");
    assert_eq!(p.a.era_balance(), before, "nothing was debited");

    p.nodes.restore_spools(&down).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    assert_eq!(p.a.era_balance(), before - 10);
}

/// A slot A took for a step it never made holds nobody up: B's payment takes
/// the next slot, A moves past its own empty step and reads B's payment, and
/// the relationship goes on both ways. (Mutation: `follow` leaving this
/// device's own abandoned step in place → A never reads the payment.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_slot_taken_for_a_step_never_made_holds_nobody_up() {
    let p = Pair::boot(1_000, 1_000).await;
    let before = p.a.era_balance();
    p.a.enter();
    let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
        .expect("the pinned set");
    let tip = cdb::get_contact_chain_tip(&p.b.device_id)
        .expect("read the tip")
        .expect("B is a contact");
    crate::sdk::relationship_slot::take_for_step(&set, &p.b.device_id, &tip, &[0x5A; 32])
        .await
        .expect("A takes the slot");

    let sent = p.b.send(&p.a, 7).await;
    assert!(sent.success, "B waits for nobody: {:?}", sent.error_message);
    let mut said = Vec::new();
    for _ in 0..3 {
        said.push(p.a.sync().await.errors);
    }
    assert_eq!(
        p.a.era_balance(),
        before + 7,
        "A read the payment: {said:?}"
    );
    generation(&p.a, &p.b, 3).await;
    generation(&p.b, &p.a, 2).await;
}

/// Syncs `first` then `second`, round after round, until the crossing settles.
async fn settle(p: &Pair, rel: &[u8; 32], first: &TestDevice, second: &TestDevice) {
    for round in 0..8 {
        let one = first.sync().await;
        let two = second.sync().await;
        if crossing_settled(p, rel) {
            return;
        }
        assert!(
            round < 7,
            "the crossing did not settle: {} {:?}; {} {:?}",
            first.slot,
            one.errors,
            second.slot,
            two.errors
        );
    }
}

/// Both sends settled exactly once: each balance moved by both amounts, each
/// device holds one finalized send and one applied transfer, both hold one
/// relationship tip, and both are send-ready.
fn assert_crossing_settled(p: &Pair, rel: &[u8; 32], before: (u64, u64), amounts: (u64, u64)) {
    assert_eq!(
        p.a.era_balance(),
        before.0 - amounts.0 + amounts.1,
        "A's balance"
    );
    assert_eq!(
        p.b.era_balance(),
        before.1 + amounts.0 - amounts.1,
        "B's balance"
    );
    let mut tips = Vec::new();
    for (me, peer) in [(&p.a, &p.b), (&p.b, &p.a)] {
        me.enter();
        assert_eq!(
            proposal_statuses(rel),
            vec![cdb::PROPOSAL_FINALIZED.to_string()],
            "{}'s send finalized once",
            me.slot
        );
        assert_eq!(
            rows_for_relationship("canonical_apply_identity", rel),
            1,
            "{} applied the crossing transfer once",
            me.slot
        );
        assert!(send_status(peer).send_ready, "{} is send-ready", me.slot);
        tips.push(
            cdb::get_contact_chain_tip(&peer.device_id)
                .expect("read the tip")
                .expect("the peer is a contact"),
        );
    }
    assert_eq!(tips[0], tips[1], "both devices hold one relationship tip");
}

/// Every copy of a transfer half and an evidence half one device's polls
/// have read, each kept once by the id the spool holds it by.
#[derive(Default)]
struct Copies {
    transfers: Vec<crate::sdk::b0x_sdk::B0xEntry>,
    evidence: Vec<(crate::sdk::b0x_sdk::EvidenceArtifact, String)>,
}

impl Copies {
    /// Keep what `me`'s poll would read now.
    async fn read(&mut self, me: &TestDevice, p: &Pair) {
        let arrived = crate::test_support::arrivals::arrivals_for(me, &p.fleet).await;
        for transfer in arrived.transfers {
            if self
                .transfers
                .iter()
                .all(|kept| kept.transaction_id != transfer.transaction_id)
            {
                self.transfers.push(transfer);
            }
        }
        for (artifact, route) in arrived.evidence {
            if self
                .evidence
                .iter()
                .all(|(kept, _)| kept.message_id != artifact.message_id)
            {
                self.evidence.push((artifact, route));
            }
        }
    }

    /// Deliver every kept copy to `me` again through its own boundary — each
    /// half into its ingestion — as a network that repeats itself does.
    fn deliver_again(&self, me: &TestDevice) {
        use crate::handlers::recipient_dispatch::{ingest_evidence_half, ingest_transfer_half};
        me.enter();
        for transfer in &self.transfers {
            if let Err(e) = ingest_transfer_half(
                &transfer.transfer_wire_bytes,
                &transfer.sender_device_id,
                &transfer.inbox_key,
                &transfer.transaction_id,
            ) {
                panic!("{}: a transfer copy failed the device: {e}", me.slot);
            }
        }
        for (artifact, route) in &self.evidence {
            if let Err(e) = ingest_evidence_half(
                &artifact.evidence.full_receipt_bytes,
                route,
                &artifact.message_id,
            ) {
                panic!("{}: an evidence copy failed the device: {e}", me.slot);
            }
        }
    }
}

/// Reversed delivery order and copies: B, not A, syncs first in every round,
/// so each device meets the other's transfer in the other order. Before each sync the device's arrivals are kept, and
/// after it every copy kept so far is delivered to it again — mid-settlement,
/// while its reconciliation is under way — and once more after the crossing
/// settles, followed by two more rounds of syncs. Nothing moves twice: each
/// balance moves by both amounts once, each device applies one transfer and
/// finalizes one send.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn crossing_sends_settle_in_the_reversed_order_and_their_copies_change_nothing() {
    let p = Pair::boot(1_000, 1_000).await;
    let rel = p.a.rel_key_with(&p.b);
    let before = (p.a.era_balance(), p.b.era_balance());
    crossed(&p, 10, 7).await;
    let mut copies = [Copies::default(), Copies::default()];
    for round in 0..8 {
        let mut errors = Vec::new();
        for (kept, me) in copies.iter_mut().zip([&p.b, &p.a]) {
            kept.read(me, &p).await;
            let synced = me.sync().await;
            errors.push((me.slot, synced.errors));
            kept.deliver_again(me);
        }
        if crossing_settled(&p, &rel) {
            break;
        }
        assert!(round < 7, "the crossing did not settle: {errors:?}");
    }
    assert_crossing_settled(&p, &rel, before, (10, 7));
    for (kept, me) in copies.iter().zip([&p.b, &p.a]) {
        assert!(
            !kept.transfers.is_empty() && !kept.evidence.is_empty(),
            "{}: the peer's transfer halves were read and kept",
            me.slot
        );
        kept.deliver_again(me);
    }
    for _ in 0..2 {
        let b_sync = p.b.sync().await;
        let a_sync = p.a.sync().await;
        assert!(
            a_sync.success && b_sync.success,
            "{:?} {:?}",
            a_sync.errors,
            b_sync.errors
        );
    }
    assert_crossing_settled(&p, &rel, before, (10, 7));
}

/// Members lost mid-settlement: while B applies A's transfer, enough members'
/// spools fail that B's sync reaches no quorum; while A applies B's, the
/// same. Once the members serve, both sends settle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn crossing_sends_settle_when_their_acknowledgments_are_lost_and_sent_again() {
    let p = Pair::boot(1_000, 1_000).await;
    let rel = p.a.rel_key_with(&p.b);
    let before = (p.a.era_balance(), p.b.era_balance());
    crossed(&p, 10, 7).await;
    // Each device's re-drive delivers its own transfer.
    for device in [&p.a, &p.b] {
        let sync = device.sync().await;
        assert!(sync.success, "{}: {:?}", device.slot, sync.errors);
    }
    let breaking = crate::economic_fixtures::members_to_break_quorum();
    for device in [&p.b, &p.a] {
        p.nodes.fail_spools(&breaking).await;
        // The transfer is read from the members still serving; the
        // acknowledgment reaches no quorum.
        let sync = device.sync().await;
        assert_incomplete(&sync);
        p.nodes.restore_spools(&breaking).await;
        device.enter();
        assert_eq!(
            rows_for_relationship("canonical_apply_identity", &rel),
            1,
            "{} applied the crossing transfer",
            device.slot
        );
    }
    settle(&p, &rel, &p.a, &p.b).await;
    assert_crossing_settled(&p, &rel, before, (10, 7));
}

/// A restart during reconciliation: after B has applied A's transfer and
/// before A has applied B's, B restarts — a new router over its own database
/// — and the settlement goes on from what it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn crossing_sends_settle_across_a_restart_mid_reconciliation() {
    let mut p = Pair::boot(1_000, 1_000).await;
    let rel = p.a.rel_key_with(&p.b);
    let before = (p.a.era_balance(), p.b.era_balance());
    crossed(&p, 10, 7).await;
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    let b_sync = p.b.sync().await;
    assert!(b_sync.success, "{:?}", b_sync.errors);
    p.b.enter();
    assert_eq!(rows_for_relationship("canonical_apply_identity", &rel), 1);
    p.a.enter();
    assert_eq!(
        rows_for_relationship("canonical_apply_identity", &rel),
        0,
        "A has not applied B's transfer yet"
    );

    p.b.boot(&p.fleet).await;
    settle(&p, &rel, &p.a, &p.b).await;
    assert_crossing_settled(&p, &rel, before, (10, 7));
    generation(&p.a, &p.b, 5).await;
}

/// A send `device` froze for `rel` and could not deliver: its transfer
/// request and evidence half as the recipient would read them, with the ids
/// and route they were frozen under, and the parent it consumed.
struct FrozenSend {
    transfer: Vec<u8>,
    route: String,
    message_id: String,
    receipt: Vec<u8>,
    evidence_id: String,
    parent: [u8; 32],
}

/// What a copy of `device` running other software can post (DSM Amendment
/// A45): the transfer and evidence halves of its staged payment, built and
/// signed with the device's own keys by the SDK's one producer
/// (`payment_finalization::finalized_send`) over the step its head takes,
/// without the admission the wallet waits for. The wallet itself builds them
/// only once its position is final; a copy's position is lost, so its wallet
/// never does. Opened with `recipient`'s key.
fn forged_send(device: &TestDevice, recipient: &TestDevice) -> FrozenSend {
    device.enter();
    let head = device
        .router()
        .core_sdk
        .device_head()
        .expect("the copy's head");
    let devid = head.devid();
    let staged = cdb::staged_advance::get(&devid)
        .expect("read the copy's staged payment")
        .expect("the copy's payment is staged");
    let step = head
        .with_pending_economic_admission(None)
        .advance(
            staged.candidate.rel_key,
            staged.candidate.counterparty_devid,
            staged.candidate.operation.clone(),
            &staged.deltas,
            None,
        )
        .expect("the copy's software takes the staged step");
    let send = crate::sdk::payment_finalization::finalized_send(&step, &staged, devid)
        .expect("and builds and signs its send");
    let evidence = send
        .extra_artifacts
        .iter()
        .find(|a| a.role == dsm::crypto::spool_address::ArtifactRole::EvidenceA)
        .expect("the send's evidence half");
    opened(
        recipient,
        &send.outbox_record.envelope_bytes,
        send.outbox_record.routing_address.clone(),
        send.outbox_record.submission_id.clone(),
        send.outbox_record.canonical_parent,
        &evidence.envelope_bytes,
        evidence.submission_id.clone(),
    )
}

/// A send's frozen transfer and evidence envelopes, opened with `recipient`'s
/// key where they are sealed to it.
fn opened(
    recipient: &TestDevice,
    envelope: &[u8],
    route: String,
    message_id: String,
    parent: [u8; 32],
    evidence_envelope: &[u8],
    evidence_id: String,
) -> FrozenSend {
    recipient.enter();
    let body = |bytes: &[u8]| -> Vec<u8> {
        let outer = dsm::envelope::from_canonical_bytes(bytes).expect("a frozen envelope");
        let inner = match outer.payload {
            Some(generated::envelope::Payload::Sealed(_)) => crate::sdk::b0x_sdk::open_sealed(
                &crate::sdk::b0x_sdk::local_kyber_secret().expect("the recipient's key"),
                &outer,
            )
            .expect("the recipient opens it"),
            _ => outer,
        };
        let Some(generated::envelope::Payload::UniversalTx(tx)) = inner.payload else {
            panic!("a frozen send carries a UniversalTx");
        };
        tx.ops
            .into_iter()
            .find_map(|op| match op.kind {
                Some(generated::universal_op::Kind::Invoke(invoke)) => {
                    invoke.args.map(|args| args.body)
                }
                _ => None,
            })
            .expect("an invoke with its request")
    };
    let receipt = generated::ReceiptEvidenceA::decode(body(evidence_envelope).as_slice())
        .expect("the evidence half")
        .full_receipt_bytes;
    FrozenSend {
        transfer: body(envelope),
        route,
        message_id,
        receipt,
        evidence_id,
        parent,
    }
}

/// Conflicting transfers from one parent: A's device is copied before it
/// sends, and while A's transfer crosses B's, the copy sends B another
/// transfer from the same parent. The copy's own wallet cannot deliver it —
/// its economic admission finds the position A's send holds — so the copy's
/// frozen transfer and evidence are handed to B's ingestion directly, as a
/// copy running other software can post them. B applies exactly one transfer
/// from that parent — A's — and never the copy's; A's and B's crossing sends
/// settle, and B is credited A's amount once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_second_transfer_from_the_same_parent_never_applies_beside_a_crossing() {
    let p = Pair::boot(1_000, 1_000).await;
    let rel = p.a.rel_key_with(&p.b);
    let before = (p.a.era_balance(), p.b.era_balance());
    let mut copy = p.a.backed_up_into("A_COPY");
    crossed(&p, 10, 7).await;
    // A's transfer reaches the members first.
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    // The copy sends from the parent A sent from, before it can see B's
    // transfer: its spools have failed, as A's had.
    copy.boot(&p.fleet).await;
    let members = crate::economic_fixtures::canonical_member_ids();
    p.nodes.refuse_spool_writes(&members).await;
    // The copy's payment is staged and its admission held (DSM Amendment
    // A45): too few members take its admission's objects while it sends, so
    // it never comes to read who holds the position.
    let down = crate::economic_fixtures::members_to_break_quorum();
    p.nodes.refuse_object_writes(&down).await;
    let forked = copy.send(&p.b, 4).await;
    let fork = forged_send(&copy, &p.b);
    p.nodes.accept_object_writes(&down).await;
    p.nodes.take_spool_writes(&members).await;
    // The copy's own admission finds the position held: its payment is
    // discarded, and the send's row says why.
    copy.enter();
    let pending = copy
        .router()
        .core_sdk
        .device_head()
        .expect("the copy's head")
        .pending_economic_admission()
        .cloned()
        .expect("the copy's admission is held");
    let lost = crate::sdk::economic_admission_flow::resume_pending_admission(
        &copy.router().core_sdk,
        crate::economic_fixtures::NETWORK,
        pending,
    )
    .await;
    match lost {
        Ok(_) => panic!("the copy's admission cannot land"),
        Err(e) => assert!(
            e.to_string().contains("held by"),
            "the copy's admission finds its position held: {e}"
        ),
    }
    let stopped = copy.failed_send_reason();
    assert!(
        stopped
            .as_deref()
            .is_some_and(|e| e.contains("held by another root claim")),
        "the copy's admission finds A's position held: {stopped:?} (answered {:?})",
        forked.error_message
    );
    let a_b32 = crate::util::text_id::encode_base32_crockford(&p.a.device_id);
    p.b.enter();
    let transfer = crate::handlers::recipient_dispatch::ingest_transfer_half(
        &fork.transfer,
        &a_b32,
        &fork.route,
        &fork.message_id,
    )
    .expect("B reads the copy's transfer");
    let evidence = crate::handlers::recipient_dispatch::ingest_evidence_half(
        &fork.receipt,
        &fork.route,
        &fork.evidence_id,
    )
    .expect("B reads the copy's evidence");
    // Both halves verify under A's key and are staged; staging executes nothing.
    for (half, outcome) in [("transfer", &transfer), ("evidence", &evidence)] {
        assert!(
            matches!(
                outcome.ingested,
                crate::handlers::recipient_dispatch::Ingested::Staged
            ),
            "the copy's {half} half is staged: {outcome:?}"
        );
    }

    settle(&p, &rel, &p.a, &p.b).await;
    p.b.enter();
    assert_eq!(
        applied_signed_parents(&rel).first(),
        Some(&fork.parent),
        "the copy's transfer consumes the parent A's applied transfer consumed"
    );
    assert_eq!(
        p.a.era_balance(),
        before.0 - 10 + 7,
        "A paid 10 and was paid 7"
    );
    assert_eq!(
        p.b.era_balance(),
        before.1 + 10 - 7,
        "B credited A's amount once, never the copy's"
    );
    p.b.enter();
    assert_eq!(
        applied_signed_parents(&rel).len(),
        1,
        "B applied one transfer from A's parent"
    );
    for me in [&p.a, &p.b] {
        me.enter();
        assert_eq!(
            proposal_statuses(&rel),
            vec![cdb::PROPOSAL_FINALIZED.to_string()],
            "{}'s crossing send finalized",
            me.slot
        );
    }
    // The copy's staged transfer holds nothing: B is send-ready toward A and
    // the relationship carries the next transfer each way.
    p.b.enter();
    assert!(send_status(&p.a).send_ready, "B is send-ready toward A");
    generation(&p.b, &p.a, 3).await;
    generation(&p.a, &p.b, 2).await;
}

/// A lone transfer half from a copy: as above, but the copy posts only its
/// transfer, never the evidence that would bind it to a step. Staged and
/// unbound, it waits on a receipt that will not come, and it holds nothing
/// from the moment it is staged: without a receipt no signed parent says
/// which step it is. It was made on the tip B still holds, so a barrier
/// reading the projection would hold it. B is send-ready toward A after the
/// crossing, and the relationship carries the next transfer each way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_lone_transfer_half_from_a_copy_holds_nothing() {
    let p = Pair::boot(1_000, 1_000).await;
    let rel = p.a.rel_key_with(&p.b);
    let before = (p.a.era_balance(), p.b.era_balance());
    let mut copy = p.a.backed_up_into("A_COPY");
    crossed(&p, 10, 7).await;
    let a_sync = p.a.sync().await;
    assert!(a_sync.success, "{:?}", a_sync.errors);
    copy.boot(&p.fleet).await;
    let members = crate::economic_fixtures::canonical_member_ids();
    p.nodes.refuse_spool_writes(&members).await;
    // The copy's payment is staged and its admission held (DSM Amendment
    // A45): too few members take its admission's objects while it sends, so
    // it never comes to read who holds the position.
    let down = crate::economic_fixtures::members_to_break_quorum();
    p.nodes.refuse_object_writes(&down).await;
    let forked = copy.send(&p.b, 4).await;
    let fork = forged_send(&copy, &p.b);
    p.nodes.accept_object_writes(&down).await;
    p.nodes.take_spool_writes(&members).await;
    // The copy's own admission finds the position held: its payment is
    // discarded, and the send's row says why.
    copy.enter();
    let pending = copy
        .router()
        .core_sdk
        .device_head()
        .expect("the copy's head")
        .pending_economic_admission()
        .cloned()
        .expect("the copy's admission is held");
    let lost = crate::sdk::economic_admission_flow::resume_pending_admission(
        &copy.router().core_sdk,
        crate::economic_fixtures::NETWORK,
        pending,
    )
    .await;
    match lost {
        Ok(_) => panic!("the copy's admission cannot land"),
        Err(e) => assert!(
            e.to_string().contains("held by"),
            "the copy's admission finds its position held: {e}"
        ),
    }
    let stopped = copy.failed_send_reason();
    assert!(
        stopped
            .as_deref()
            .is_some_and(|e| e.contains("held by another root claim")),
        "the copy's admission finds A's position held: {stopped:?} (answered {:?})",
        forked.error_message
    );
    let a_b32 = crate::util::text_id::encode_base32_crockford(&p.a.device_id);
    p.b.enter();
    let transfer = crate::handlers::recipient_dispatch::ingest_transfer_half(
        &fork.transfer,
        &a_b32,
        &fork.route,
        &fork.message_id,
    )
    .expect("B reads the copy's transfer");
    assert!(
        matches!(
            transfer.ingested,
            crate::handlers::recipient_dispatch::Ingested::Staged
        ),
        "the copy's transfer half is staged: {transfer:?}"
    );
    assert!(
        !cdb::recipient_staging::has_undecided_staged_receipt_from(&p.a.device_id)
            .expect("barrier"),
        "the copy's lone transfer half holds nothing"
    );

    settle(&p, &rel, &p.a, &p.b).await;
    assert_crossing_settled(&p, &rel, before, (10, 7));
    generation(&p.b, &p.a, 3).await;
    generation(&p.a, &p.b, 2).await;
}

mod held_admissions;
mod many_devices;
