// SPDX-License-Identifier: Apache-2.0

//! Verification from the receiver's kept state (the owner's ruling of
//! 2026-11-15, specs/README.md; owner paper, Definition 57) on the storage
//! nodes. A receiver keeps each payer's last proven state and checks every
//! step of the payer after it: each at the cell routed from the root the
//! receiver proved before it, validated from that root with the predicate any
//! device runs (DSM Amendment A14). A credit's source is checked the same way,
//! from the state kept of the source. The first check of a payer reads it from
//! its start; every later one reads only the positions since.

use serial_test::serial;

use crate::economic_fixtures::NETWORK;
use crate::storage::client_db;
use crate::test_support::one_device::Device;
use crate::test_support::two_device::{Pair, TestDevice};
use dsm::economic::claim_envelope::RegisteredEconomicClaim;
use dsm::economic::provenance::{PeerLineageFailure, ValidatedPeerTransition};
/// `peer`'s step at `position`, verified one hop by the entered device, as
/// its provenance checks verify it.
async fn verify(
    genesis: [u8; 32],
    devid: [u8; 32],
    position: u64,
) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        use dsm::economic::provenance::ProvenanceResolver;
        let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
        crate::sdk::economic_registers::LiveRegisterResolver {
            set: &set,
            runtime: handle,
            expected_network_id: NETWORK.to_vec(),
            checkpoint: crate::sdk::native_reserve::Checkpoint::Sealed,
        }
        .validated_peer_transition(&genesis, &devid, position)
    })
    .await
    .expect("join")
}

/// The request a member logs for a read of the root cell of
/// `(genesis, devid)` at `position`, routed from `parent_root`.
fn cell_read(
    genesis: &[u8; 32],
    devid: &[u8; 32],
    position: u64,
    parent_root: &[u8; 32],
) -> String {
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let cell = crate::sdk::economic_registers::root_cell(
        &set,
        NETWORK,
        genesis,
        devid,
        position,
        parent_root,
    )
    .expect("the root cell");
    format!(
        "GET /api/v2/cell/{}",
        crate::util::text_id::encode_base32_crockford(cell.routed().key())
    )
}

/// Every request the members were asked since they last forgot.
fn requests(nodes: &crate::test_support::nodes::NodeSet) -> Vec<String> {
    nodes.nodes.iter().flat_map(|n| n.requests()).collect()
}

/// The entered device's admitted root at `position`, and the manifest its
/// frozen claim there names.
fn admitted(position: u64) -> ([u8; 32], [u8; 32]) {
    let root = match client_db::economic_lineage::get_admitted_at(position)
        .expect("admitted history")
        .expect("an admitted position")
    {
        dsm::economic::lineage::AdmittedEconomicPosition::SingleRoot { economic_root, .. } => {
            economic_root
        }
        other => panic!("position {position} is a single-root position, got {other:?}"),
    };
    let (_, claim) = client_db::economic_lineage::get_frozen_root_claim(position)
        .expect("frozen claims")
        .expect("the claim frozen at the position");
    let manifest = match dsm::economic::claim_envelope::decode_registered_economic_claim(&claim)
        .expect("the frozen claim decodes")
    {
        RegisteredEconomicClaim::SingleRoot(claim) => claim.body().admission_manifest_addr,
        RegisteredEconomicClaim::ConditionalSofi(_) => {
            panic!("position {position} is a single-root position")
        }
    };
    (root, manifest)
}

/// C's three-device setup: A and B as a pair, C booted on the same fleet,
/// all three contacts of each other, and C funded.
async fn three_devices() -> (Pair, TestDevice) {
    let p = Pair::boot(100, 0).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    for peer in [&p.a, &p.b] {
        c.add_and_establish(peer).await;
        peer.add_and_establish(&c).await;
    }
    c.fund_admitted(100).await;
    (p, c)
}

/// C pays A `amount`, A takes it in, and the position C admitted the debit
/// at.
async fn c_pays_a(p: &Pair, c: &TestDevice, amount: u64) -> u64 {
    let sent = c.send(&p.a, amount).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let credited = p.a.sync().await;
    assert!(credited.success, "{:?}", credited.errors);
    c.enter();
    client_db::economic_lineage::get_admitted_coordinate()
        .expect("read")
        .expect("C admitted its debit to A")
        .0
}

/// `receiver` takes in what was sent to it: the root cells its resolver was
/// asked for meanwhile, counted by routed key.
async fn accept(receiver: &TestDevice) -> std::collections::HashMap<[u8; 32], usize> {
    crate::sdk::economic_registers::asked_cells::take();
    let received = receiver.sync().await;
    assert!(received.success, "{:?}", received.errors);
    crate::sdk::economic_registers::asked_cells::take()
}

/// How many times the cell `key` was asked for.
fn asks(asked: &std::collections::HashMap<[u8; 32], usize>, key: &[u8; 32]) -> usize {
    asked.get(key).map_or(0, |n| *n)
}

/// `device`'s root register key at `position`: what its resolver is asked
/// for, by unrouted probe and by routed read alike, at that position.
fn key_at(device: &TestDevice, position: u64) -> [u8; 32] {
    dsm::economic::register::economic_root_register_key(
        &device.genesis,
        &device.device_id,
        position,
    )
}

/// The positions of `device`, among `1..=through`, whose register key was
/// asked for, with how many times.
fn positions_asked(
    asked: &std::collections::HashMap<[u8; 32], usize>,
    device: &TestDevice,
    through: u64,
) -> Vec<(u64, usize)> {
    (1..=through)
        .filter_map(|position| {
            let n = asks(asked, &key_at(device, position));
            (n > 0).then_some((position, n))
        })
        .collect()
}

/// A claim whose own witness was built on another root than the one its
/// cell is routed from is never accepted (DSM Amendment A14). A device
/// registers, under its own key, a claim at position 2 that names its first
/// step's manifest, whose witness was built on the activation root, and a
/// root no step of its produced, along the cell routed from its real root at
/// 1. The claim is final there and its signature verifies. Checked one hop,
/// it is not final at the cell routed from the parent its witness names, and
/// its step is not accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_claim_whose_witness_names_another_parent_is_never_accepted() {
    use crate::sdk::economic_registers::{
        register_economic_root, root_claim_settlement, root_cell, RootClaimSettlement,
    };
    let d = Device::funded(0xA8).await;
    let head = d.core().device_head().expect("head");
    let (genesis, devid) = (head.genesis_digest(), head.devid());
    let (first_root, first_manifest) = admitted(1);
    let invented = dsm::crypto::blake3::domain_hash_bytes(
        dsm::common::domain_tags::TAG_DSM_TEST_TIP,
        b"a balance no step of this device produced",
    );
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let profile =
        dsm::economic::register::resolve_root_register_profile(NETWORK).expect("register profile");
    let body = dsm::economic::claim::EconomicRootClaimBody::new(
        genesis,
        devid,
        2,
        invented,
        first_manifest,
        profile.storage_set_id,
        dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
        &crate::sdk::signing_authority::current_public_key().expect("the device's AK"),
        crate::sdk::signing_authority::current_att_a().expect("the device's AttA"),
    )
    .expect("a claim body");
    let claim = dsm::economic::claim_envelope::sign_economic_root_claim(
        &body,
        &crate::sdk::signing_authority::current_secret_key().expect("the device's AK secret"),
    )
    .expect("the device signs its claim");
    let cell = root_cell(&set, NETWORK, &genesis, &devid, 2, &first_root).expect("the cell at 2");
    register_economic_root(&set, &cell, &claim)
        .await
        .expect("the claim is written along its route");
    assert_eq!(
        root_claim_settlement(&set, &cell, &claim)
            .await
            .expect("the cell reads"),
        RootClaimSettlement::Final,
        "the claim holds position 2 along the route from root 1, final"
    );

    crate::sdk::economic_registers::asked_cells::take();
    match verify(genesis, devid, 2).await {
        Err(PeerLineageFailure::Invalid(why)) => assert!(
            why.contains("at 2") && why.contains("does not start from the validated predecessor"),
            "the claim final at the cell after root 1 is validated from root 1, and its \
             witness was not built on it: {why}"
        ),
        other => panic!(
            "a claim whose witness was not built on the root proved before it is never \
             accepted: {other:?}"
        ),
    }
}

/// A claim final only along a route other than its own witness's parent is
/// never accepted (DSM Amendments A14, A28). A pays B, then registers, under
/// its own key, a claim at the next position that is its paying debit again:
/// that step's manifest, whose witness was built on A's root before the
/// payment, and the root the payment produced. The claim sits along the cell
/// routed from A's real root at the paying position, is final there, and its
/// signature verifies. Its parent is the root its own witness names, and at
/// the cell routed from that root it is not final, so the step is not
/// established.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_claim_repeating_the_paying_step_at_the_next_position_is_never_accepted() {
    use crate::sdk::economic_registers::{
        register_economic_root, root_cell, root_claim_settlement, RootClaimSettlement,
    };
    let p = Pair::boot(100, 0).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(&p.a);
    let (paid_root, paid_manifest) = admitted(paid_at);
    let again = paid_at + 1;
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let profile =
        dsm::economic::register::resolve_root_register_profile(NETWORK).expect("register profile");
    let body = dsm::economic::claim::EconomicRootClaimBody::new(
        p.a.genesis,
        p.a.device_id,
        again,
        paid_root,
        paid_manifest,
        profile.storage_set_id,
        dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
        &crate::sdk::signing_authority::current_public_key().expect("A's AK"),
        crate::sdk::signing_authority::current_att_a().expect("A's AttA"),
    )
    .expect("a claim body");
    let claim = dsm::economic::claim_envelope::sign_economic_root_claim(
        &body,
        &crate::sdk::signing_authority::current_secret_key().expect("A's AK secret"),
    )
    .expect("A signs its claim");
    let cell = root_cell(
        &set,
        NETWORK,
        &p.a.genesis,
        &p.a.device_id,
        again,
        &paid_root,
    )
    .expect("the cell after the paying position");
    register_economic_root(&set, &cell, &claim)
        .await
        .expect("the claim is written along its route");
    assert_eq!(
        root_claim_settlement(&set, &cell, &claim)
            .await
            .expect("the cell reads"),
        RootClaimSettlement::Final,
        "the claim holds the next position along the route from A's paying root, final"
    );

    p.b.enter();
    match verify(p.a.genesis, p.a.device_id, again).await {
        Err(PeerLineageFailure::Invalid(why)) => assert!(
            why.contains(&format!("at {again}"))
                && why.contains("does not start from the validated predecessor"),
            "the claim at {again} is validated from A's paying root, and its witness was \
             built on the root before it: {why}"
        ),
        other => panic!(
            "a claim repeating the paying step at the next position is never accepted: \
             {other:?}"
        ),
    }
}

/// `device`'s positions, among `1..=through`, that were read.
fn read_of(
    asked: &std::collections::HashMap<[u8; 32], usize>,
    device: &TestDevice,
    through: u64,
) -> Vec<u64> {
    positions_asked(asked, device, through)
        .into_iter()
        .map(|(position, _)| position)
        .collect()
}

/// `device`'s admitted position, entered.
fn admitted_position(device: &TestDevice) -> u64 {
    device.enter();
    client_db::economic_lineage::get_admitted_coordinate()
        .expect("read")
        .expect("an admitted position")
        .0
}

/// A receiver reads a payer from its start once, then only what is new (the
/// owner's ruling of 2026-11-15). A pays B three times. B's first acceptance
/// reads every position of A up to A's paying one; each later acceptance reads
/// A's new paying position alone, at the same cost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn each_acceptance_reads_the_payer_from_what_the_receiver_kept() {
    let p = Pair::boot(100, 0).await;
    let mut per_acceptance = None;
    for round in 1..=3u64 {
        let sent = p.a.send(&p.b, 5).await;
        assert!(sent.success, "{:?}", sent.error_message);
        p.a.enter();
        let (paid_at, _) = client_db::economic_lineage::get_admitted_coordinate()
            .expect("read")
            .expect("A admitted its debit");
        let asked = accept(&p.b).await;
        assert_eq!(p.b.era_balance(), 5 * round);
        let read = positions_asked(&asked, &p.a, paid_at + 1);
        let expected: Vec<u64> = if round == 1 {
            (1..=paid_at).collect()
        } else {
            vec![paid_at]
        };
        assert_eq!(
            read.iter()
                .map(|(position, _)| *position)
                .collect::<Vec<_>>(),
            expected,
            "acceptance {round} read A from what B kept, up to {paid_at}: {read:?}"
        );
        if round > 1 {
            let cost = read.last().expect("the paying position").1;
            assert_eq!(
                *per_acceptance.get_or_insert(cost),
                cost,
                "acceptance {round} at position {paid_at} cost what the second one did"
            );
        }
    }
}

/// A credit's source is checked from what the receiver kept of it (the owner's
/// ruling of 2026-11-15). C pays A, and A pays B. B, holding nothing of either,
/// reads A from its start, and C from its start up to the step that paid A.
/// Asked again for A's credit step, B reads that step and C's paying step
/// alone: it kept both payers' states.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_credits_source_is_checked_from_what_the_receiver_kept() {
    let (p, c) = three_devices().await;
    let c_paid_at = c_pays_a(&p, &c, 30).await;
    p.a.enter();
    let (a_credited_at, _) = client_db::economic_lineage::get_admitted_coordinate()
        .expect("read")
        .expect("A admitted its credit");
    let sent = p.a.send(&p.b, 20).await;
    assert!(sent.success, "{:?}", sent.error_message);
    p.a.enter();
    let (a_paid_at, _) = client_db::economic_lineage::get_admitted_coordinate()
        .expect("read")
        .expect("A admitted its debit");

    let asked = accept(&p.b).await;
    assert_eq!(p.b.era_balance(), 20);
    assert_eq!(
        positions_asked(&asked, &p.a, a_paid_at + 1)
            .iter()
            .map(|(position, _)| *position)
            .collect::<Vec<_>>(),
        (1..=a_paid_at).collect::<Vec<_>>(),
        "B read A from its start to its paying step"
    );
    assert_eq!(
        positions_asked(&asked, &c, c_paid_at + 1)
            .iter()
            .map(|(position, _)| *position)
            .collect::<Vec<_>>(),
        (1..=c_paid_at).collect::<Vec<_>>(),
        "B read C from its start to the step that paid A"
    );

    p.b.enter();
    crate::sdk::economic_registers::asked_cells::take();
    let credit = verify(p.a.genesis, p.a.device_id, a_credited_at)
        .await
        .expect("A's credit step validates from the state B kept, with its source");
    assert_eq!(credit.validated_root().economic_position(), a_credited_at);
    let asked = crate::sdk::economic_registers::asked_cells::take();
    assert_eq!(
        positions_asked(&asked, &p.a, a_paid_at + 1)
            .iter()
            .map(|(position, _)| *position)
            .collect::<Vec<_>>(),
        vec![a_credited_at],
        "A's credit step alone: B kept A's state before it"
    );
    assert_eq!(
        positions_asked(&asked, &c, c_paid_at + 1)
            .iter()
            .map(|(position, _)| *position)
            .collect::<Vec<_>>(),
        vec![c_paid_at],
        "C's paying step only: B kept C's state before it"
    );
}

/// A contact with a history is walked when it is added (the owner's ruling of
/// 2026-11-15). C is funded before B adds it. B's add walks C to its head and
/// keeps what it proved, so when C pays B, B reads C's paying position alone,
/// and the same when C pays B again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_contact_with_a_history_is_walked_when_it_is_added() {
    let p = Pair::boot(100, 0).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    c.add_and_establish(&p.b).await;
    c.fund_admitted(100).await;
    p.b.add_and_establish(&c).await;

    let sent = c.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(&c);
    let asked = accept(&p.b).await;
    assert_eq!(p.b.era_balance(), 10);
    assert_eq!(
        read_of(&asked, &c, paid_at + 1),
        vec![paid_at],
        "B walked C when it added it, and read C's paying position alone"
    );

    let sent = c.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_again = admitted_position(&c);
    let asked = accept(&p.b).await;
    assert_eq!(p.b.era_balance(), 20);
    assert_eq!(
        read_of(&asked, &c, paid_again + 1),
        vec![paid_again],
        "B read C's new paying position alone"
    );
}

/// The request a member logs for a read of the native reserve's successor
/// cell of `parent`.
fn successor_read(parent: &dsm::economic::native_reserve::NativeReserveState) -> String {
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let members = crate::sdk::storage_set::as_ccb_members(&set).expect("members");
    let cell = dsm::economic::native_reserve::SuccessorCell::of(parent, &members)
        .expect("the successor cell");
    format!(
        "GET /api/v2/cell/{}",
        crate::util::text_id::encode_base32_crockford(cell.routed().key())
    )
}

/// A cell whose value is final holds it for good (storage spec §9, finality
/// 2), so a process reads it from the seats once. The device's claim at its
/// first position and the reserve's first release are final: a second
/// settlement read of the claim, and a second read of the release, ask no
/// member for anything; the answers are the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_final_cell_is_read_from_its_seats_once() {
    use crate::sdk::economic_registers::{root_cell, root_claim_settlement, RootClaimSettlement};
    use crate::sdk::native_reserve::{genesis_state, read_successor};
    use dsm::economic::native_reserve::SuccessorRead;
    let d = Device::funded(0xF5).await;
    crate::sdk::final_reads::forget_everything();
    let head = d.core().device_head().expect("head");
    let (genesis, devid) = (head.genesis_digest(), head.devid());
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let cell = root_cell(
        &set,
        NETWORK,
        &genesis,
        &devid,
        1,
        &dsm::economic::tree::empty_economic_root(),
    )
    .expect("the root cell at 1");
    let (_, claim) = client_db::economic_lineage::get_frozen_root_claim(1)
        .expect("frozen claims")
        .expect("the claim frozen at 1");
    let r0 = genesis_state(NETWORK).expect("R_0");
    let release = |read: &SuccessorRead| match read {
        SuccessorRead::Final { release, child } => (release.envelope_bytes.clone(), *child),
        other => panic!("the reserve's first release is final: {other:?}"),
    };

    for node in &d.nodes.nodes {
        node.forget_requests();
    }
    assert_eq!(
        root_claim_settlement(&set, &cell, &claim)
            .await
            .expect("the cell reads"),
        RootClaimSettlement::Final
    );
    let first = release(&read_successor(&set, &r0).await.expect("the reserve cell"));
    assert!(
        requests(&d.nodes).contains(&successor_read(&r0)),
        "the first reads ask the seats"
    );

    for node in &d.nodes.nodes {
        node.forget_requests();
    }
    assert_eq!(
        root_claim_settlement(&set, &cell, &claim)
            .await
            .expect("the cell reads"),
        RootClaimSettlement::Final
    );
    assert_eq!(
        release(&read_successor(&set, &r0).await.expect("the reserve cell")),
        first
    );
    assert_eq!(
        requests(&d.nodes),
        Vec::<String>::new(),
        "a final cell read again asks no member"
    );
}

/// A faucet claim reads the reserve cell it wins once to learn that it won:
/// the completion proof is built from that reading, and the release is
/// memoised at once, so the claim's own verification of its credit reads
/// neither that cell again nor the head after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_faucet_claim_reads_the_cell_it_won_once() {
    use crate::sdk::native_reserve::{genesis_state, read_successor};
    use dsm::economic::native_reserve::SuccessorRead;
    let d = Device::start(0xF6).await;
    crate::sdk::final_reads::forget_everything();
    for node in &d.nodes.nodes {
        node.forget_requests();
    }
    assert_eq!(
        crate::economic_fixtures::claim_era(&d.router).await,
        1,
        "the claim is economic position 1"
    );
    let asked = requests(&d.nodes);
    let r0 = genesis_state(NETWORK).expect("R_0");
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let r1 = match read_successor(&set, &r0).await.expect("the reserve cell") {
        SuccessorRead::Final { child, .. } => child,
        other => panic!("the claim's release is final: {other:?}"),
    };
    // Two readings over the route's seats — the walk that found the cell
    // open, the read that found the release final — the writer's reads of
    // the leader's log before its put and after it, the second deciding
    // whether another value got there first (MR-STOR-0134, owner ruling 4),
    // and its read of each later seat's log, which bears out the record that
    // seat returned before it is carried (SA-98).
    let won = successor_read(&r0);
    let seats = asked.iter().filter(|r| **r == won).count();
    let members = d.nodes.nodes.len();
    assert!(
        seats <= 2 * members + 2 + (members - 1),
        "the cell the claim won was asked for {seats} times over {members} seats"
    );
    let past = successor_read(&r1);
    assert!(
        !asked.contains(&past),
        "the claim read the reserve's head past its own release"
    );
    assert_eq!(d.era_balance(), crate::economic_fixtures::whole_era(100));
}

/// SA-134. An admission publishes its own evidence and waits on nothing
/// else the device owes the set. Eight unrelated frozen objects older than
/// the claim fill the sweep's batch, and one more is frozen for a storage set
/// no catalog names, so nothing can ever publish it; the claim's own evidence
/// is published by its manifest's key and the claim is admitted in the same
/// pass, beside the object no set takes.
/// MUTATION CONTROL: holding the admission until the device's whole table is
/// `Stored`, as the finish did, leaves the claim held by the object no set
/// takes and turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn an_admission_publishes_its_own_evidence_behind_an_older_backlog() {
    use crate::storage::client_db::frozen_publication_artifact as fpa;
    let d = Device::start(0xF7).await;
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let namespace = dsm::common::domain_tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ;
    let batch = crate::handlers::artifact_republish::ARTIFACT_REPUBLISH_ROWS_PER_POLL;
    let older: Vec<String> = (0..batch)
        .map(|n| {
            let payload = format!("an older object owed to the set, {n}").into_bytes();
            let key = crate::sdk::economic_registers::immutable_object_key(namespace, &payload);
            let binding = client_db::get_connection().expect("the store");
            let conn = match binding.lock() {
                Ok(conn) => conn,
                Err(poisoned) => poisoned.into_inner(),
            };
            fpa::freeze_artifact_with_conn(&conn, &set.id(), &key, &payload, &[0x0D; 32], "older")
                .expect("frozen");
            key
        })
        .collect();
    let stuck = {
        let payload = b"an object owed to a set no catalog names".to_vec();
        let key = crate::sdk::economic_registers::immutable_object_key(namespace, &payload);
        let binding = client_db::get_connection().expect("the store");
        let conn = match binding.lock() {
            Ok(conn) => conn,
            Err(poisoned) => poisoned.into_inner(),
        };
        fpa::freeze_artifact_with_conn(&conn, &[0xEE; 32], &key, &payload, &[0x0E; 32], "stuck")
            .expect("frozen");
        key
    };

    let claimed = crate::sdk::faucet_claim_flow::claim_era_faucet(d.core(), NETWORK)
        .await
        .expect("the claim is admitted in the pass that publishes its evidence");
    assert_eq!(claimed.economic_position, 1);
    assert_eq!(
        u32::try_from(older.len()).expect("a batch of rows"),
        batch,
        "the older objects fill the sweep's batch"
    );
    let row = fpa::get_artifact(&stuck)
        .expect("the store")
        .expect("the row");
    assert_ne!(
        row.state,
        fpa::ArtifactState::Stored,
        "no set takes the object, and the claim was admitted beside it"
    );
}

/// A holdings status checks the holder's root at the proven position one hop,
/// and reads the next root cell on every poll: the proof is current only while
/// that cell is empty, and only a read made now says so (SA-92). A pays B and
/// proves its ERA at the position it reached; B checks the proof three times,
/// as the game's account polls a status. Each poll asks for A at the proven
/// position only, and for no earlier position of A's. The next root cell is
/// read each time. Once A pays C, that cell is taken, and the same proof is no
/// longer current.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_holdings_status_checks_the_root_one_hop_and_reads_the_next_cell_every_time() {
    use crate::sdk::connect::holdings;
    let (p, c) = three_devices().await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    accept(&p.b).await;
    p.a.enter();
    let (proven, root) = client_db::economic_lineage::get_admitted_coordinate()
        .expect("read")
        .expect("A admitted its debit");
    let era = dsm::core::token::builtin_policy_commit_for_token("ERA").expect("ERA policy");
    let proof = holdings::prove(&p.a.router().core_sdk, &[era]).expect("A's proof");
    assert_eq!(proof.position, proven);
    let next_cell = cell_read(&p.a.genesis, &p.a.device_id, proven + 1, &root);

    p.b.enter();
    crate::sdk::economic_registers::asked_cells::take();
    let mut fresh = None;
    for poll in 1..=3u64 {
        for node in &p.nodes.nodes {
            node.forget_requests();
        }
        let verified = holdings::verify(&proof, &p.a.genesis, &p.a.device_id, &[era])
            .await
            .expect("A's proof is current");
        assert_eq!(verified.position, proven);
        if let Some(first) = &fresh {
            assert_eq!(
                &verified, first,
                "a later poll proves what the first proved"
            );
        }
        fresh.get_or_insert(verified);
        let asked = crate::sdk::economic_registers::asked_cells::take();
        assert_eq!(
            read_of(&asked, &p.a, proven),
            vec![proven],
            "poll {poll}: A's root at the proven position is checked one hop"
        );
        assert!(
            requests(&p.nodes).contains(&next_cell),
            "poll {poll}: the next root cell is read again"
        );
    }

    let sent = p.a.send(&c, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    p.b.enter();
    let moved = holdings::verify(&proof, &p.a.genesis, &p.a.device_id, &[era]).await;
    assert!(
        matches!(moved, Err(holdings::Refusal::NotCurrent(..))),
        "the holder moved past the proof: {moved:?}"
    );
}

/// A second claim at a position, final only along the cell routed from a root
/// the receiver never proved there, is never read (the owner's ruling of
/// 2026-11-15). B validates A's paying step. A then registers a second claim at
/// that position, final along the cell routed from the root two positions back.
/// Asked again, B reads A's position at the cell routed from the root it
/// proved before it, and finds A's payment, never the second claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_second_claim_off_the_proved_chain_is_never_read() {
    use crate::sdk::economic_registers::{
        register_economic_root, root_cell, root_claim_settlement, RootClaimSettlement,
    };
    let p = Pair::boot(100, 0).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    p.a.enter();
    let (paid_at, _) = client_db::economic_lineage::get_admitted_coordinate()
        .expect("read")
        .expect("A admitted its debit");
    assert!(paid_at >= 2, "A's paying step follows its funding");

    p.b.enter();
    verify(p.a.genesis, p.a.device_id, paid_at)
        .await
        .expect("A's paying step is valid");

    // A's second claim at its paying position names the manifest of its step
    // before, whose witness was built on the root two positions back, and is
    // final along the cell routed from that root.
    p.a.enter();
    let (_, earlier_manifest) = admitted(paid_at - 1);
    let two_back = match paid_at - 2 {
        0 => dsm::economic::tree::empty_economic_root(),
        at => admitted(at).0,
    };
    let invented = dsm::crypto::blake3::domain_hash_bytes(
        dsm::common::domain_tags::TAG_DSM_TEST_TIP,
        b"a second claim at the paying position",
    );
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let profile =
        dsm::economic::register::resolve_root_register_profile(NETWORK).expect("register profile");
    let body = dsm::economic::claim::EconomicRootClaimBody::new(
        p.a.genesis,
        p.a.device_id,
        paid_at,
        invented,
        earlier_manifest,
        profile.storage_set_id,
        dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
        &crate::sdk::signing_authority::current_public_key().expect("A's AK"),
        crate::sdk::signing_authority::current_att_a().expect("A's AttA"),
    )
    .expect("a claim body");
    let claim = dsm::economic::claim_envelope::sign_economic_root_claim(
        &body,
        &crate::sdk::signing_authority::current_secret_key().expect("A's AK secret"),
    )
    .expect("A signs it");
    let cell = root_cell(
        &set,
        NETWORK,
        &p.a.genesis,
        &p.a.device_id,
        paid_at,
        &two_back,
    )
    .expect("the cell routed from the root two back");
    register_economic_root(&set, &cell, &claim)
        .await
        .expect("the claim is written along its route");
    assert_eq!(
        root_claim_settlement(&set, &cell, &claim)
            .await
            .expect("the cell reads"),
        RootClaimSettlement::Final
    );

    p.a.enter();
    let (paid_root, _) = admitted(paid_at);
    p.b.enter();
    let step = verify(p.a.genesis, p.a.device_id, paid_at)
        .await
        .expect("A's paying step, on the chain B proved, still validates");
    assert_eq!(
        step.validated_root().economic_root(),
        paid_root,
        "B reads A's payment at the position, never the claim off its chain"
    );
}

/// A read walks a peer from what the reader kept (the owner's ruling of
/// 2026-11-15). A pays C twice, and B, which accepts nothing from A, validates
/// A's first paying step, then A's second. The first read walks A from its
/// start; the second reads A's new step alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_read_walks_the_peer_from_what_the_reader_kept() {
    let (p, c) = three_devices().await;
    let sent = p.a.send(&c, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(&p.a);

    p.b.enter();
    crate::sdk::economic_registers::asked_cells::take();
    verify(p.a.genesis, p.a.device_id, paid_at)
        .await
        .expect("A's paying step is valid");
    let first = read_of(
        &crate::sdk::economic_registers::asked_cells::take(),
        &p.a,
        paid_at,
    );
    assert_eq!(
        first,
        (1..=paid_at).collect::<Vec<_>>(),
        "the first read walks A from its start"
    );

    // C takes in A's first payment, which A's relationship with C waits for
    // before it sends again.
    accept(&c).await;
    let sent = p.a.send(&c, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_again = admitted_position(&p.a);
    p.b.enter();
    // A's own send logged the reads of its claim; only B's read counts.
    crate::sdk::economic_registers::asked_cells::take();
    verify(p.a.genesis, p.a.device_id, paid_again)
        .await
        .expect("A's second paying step is valid");
    let again = read_of(
        &crate::sdk::economic_registers::asked_cells::take(),
        &p.a,
        paid_again,
    );
    assert_eq!(
        again,
        vec![paid_again],
        "the second read validates A's new step alone"
    );
}

/// A payment that follows the payer's transactions in another relationship is
/// accepted (plan R05). A pays C, C takes it in, then A pays B. B walks A from
/// its start through A's step for C, which is valid, and accepts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_after_the_payers_dealings_with_others_is_accepted() {
    let (p, c) = three_devices().await;
    let sent = p.a.send(&c, 20).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let with_c_at = admitted_position(&p.a);
    accept(&c).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(&p.a);
    assert!(
        with_c_at < paid_at,
        "A's step for C precedes its payment to B"
    );

    let asked = accept(&p.b).await;
    assert_eq!(p.b.era_balance(), 10, "B takes the payment in");
    let read = read_of(&asked, &p.a, paid_at + 1);
    assert_eq!(
        read,
        (1..=paid_at).collect::<Vec<_>>(),
        "B walked A from its start, through A's step for C"
    );
}

/// The same payment is accepted, with the same committed effect, whichever
/// receiver takes it (plan R06). D adds A after A's funding; B added A before.
/// A pays D, then pays B the same amount. Both accept, both admit their credit
/// as their first position. D's add walked A through its funding, so D reads
/// A's payment alone; B added A before it was funded, so B reads A from its
/// start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn every_receiver_walks_the_payer_from_what_it_kept() {
    let p = Pair::boot(100, 0).await;
    let mut d = TestDevice::create("D", 0x0D);
    d.boot(&p.fleet).await;
    d.add_and_establish(&p.a).await;
    p.a.add_and_establish(&d).await;

    let sent = p.a.send(&d, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let to_d_at = admitted_position(&p.a);
    let asked = accept(&d).await;
    let d_read = read_of(&asked, &p.a, to_d_at + 1);

    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let to_b_at = admitted_position(&p.a);
    let asked = accept(&p.b).await;
    let b_read = read_of(&asked, &p.a, to_b_at + 1);

    assert_eq!(d.era_balance(), 10);
    assert_eq!(p.b.era_balance(), 10);
    assert_eq!(
        admitted_position(&d),
        admitted_position(&p.b),
        "both admit the credit as the same position of their own"
    );
    assert_eq!(
        d_read,
        vec![to_d_at],
        "D walked A when it added it, and reads A's payment alone"
    );
    assert_eq!(
        b_read,
        (1..=to_b_at).collect::<Vec<_>>(),
        "B walks A from its start"
    );
}

/// What an acceptance costs with the payer's history (the owner's ruling of
/// 2026-11-15). A pays C `n` times, C taking each in, then pays B, which holds
/// nothing of A. B's first acceptance walks A from its start; the next payment
/// costs one position, and so does a second look at a position already
/// accepted. `n` is `DSM_HISTORY_N`, six by default; the numbers print for the
/// record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn acceptance_walks_the_history_once_then_one_position() {
    let unseen: u64 = match std::env::var("DSM_HISTORY_N") {
        Ok(count) => count.parse().expect("DSM_HISTORY_N is a count"),
        Err(std::env::VarError::NotPresent) => 6,
        Err(e) => panic!("DSM_HISTORY_N is not readable: {e}"),
    };
    // Funding comes in multiples of the faucet payout.
    let p = Pair::boot((unseen + 20).div_ceil(100) * 100, 0).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    c.add_and_establish(&p.a).await;
    p.a.add_and_establish(&c).await;
    for _ in 0..unseen {
        let sent = p.a.send(&c, 1).await;
        assert!(sent.success, "{:?}", sent.error_message);
        accept(&c).await;
    }
    let sent = p.a.send(&p.b, 1).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(&p.a);

    let started = std::time::Instant::now();
    let asked = accept(&p.b).await;
    let cold_ms = started.elapsed().as_millis();
    let cold_reads: usize = asked.values().sum();
    let cold = read_of(&asked, &p.a, paid_at + 1);
    assert_eq!(p.b.era_balance(), 1);
    assert_eq!(
        cold,
        (1..=paid_at).collect::<Vec<_>>(),
        "B, holding nothing of A, walks A from its start"
    );

    let sent = p.a.send(&p.b, 1).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_again = admitted_position(&p.a);
    let started = std::time::Instant::now();
    let asked = accept(&p.b).await;
    let warm_ms = started.elapsed().as_millis();
    let warm_reads: usize = asked.values().sum();
    assert_eq!(p.b.era_balance(), 2);
    assert_eq!(
        read_of(&asked, &p.a, paid_again + 1),
        vec![paid_again],
        "the next payment costs one position"
    );

    crate::sdk::economic_registers::asked_cells::take();
    p.b.enter();
    let started = std::time::Instant::now();
    verify(p.a.genesis, p.a.device_id, paid_again)
        .await
        .expect("an accepted position verifies again");
    let again_ms = started.elapsed().as_millis();
    let again = crate::sdk::economic_registers::asked_cells::take();
    let again_reads: usize = again.values().sum();
    assert_eq!(
        read_of(&again, &p.a, paid_again + 1),
        vec![paid_again],
        "a second look at an accepted position costs one position"
    );
    println!(
        "[history] unseen={unseen} cold: positions={} reads={cold_reads} ms={cold_ms} | warm: \
         positions=1 reads={warm_reads} ms={warm_ms} | repeated: positions=1 reads={again_reads} \
         ms={again_ms}",
        cold.len()
    );
}
