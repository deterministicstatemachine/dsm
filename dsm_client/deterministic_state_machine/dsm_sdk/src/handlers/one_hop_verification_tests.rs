// SPDX-License-Identifier: Apache-2.0

//! Acceptance through the payer's carry (DSM Amendment A47; the owner,
//! 2026-12-14: "Missing or invalid proofs must result in rejection. No
//! fallback acceptance path.") on the storage nodes. A payer's step is
//! accepted only through a carry of the economic engine that binds it, held to
//! the head the receiver kept of the payer; the step itself is validated from
//! the root before it the carry proves, with the predicate any device runs
//! (DSM Amendment A14). Nothing of the payer between the kept head and the
//! step is read, ever. Without a carry that binds, the step is not accepted
//! and nothing of the payer's register is read.

use serial_test::serial;

use crate::economic_fixtures::NETWORK;
use crate::storage::client_db;
use crate::test_support::one_device::Device;
use crate::test_support::two_device::{Pair, TestDevice};
use dsm::economic::claim_envelope::RegisteredEconomicClaim;
use dsm::economic::payer_carry::CarryRefusal;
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
        RegisteredEconomicClaim::ConditionalSofi(..) => {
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
        dsm::economic::lineage::activation_parent(),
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
        Err(PeerLineageFailure::CarryRefused(CarryRefusal::Missing)) => {}
        other => panic!(
            "a claim whose witness was not built on the root proved before it is never \
             accepted: no carry covers it: {other:?}"
        ),
    }
    assert!(
        crate::sdk::economic_registers::asked_cells::take().is_empty(),
        "without a carry no cell of the device was read"
    );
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
        dsm::economic::lineage::activation_parent(),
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
        Err(PeerLineageFailure::CarryRefused(CarryRefusal::Missing)) => {}
        other => panic!(
            "a claim repeating the paying step at the next position is never accepted: \
             no carry covers it: {other:?}"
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

/// NO CARRY, NO PAYMENT, NO WALK (DSM Amendment A47). A pays C, then pays B,
/// and no carry of A's is published (C cannot take A's payment in either, so
/// A's relationship with C waits). B does not take the payment in, keeps no
/// state of A, and reads exactly one object of A's: the carry of this very
/// payment, by its locator (A's genesis, device and paying position). No
/// position of A's register is read: not the paying one, and none before it.
/// Asked directly, B refuses the step for want of a carry, reading nothing
/// else. The refusal is not terminal: the payment waits for its carry, and
/// the next sync reads A's carry again, and nothing more.
/// MUTATION CONTROL: accepting a step on its own validation, reading the
/// claim at A's coordinates before the carry, or reading A's positions toward
/// the step, turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_without_its_carry_is_not_accepted_and_nothing_of_the_payer_is_read() {
    let (p, c) = three_devices().await;
    // A's wallet makes no carries from here on: its funding claim's carry is
    // kept, its payments' are never proven or published.
    p.a.makes_no_carries();
    let sent = p.a.send(&c, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let with_c_at = admitted_position(&p.a);
    let c_had = c.era_balance();
    c.sync().await;
    assert_eq!(
        c.era_balance(),
        c_had,
        "C took in no payment without a carry"
    );
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(&p.a);
    assert!(
        with_c_at < paid_at,
        "A's payment to B follows its step for C"
    );

    use crate::sdk::payer_carries::carry_reads;
    // Every carry of A's that B read is this payment's, and B read it.
    let only_this_carry = |read: &[([u8; 32], [u8; 32], u64)], when: &str| {
        let of_a: Vec<u64> = read
            .iter()
            .filter(|(g, d, _)| (*g, *d) == (p.a.genesis, p.a.device_id))
            .map(|(_, _, q)| *q)
            .collect();
        assert!(!of_a.is_empty(), "{when}: B read the carry of A's payment");
        assert!(
            of_a.iter().all(|q| *q == paid_at),
            "{when}: B read no carry of A's but the one of this payment: {of_a:?}"
        );
    };
    for attempt in 1..=2 {
        crate::sdk::economic_registers::asked_cells::take();
        carry_reads::take();
        p.b.sync().await;
        let asked = crate::sdk::economic_registers::asked_cells::take();
        let carries = carry_reads::take();
        assert_eq!(
            p.b.era_balance(),
            0,
            "sync {attempt}: B took in no payment without a carry"
        );
        assert_eq!(
            read_of(&asked, &p.a, paid_at + 1),
            Vec::<u64>::new(),
            "sync {attempt}: B read none of A's positions"
        );
        only_this_carry(&carries, &format!("sync {attempt}"));
    }

    p.b.enter();
    crate::sdk::economic_registers::asked_cells::take();
    carry_reads::take();
    match verify(p.a.genesis, p.a.device_id, paid_at).await {
        Err(PeerLineageFailure::CarryRefused(CarryRefusal::Missing)) => {}
        other => panic!("A's step is not accepted without its carry: {other:?}"),
    }
    assert!(
        crate::sdk::economic_registers::asked_cells::take().is_empty(),
        "the refusal read no cell"
    );
    only_this_carry(&carry_reads::take(), "asked directly");
}

/// ANYONE MAY APPEND UNDER A LOCATOR, AND NOTHING APPENDED ACCEPTS A STEP.
/// Bytes that are no carry, and a record that names A's position but carries
/// no proof of the economic engine, are appended under the locator of A's
/// paying step. B refuses the step, each candidate for its own reason, reads
/// no cell of A's, keeps nothing, and the refusal stays a retry: junk under a
/// locator never refuses an honest payment for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn bytes_appended_under_the_payers_locator_accept_nothing() {
    use crate::sdk::payer_carries::{locator, NS_BUNDLE, NS_LOCATOR};
    let p = Pair::boot(100, 0).await;
    // A's wallet publishes no carry of its own: only what is appended below
    // is under the locator.
    p.a.makes_no_carries();
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(&p.a);

    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let client = crate::sdk::storage_node_sdk::SetClient::new(&set).expect("the set's client");
    let at = locator(&p.a.genesis, &p.a.device_id, paid_at);
    let mut cut_short = dsm::economic::payer_carry::CARRY_RECORD_MAGIC.to_vec();
    cut_short.extend_from_slice(&[0, 0, 0, 9, 1, 2, 3]);
    for junk in [b"no carry at all".to_vec(), cut_short] {
        assert!(
            client.put_immutable(NS_BUNDLE, &junk).await > 0,
            "a member took the bytes"
        );
        let address = dsm::storage_object::immutable_addr(NS_BUNDLE, &junk);
        assert!(
            client
                .append_index(NS_LOCATOR.source_bytes(), &at, &address)
                .await
                > 0,
            "a member indexed the bytes under A's locator"
        );
    }

    p.b.enter();
    crate::sdk::economic_registers::asked_cells::take();
    match verify(p.a.genesis, p.a.device_id, paid_at).await {
        Err(PeerLineageFailure::CarryRefused(CarryRefusal::NoneBinds(each))) => {
            assert_eq!(each.len(), 2, "{each:?}");
            assert!(
                each.iter()
                    .all(|r| matches!(r, CarryRefusal::NotACarryRecord(_))),
                "{each:?}"
            );
        }
        other => panic!("nothing appended under the locator accepts A's step: {other:?}"),
    }
    assert!(
        crate::sdk::economic_registers::asked_cells::take().is_empty(),
        "the refusal read no cell"
    );
    p.b.sync().await;
    assert_eq!(p.b.era_balance(), 0, "B took in no payment");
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

/// `payer`'s second claim at `paid_at`, signed by it: it names the manifest of
/// its step before, whose witness was built on the root two positions back, and is
/// final along the cell routed from that root. Every route of the position names
/// one key, and a route's leader is drawn from its root, so that route may have
/// the leader of the payer's own: there the payment is first and no second claim
/// is ever final. The claim is then routed from another root the chain does not
/// hold, whose leader is another member.
async fn a_second_claim_off_the_chain(payer: &TestDevice, paid_at: u64) {
    use crate::sdk::economic_registers::{
        register_economic_root, root_cell, root_claim_settlement, RootClaimSettlement,
    };
    payer.enter();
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
        payer.genesis,
        payer.device_id,
        paid_at,
        invented,
        earlier_manifest,
        profile.storage_set_id,
        dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
        &crate::sdk::signing_authority::current_public_key().expect("the payer's AK"),
        crate::sdk::signing_authority::current_att_a().expect("the payer's AttA"),
        dsm::economic::lineage::activation_parent(),
    )
    .expect("a claim body");
    let claim = dsm::economic::claim_envelope::sign_economic_root_claim(
        &body,
        &crate::sdk::signing_authority::current_secret_key().expect("the payer's AK secret"),
    )
    .expect("the payer signs it");
    let routed_from = |root: &[u8; 32]| {
        root_cell(
            &set,
            NETWORK,
            &payer.genesis,
            &payer.device_id,
            paid_at,
            root,
        )
        .expect("a cell of the paying position")
    };
    let paid = routed_from(&admitted(paid_at - 1).0);
    let others = (0u8..32).map(|n| {
        dsm::crypto::blake3::domain_hash_bytes(
            dsm::common::domain_tags::TAG_DSM_TEST_TIP,
            &[b"a root off the chain".as_slice(), &[n]].concat(),
        )
    });
    let cell = std::iter::once(two_back)
        .chain(others)
        .map(|root| routed_from(&root))
        .find(|cell| cell.routed().route().leader() != paid.routed().route().leader())
        .expect("a root off the chain with a leader of its own");
    register_economic_root(&set, &cell, &claim)
        .await
        .expect("the claim is written along its route");
    assert_eq!(
        root_claim_settlement(&set, &cell, &claim)
            .await
            .expect("the cell reads"),
        RootClaimSettlement::Final
    );
}

/// A second claim at a position, final only along the cell routed from a root
/// the carry does not prove there, is never read (the owner's ruling of
/// 2026-11-15; DSM Amendment A47). A pays B, its carry published by its own
/// prover. B validates A's paying step through that carry. A then registers a
/// second claim at that position, final along the cell routed from the root
/// two positions back. Asked again, B reads A's position at the cell routed
/// from the root before it the carry proves, and finds A's payment, never the
/// second claim, reading no carry of A's but this payment's. Then B, its wallet
/// making no carries, pays A and registers a second claim at its paying
/// position the same way: A accepts neither claim and reads neither cell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_second_claim_off_the_proved_chain_is_never_read() {
    use crate::sdk::payer_carries::carry_reads;
    let p = Pair::boot(100, 0).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(&p.a);
    assert!(paid_at >= 2, "A's paying step follows its funding");
    let (paid_root, _) = admitted(paid_at);

    p.b.enter();
    let step = verify(p.a.genesis, p.a.device_id, paid_at)
        .await
        .expect("A's paying step is valid through its carry");
    assert_eq!(step.validated_root().economic_root(), paid_root);

    a_second_claim_off_the_chain(&p.a, paid_at).await;

    p.b.enter();
    carry_reads::take();
    let step = verify(p.a.genesis, p.a.device_id, paid_at)
        .await
        .expect("A's paying step, on the chain its carry proves, still validates");
    assert_eq!(
        step.validated_root().economic_root(),
        paid_root,
        "B reads A's payment at the position, never the claim off its chain"
    );
    let carries: Vec<u64> = carry_reads::take()
        .into_iter()
        .filter(|(g, d, _)| (*g, *d) == (p.a.genesis, p.a.device_id))
        .map(|(_, _, q)| q)
        .collect();
    assert!(!carries.is_empty(), "B read the carry of A's payment");
    assert!(
        carries.iter().all(|q| *q == paid_at),
        "B read no carry of A's but the one of this payment: {carries:?}"
    );

    // B takes the payment in and A the acceptance, so A can pay again.
    let credited = p.b.sync().await;
    assert!(credited.success, "{:?}", credited.errors);
    assert_eq!(
        p.b.era_balance(),
        10,
        "B took A's payment in through its carry"
    );
    let finalized = p.a.sync().await;
    assert!(finalized.success, "{:?}", finalized.errors);
    let released = p.b.sync().await;
    assert!(released.success, "{:?}", released.errors);

    // B pays A back, its wallet making no carries, and registers a second
    // claim at its paying position the same way: A accepts neither claim and
    // reads neither cell.
    p.b.makes_no_carries();
    let sent = p.b.send(&p.a, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let b_paid_at = admitted_position(&p.b);
    assert!(b_paid_at >= 2, "B's paying step follows its credit");
    a_second_claim_off_the_chain(&p.b, b_paid_at).await;

    p.a.enter();
    crate::sdk::economic_registers::asked_cells::take();
    match verify(p.b.genesis, p.b.device_id, b_paid_at).await {
        Err(PeerLineageFailure::CarryRefused(CarryRefusal::Missing)) => {}
        other => panic!(
            "neither B's payment nor the claim off its chain is accepted without a carry: \
             {other:?}"
        ),
    }
    assert!(
        crate::sdk::economic_registers::asked_cells::take().is_empty(),
        "neither claim's cell was read"
    );
}
