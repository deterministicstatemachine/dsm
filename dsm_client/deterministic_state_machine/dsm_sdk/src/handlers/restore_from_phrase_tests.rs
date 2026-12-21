// SPDX-License-Identifier: MIT OR Apache-2.0

//! `system.restoreFromPhrase` on storage nodes: a wallet restored on a new
//! device from its 24 words comes back as the SAME identity at its last online
//! balance, read from the network (owner, 2026-11-19), and words of no wallet
//! on the network restore nothing.

use crate::economic_fixtures;
use crate::sdk::app_state::AppState;
use crate::test_support::two_device::Pair;
use dsm::types::proto as generated;
use prost::Message;

/// `system.restoreFromPhrase` with `words`, as the frontend sends it.
pub(super) async fn restore(words: &str) -> crate::bridge::AppResult {
    super::system_routes::handle_restore_from_phrase(
        &generated::ArgPack {
            codec: generated::Codec::Proto as i32,
            body: generated::WalletCreateGenesisV2Request {
                mnemonic: words.to_string(),
            }
            .encode_to_vec(),
            ..Default::default()
        }
        .encode_to_vec(),
    )
    .await
}

/// ERA in base units.
fn era(whole: u64) -> u64 {
    whole
        * 10u64.pow(
            dsm::core::token::era_policy::era_policy()
                .expect("ERA's policy")
                .decimals,
        )
}

/// The position this device's register holds as admitted.
fn admitted_position() -> u64 {
    crate::storage::client_db::economic_lineage::get_admitted()
        .expect("the admitted position")
        .expect("an admitted position")
        .economic_position()
}

/// A takes two faucet payouts (200 ERA) and pays B 50 ERA online: three steps
/// of its register. Then A's phone is lost. On a new device, words of a wallet
/// the network does not hold restore nothing and install no identity; A's own
/// words bring back A's identity — the same device id and genesis — at the
/// position and balance A's register holds, 150 ERA, re-verified from the
/// nodes. The restored wallet then admits its next step: a third payout lands
/// on top of the restored head, not on a position the lost phone already took.
///
/// MUTATION CONTROL: without the balances `restored_from_register` installs
/// from the folded leaves, the restored wallet reads 0 ERA, and this goes red
/// (run 2026-11-19).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_wallet_restored_from_its_words_is_the_same_identity_at_its_last_online_balance() {
    let pair = Pair::boot(200, 0).await;
    let paid = pair.a.send(&pair.b, era(50)).await;
    assert!(paid.success, "A pays B: {:?}", paid.error_message);
    pair.b.sync().await;
    pair.a.sync().await;
    let lost_balance = pair.a.era_balance();
    assert_eq!(lost_balance, era(150), "A holds what it kept");
    pair.a.enter();
    let lost_position = admitted_position();

    let mut restored = pair.a.on_a_new_device("A-restored");
    let stranger = restore(&economic_fixtures::test_mnemonic(0x5E)).await;
    assert!(!stranger.success, "words of no wallet on the network");
    assert!(
        stranger
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("no wallet made from these words is on the network")),
        "{:?}",
        stranger.error_message
    );
    assert!(
        !AppState::get_has_identity(),
        "a refused restore installs no identity"
    );

    let answer = restore(&economic_fixtures::test_mnemonic(pair.a.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    assert_eq!(
        AppState::get_device_id(),
        Some(pair.a.device_id.to_vec()),
        "the same device id"
    );
    assert_eq!(
        AppState::get_genesis_hash(),
        Some(pair.a.genesis.to_vec()),
        "the same genesis"
    );
    assert_eq!(admitted_position(), lost_position, "the register's head");

    restored.start(&pair.fleet);
    assert_eq!(
        restored.era_balance(),
        lost_balance,
        "the last online balance, from the network"
    );
    restored.fund_admitted(100).await;
    assert_eq!(restored.era_balance(), lost_balance + era(100));
    restored.enter();
    assert_eq!(
        admitted_position(),
        lost_position + 1,
        "the next step lands on the head"
    );
}

/// A's wallet, as its backup loop takes it once still: backup `n` written.
pub(super) async fn back_up(device: &crate::test_support::two_device::TestDevice, n: u64) {
    device.enter();
    let set = crate::sdk::storage_set::canonical_set(economic_fixtures::NETWORK).expect("the set");
    let mark = crate::sdk::wallet_backup_flow::activity_mark().expect("the activity mark");
    let attempt = crate::sdk::wallet_backup_flow::back_up_now(&set, mark)
        .await
        .expect("the backup");
    assert_eq!(attempt, crate::sdk::wallet_backup_flow::Attempt::Written(n));
}

/// A and B are contacts and A pays B 50 ERA; A's wallet then backs itself up,
/// and A's phone is lost. Restored from its words on a new device, A comes back
/// with B as an established contact at the chain state it had, and pays B 20
/// ERA from there: B takes the payment from the state it kept of A, so nothing
/// in what B accepts changed. The backup opens only under A's words.
///
/// MUTATION CONTROL: without the backup's tables installed
/// (`restore_from_backup`), the restored A comes back with no head or contact of
/// its own and reads 0 ERA, and this goes red (run 2026-11-19).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_restored_wallet_carries_on_with_its_contacts_from_its_backup() {
    let pair = Pair::boot(200, 0).await;
    let paid = pair.a.send(&pair.b, era(50)).await;
    assert!(paid.success, "A pays B: {:?}", paid.error_message);
    pair.b.sync().await;
    pair.a.sync().await;
    back_up(&pair.a, 1).await;
    let b_before = pair.b.era_balance();

    let mut restored = pair.a.on_a_new_device("A-restored");
    let answer = restore(&economic_fixtures::test_mnemonic(pair.a.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&pair.fleet);
    assert_eq!(restored.era_balance(), era(150));
    assert_eq!(
        restored.relationship_state(&pair.b),
        crate::storage::client_db::RelationshipState::Established,
        "B is A's contact again"
    );

    let again = restored.send(&pair.b, era(20)).await;
    assert!(
        again.success,
        "the restored A pays B: {:?}",
        again.error_message
    );
    pair.b.sync().await;
    restored.sync().await;
    pair.b.sync().await;
    assert_eq!(pair.b.era_balance(), b_before + era(20), "B took it");
    assert_eq!(restored.era_balance(), era(130));
}

/// The verdict of the job that proved the entered device's carry at
/// `position`, from its own prover store.
#[cfg(feature = "econ-proof")]
fn carry_verdict(position: u64) -> Option<String> {
    let files = crate::sdk::econ_proof::store::Files::of_this_device().expect("the device's store");
    crate::sdk::econ_proof::store::at(&files, |s| s.job_verdict(position)).expect("the store reads")
}

/// A RESTORED WALLET PROVES ITS NEXT STEP FROM ITS PUBLISHED CARRIES (DSM
/// Amendment A47). A pays B and B pays A: A's register holds its faucet claim,
/// a debit and a credit, each carry published under A's own locator. A backs
/// up and its phone is lost, and its prover's store with it. Restored from its
/// words on a new device (the nodes and nothing of B's), A recovers the carry
/// at its head and the history witness for its next position from what it
/// published, verified before they are kept. It then pays B, and B accepts the
/// payment through A's carry of it, proven from the recovered one; and B pays
/// A, and B checks A's release through A's credit carry.
/// MUTATION CONTROL: without the recovery (`econ_proof::recover`), the restored
/// A's next carry has no parent, none of its payment is published, and B
/// takes nothing: red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_restored_wallet_proves_its_next_payment_from_its_published_carries() {
    // One faucet claim, so A's register is its claim, a debit and a credit
    // (head 3, asserted below).
    let pair = Pair::boot(100, 0).await;
    let paid = pair.a.send(&pair.b, era(50)).await;
    assert!(paid.success, "A pays B: {:?}", paid.error_message);
    pair.b.sync().await;
    pair.a.sync().await;
    pair.b.sync().await;
    let back = pair.b.send(&pair.a, era(20)).await;
    assert!(back.success, "B pays A: {:?}", back.error_message);
    pair.a.sync().await;
    pair.b.sync().await;
    pair.a.sync().await;
    pair.a.enter();
    let head = admitted_position();
    assert_eq!(head, 3, "A's faucet claim, its debit and its credit");
    back_up(&pair.a, 1).await;
    let b_before = pair.b.era_balance();

    let mut restored = pair.a.on_a_new_device("A-restored");
    let answer = restore(&economic_fixtures::test_mnemonic(pair.a.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&pair.fleet);
    assert_eq!(restored.era_balance(), era(70));
    restored.enter();
    let files = crate::sdk::econ_proof::store::Files::of_this_device().expect("the store");
    let kept = crate::sdk::econ_proof::store::at(&files, |s| {
        Ok((s.carry_at(head)?, s.history_for(head + 1)?))
    })
    .expect("the store reads");
    assert!(kept.0.is_some(), "the carry at the head was recovered");
    assert!(
        kept.1.is_some(),
        "the history witness for the next position was recovered"
    );
    assert_eq!(
        carry_verdict(head).as_deref(),
        Some("PASS"),
        "the recovery's row"
    );

    let again = restored.send(&pair.b, era(30)).await;
    assert!(
        again.success,
        "the restored A pays B: {:?}",
        again.error_message
    );
    pair.b.sync().await;
    restored.sync().await;
    pair.b.sync().await;
    assert_eq!(
        pair.b.era_balance(),
        b_before + era(30),
        "B accepted it through A's carry"
    );
    restored.enter();
    assert_eq!(
        carry_verdict(head + 1).as_deref(),
        Some("PASS"),
        "A's carry of the payment"
    );

    let to_a = pair.b.send(&restored, era(5)).await;
    assert!(
        to_a.success,
        "B pays the restored A: {:?}",
        to_a.error_message
    );
    restored.sync().await;
    pair.b.sync().await;
    restored.sync().await;
    assert_eq!(restored.era_balance(), era(45));
    restored.enter();
    assert_eq!(
        carry_verdict(head + 2).as_deref(),
        Some("PASS"),
        "A's credit carry"
    );
}

/// A backs up, then pays B again before it is still: its latest backup is from
/// before the register's head. Restored, A comes back at its register's head and
/// balance, and the out-of-date contact state is never installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_backup_behind_the_register_is_never_installed() {
    let pair = Pair::boot(200, 0).await;
    back_up(&pair.a, 1).await;
    let paid = pair.a.send(&pair.b, era(50)).await;
    assert!(paid.success, "A pays B: {:?}", paid.error_message);
    pair.b.sync().await;
    pair.a.sync().await;

    let mut restored = pair.a.on_a_new_device("A-restored");
    let answer = restore(&economic_fixtures::test_mnemonic(pair.a.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&pair.fleet);
    assert_eq!(restored.era_balance(), era(150), "the register's balance");
    restored.enter();
    assert_eq!(
        crate::storage::client_db::get_contact_by_device_id(&pair.b.device_id)
            .expect("the contacts")
            .map(|contact| contact.device_id),
        None,
        "no out-of-date contact state"
    );
    assert_eq!(
        crate::sdk::wallet_backup_flow::latest_written().expect("the setting"),
        1,
        "the next backup goes after the one the cells hold"
    );
}

/// A device holds one backup, and a backup cut short is written over. After
/// generation 1, an attempt at generation 2 stops after its start and first
/// part, as the wallet's next step would cut it. The next backup goes as
/// generation 3: every member then holds 3 whole and nothing of 1 or of the
/// one cut short, and a restore reads 3 back with exactly the body it wrote.
///
/// MUTATION CONTROL: dropping `record_latest` before the write in
/// `back_up_now` leaves the attempt cut short at generation 1, and this goes
/// red (run 2026-11-23; with the generation set by hand it stayed green).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_backup_cut_short_is_written_over() {
    let pair = Pair::boot(100, 0).await;
    back_up(&pair.a, 1).await;
    pair.a.enter();
    let set = crate::sdk::storage_set::canonical_set(economic_fixtures::NETWORK).expect("the set");
    let keys = crate::sdk::wallet_backup_flow::keys().expect("the keys");
    let own = (pair.a.genesis, pair.a.device_id);
    let lock = crate::sdk::wallet_backup_flow::slot_lock(own).expect("the lock");
    let slot = keys.slot(&lock.public_key);
    let sealed: Vec<Vec<u8>> = [b"cut".as_slice(), b"short".as_slice()]
        .iter()
        .enumerate()
        .map(|(i, chunk)| {
            keys.seal(&slot, 2, u32::try_from(i).expect("an index"), 2, chunk)
                .expect("sealed")
        })
        .collect();
    let digests: Vec<[u8; 32]> = sealed
        .iter()
        .map(|p| dsm::wallet_backup::part_digest(p))
        .collect();
    let (_, start) = keys.start(&lock, 2, &digests).expect("the start");
    // An attempt cut short at its first step: it has taken its snapshot,
    // used its generation and signed its start, and sent nothing.
    let mark = crate::sdk::wallet_backup_flow::activity_mark().expect("the mark");
    tokio::time::timeout(
        std::time::Duration::ZERO,
        crate::sdk::wallet_backup_flow::back_up_now(&set, mark),
    )
    .await
    .expect_err("cut short");
    assert_eq!(
        crate::sdk::wallet_backup_flow::latest_written().expect("the setting"),
        2,
        "an attempt cut short has used its generation"
    );
    let client = crate::sdk::storage_node_sdk::SetClient::new(&set).expect("the members");
    for member in client.members() {
        member.backup_start(&slot, &start).await.expect("started");
        member
            .backup_part(&slot, 2, 0, &sealed[0])
            .await
            .expect("the first part");
    }

    back_up(&pair.a, 3).await;
    pair.a.enter();
    for member in client.members() {
        let held = member.backup_slot(&slot).await.expect("the slot");
        assert_eq!(
            (held.generation, held.highest_generation),
            (3, 3),
            "{} holds 3 whole",
            member.member_id()
        );
        assert_eq!(
            member.backup_whole_part(&slot, 1, 0).await.expect("read"),
            None,
            "nothing of 1"
        );
        assert_eq!(
            member.backup_whole_part(&slot, 2, 0).await.expect("read"),
            None,
            "nothing of the one cut short"
        );
    }
    let latest = crate::sdk::wallet_backup_flow::latest(&set, own, &keys)
        .await
        .expect("the slot")
        .expect("a backup");
    let taken = crate::sdk::wallet_backup_flow::snapshot()
        .expect("the snapshot")
        .expect("still");
    assert_eq!(latest.0, 3, "the backup is generation 3");
    assert_eq!(latest.1, taken, "with the body it wrote");
}

/// The rows of `table` this device holds, and the rows of it a backup taken
/// now carries.
fn held_and_carried(table: &str) -> (usize, usize) {
    let held: i64 = {
        let binding = crate::storage::client_db::get_connection().expect("the store");
        let conn = binding.lock().expect("the store's lock");
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .expect("the count")
    };
    let body = crate::sdk::wallet_backup_flow::snapshot()
        .expect("the snapshot")
        .expect("still");
    let carried = body
        .tables
        .iter()
        .find(|t| t.name == table)
        .map(|t| t.rows.len())
        .expect("the table is carried");
    (usize::try_from(held).expect("a count"), carried)
}

/// A and B pay each other three times each, so each wallet keeps a record of
/// six payments, besides the step that made them contacts. A's backup carries only each contact's latest step and the
/// steps in flight, not the earlier payments. A's phone is lost;
/// restored from its words, A takes a payment from B and pays B from there,
/// so the trimmed backup is everything A needs to carry on with B both ways.
///
/// MUTATION CONTROL: with `kept_rows` answering `SELECT * FROM {table}` for
/// every table, the backup carries all three of A's sends and goes red on the
/// first carried count (run 2026-11-23).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_backup_carries_each_contacts_latest_step_not_every_payment() {
    let pair = Pair::boot(200, 0).await;
    for round in 0..3u64 {
        let paid = pair.a.send(&pair.b, era(20)).await;
        assert!(
            paid.success,
            "A pays B, round {round}: {:?}",
            paid.error_message
        );
        pair.b.sync().await;
        pair.a.sync().await;
        let back = pair.b.send(&pair.a, era(5)).await;
        assert!(
            back.success,
            "B pays A, round {round}: {:?}",
            back.error_message
        );
        pair.a.sync().await;
        pair.b.sync().await;
    }
    pair.a.sync().await;
    pair.a.enter();
    let (sends_held, sends_carried) = held_and_carried("sender_outbox");
    let (taken_held, taken_carried) = held_and_carried("acceptance_fold_journal");
    let (_, replies_carried) = held_and_carried("recipient_outbound_reply");
    assert_eq!(sends_held, 3, "A holds a record of each of its three sends");
    assert_eq!(sends_carried, 1, "the backup carries A's latest send to B");
    assert_eq!(
        taken_held, 4,
        "A holds a record of each payment it took and of the step that made B its contact"
    );
    assert_eq!(
        taken_carried, 1,
        "the backup carries the latest payment A took"
    );
    assert!(replies_carried <= 1, "and at most that payment's reply");

    back_up(&pair.a, 1).await;
    let a_before = pair.a.era_balance();
    let b_before = pair.b.era_balance();

    let mut restored = pair.a.on_a_new_device("A-restored");
    let answer = restore(&economic_fixtures::test_mnemonic(pair.a.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&pair.fleet);
    assert_eq!(restored.era_balance(), a_before);

    let taken = pair.b.send(&restored, era(4)).await;
    assert!(
        taken.success,
        "B pays the restored A: {:?}",
        taken.error_message
    );
    restored.sync().await;
    pair.b.sync().await;
    assert_eq!(
        restored.era_balance(),
        a_before + era(4),
        "the restored A took it"
    );

    let again = restored.send(&pair.b, era(7)).await;
    assert!(
        again.success,
        "the restored A pays B: {:?}",
        again.error_message
    );
    pair.b.sync().await;
    restored.sync().await;
    pair.b.sync().await;
    assert_eq!(
        pair.b.era_balance(),
        b_before - era(4) + era(7),
        "B took it"
    );
    assert_eq!(restored.era_balance(), a_before + era(4) - era(7));
}

/// A WALLET LOST AFTER ITS HEAD WAS FINAL, BEFORE THE HEAD'S CARRY AND ROWS WENT
/// OUT, IS RESTORED AT ITS HEAD IN ONE PROOF. A pays B and nothing of the
/// payment's carry, witness or rows reaches the nodes (its wallet proves none),
/// then A's phone is lost. Core finds A's claim final at the head; its parent's
/// carry and rows were published before that claim was submitted
/// (`econ_proof::gate`), so the restore proves the head's carry once from the
/// parent's and the head's own objects, fills the head's rows from the parent's
/// with the payment's mutations, and publishes both. B then takes the payment
/// through the carry the restore published, and the restored A's next claim
/// lands on the head.
/// MUTATION CONTROL: without the one step (`head_rows::HeadStep`), the restore
/// finds no carry of the head and refuses: red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_wallet_lost_before_its_heads_carry_went_out_is_restored_at_its_head_in_one_proof() {
    let pair = Pair::boot(100, 0).await;
    pair.a.makes_no_carries();
    let paid = pair.a.send(&pair.b, era(50)).await;
    assert!(paid.success, "A pays B: {:?}", paid.error_message);
    pair.a.enter();
    let head = admitted_position();
    assert_eq!(head, 2, "A's faucet claim and its debit");
    let set = crate::sdk::storage_set::canonical_set(economic_fixtures::NETWORK).expect("the set");
    let published = crate::sdk::econ_proof::transport::candidates(
        &set,
        &crate::sdk::econ_proof::transport::locator(&pair.a.genesis, &pair.a.device_id, head),
    )
    .await
    .expect("the locator reads");
    assert_eq!(published.records.len(), 0, "no carry of the head went out");

    let mut restored = pair.a.on_a_new_device("A-restored");
    crate::sdk::econ_proof::job::abandon_all();
    let answer = restore(&economic_fixtures::test_mnemonic(pair.a.seed)).await;
    assert!(answer.success, "the restore: {:?}", answer.error_message);
    restored.start(&pair.fleet);
    assert_eq!(
        restored.era_balance(),
        era(50),
        "the head's balance, from rows filled one step"
    );
    restored.enter();
    assert_eq!(admitted_position(), head, "the register's head");
    assert_eq!(
        carry_verdict(head).as_deref(),
        Some("PASS"),
        "the head's one proof"
    );

    pair.b.sync().await;
    restored.sync().await;
    pair.b.sync().await;
    assert_eq!(
        pair.b.era_balance(),
        era(50),
        "B took the payment through the carry the restore published"
    );
    // Its next claim, a faucet claim, passes the gate on the head's records.
    restored.fund_admitted(100).await;
    assert_eq!(restored.era_balance(), era(150));
    restored.enter();
    assert_eq!(
        admitted_position(),
        head + 1,
        "the next claim lands on the head"
    );
}

/// A HEAD WHOSE PARENT'S CARRY WAS NEVER PUBLISHED IS REFUSED, NAMING IT. A's
/// wallet proves no carry for a payment and the faucet claim after it, so the head's parent was
/// submitted on, against the publication rule. Lost and restored, A's head is
/// final with no carry of the head or its parent: the restore refuses, naming
/// both positions, and installs nothing. One step only: nothing further back is
/// read.
/// MUTATION CONTROL: proving the head from anything but its parent's published
/// carry (a walk further back) would restore it: red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn a_head_whose_parents_carry_is_not_published_is_refused_with_its_reason() {
    let pair = Pair::boot(100, 0).await;
    pair.a.makes_no_carries();
    let paid = pair.a.send(&pair.b, era(20)).await;
    assert!(paid.success, "A pays B: {:?}", paid.error_message);
    pair.a.fund_admitted(100).await;
    pair.a.enter();
    assert_eq!(admitted_position(), 3);
    let _restored = pair.a.on_a_new_device("A-restored");
    crate::sdk::econ_proof::job::abandon_all();
    let answer = restore(&economic_fixtures::test_mnemonic(pair.a.seed)).await;
    assert!(
        !answer.success,
        "a head with no parent carry is not restored"
    );
    let why = answer.error_message.expect("the refusal names its reason");
    assert!(
        why.contains("the head 3's carry is not published, nor is its parent 2's"),
        "{why}"
    );
}

/// NO CLAIM IS SUBMITTED BEFORE ITS PARENT'S RECORDS ARE READ BACK. With A's
/// head's carry, witness and rows published, the gate before A's next claim
/// reads them back and passes (its time is printed). A then pays with no carry
/// made, and the gate before the claim after it makes the head's one job from
/// the store; while the nodes take nothing it holds the claim, naming what it
/// waits for, and once they take the records it passes, and the claim lands.
/// MUTATION CONTROL: without the gate's read back, the held call passes: red.
#[cfg(feature = "econ-proof")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn the_gate_holds_a_claim_until_its_parents_records_are_read_back() {
    use crate::sdk::econ_proof::{gate, job};
    let pair = Pair::boot(100, 0).await;
    pair.a.enter();
    let set = crate::sdk::storage_set::canonical_set(economic_fixtures::NETWORK).expect("the set");
    let core = &pair.a.router().core_sdk;
    let started = std::time::Instant::now();
    gate::parent_published(core, &set, 2)
        .await
        .expect("the head's records are read back");
    println!(
        "[gate] read back position 1's carry, witness and rows: {:?}",
        started.elapsed()
    );

    pair.a.makes_no_carries();
    let paid = pair.a.send(&pair.b, era(50)).await;
    assert!(paid.success, "A pays B: {:?}", paid.error_message);
    pair.a.enter();
    assert_eq!(admitted_position(), 2);
    job::abandon_all();
    job::fail_publishes(1_000);
    let held = gate::parent_published(core, &set, 3)
        .await
        .expect_err("the gate holds the claim at 3");
    assert!(held.contains("waits for its parent's records"), "{held}");
    assert_eq!(
        carry_verdict(2).as_deref(),
        Some("PASS"),
        "the head's one job ran from the store"
    );
    job::fail_publishes(0);
    let started = std::time::Instant::now();
    gate::parent_published(core, &set, 3)
        .await
        .expect("published and read back");
    println!(
        "[gate] published and read back position 2's records: {:?}",
        started.elapsed()
    );
    pair.a.fund_admitted(100).await;
    pair.a.enter();
    assert_eq!(admitted_position(), 3, "the claim at 3 lands");
}
