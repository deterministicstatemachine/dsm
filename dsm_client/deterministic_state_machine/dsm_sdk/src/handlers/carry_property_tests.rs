// SPDX-License-Identifier: Apache-2.0

//! What acceptance must still meet now that a payer's step is accepted only
//! through its carry (DSM Amendment A47), on the storage nodes, with every
//! device's own prover. These carry over the properties the removed walk tests
//! asserted (`one_hop_verification_tests` and the poller test before
//! fc4fa2b28 and 5e9f4486e), without the walk:
//!
//! - a payer who dealt with others before paying is accepted, by a receiver
//!   that kept nothing of it and by one that kept an older head;
//! - every receiver of the same payer accepts alike, with the same effect;
//! - a credit's source is checked: inside the payer's carry when the payer's
//!   later debit is accepted, and through the source's own carry when the
//!   credit step itself is checked;
//! - a reader that takes no payment checks a peer's step through its carry;
//! - reads are bounded: of the payer, the payee reads this payment's carry,
//!   by its locator, and the payer's register at the paying position only,
//!   never a position before it, whatever the payer did meanwhile.

use serial_test::serial;

use crate::economic_fixtures::NETWORK;
use crate::sdk::economic_registers::asked_cells;
use crate::sdk::payer_carries::carry_reads;
use crate::storage::client_db;
use crate::test_support::two_device::{Pair, TestDevice};
use dsm::economic::provenance::{PeerLineageFailure, ValidatedPeerTransition};

/// `peer`'s step at `position`, verified by the entered device, as its
/// provenance checks verify it.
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

/// A and B as a pair, C booted on the same fleet, all three contacts of each
/// other, and C funded.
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

/// What one look at the network read: the root cells asked for, counted by
/// register key, and the carries read, by locator coordinates.
struct Reads {
    cells: std::collections::HashMap<[u8; 32], usize>,
    carries: Vec<([u8; 32], [u8; 32], u64)>,
}

impl Reads {
    /// Forget what was read so far.
    fn start() {
        asked_cells::take();
        carry_reads::take();
    }

    /// What was read since [`start`](Self::start).
    fn taken() -> Self {
        Self {
            cells: asked_cells::take(),
            carries: carry_reads::take(),
        }
    }

    /// The positions of `device`, among `1..=through`, whose register key was
    /// asked for, with how many times.
    fn positions_of(&self, device: &TestDevice, through: u64) -> Vec<(u64, usize)> {
        (1..=through)
            .filter_map(|position| {
                let key = dsm::economic::register::economic_root_register_key(
                    &device.genesis,
                    &device.device_id,
                    position,
                );
                let n = self.cells.get(&key).map_or(0, |n| *n);
                (n > 0).then_some((position, n))
            })
            .collect()
    }

    /// The positions of `device`, among `1..=through`, that were read.
    fn read_of(&self, device: &TestDevice, through: u64) -> Vec<u64> {
        self.positions_of(device, through)
            .into_iter()
            .map(|(position, _)| position)
            .collect()
    }

    /// The positions of `device` whose carry was read, in order.
    fn carries_of(&self, device: &TestDevice) -> Vec<u64> {
        self.carries
            .iter()
            .filter(|(g, d, _)| (*g, *d) == (device.genesis, device.device_id))
            .map(|(_, _, q)| *q)
            .collect()
    }

    /// Of `payer`, exactly this payment's carry was read, and nothing of its
    /// register but the paying position: the bound a payee is held to.
    fn only_the_paying_step(&self, payer: &TestDevice, paid_at: u64, through: u64, when: &str) {
        let carries = self.carries_of(payer);
        assert!(!carries.is_empty(), "{when}: the carry of the payment was read");
        assert!(
            carries.iter().all(|q| *q == paid_at),
            "{when}: no carry of the payer's but the one at {paid_at}: {carries:?}"
        );
        assert_eq!(
            self.read_of(payer, through),
            vec![paid_at],
            "{when}: of the payer's register, the paying position alone"
        );
    }

    /// Nothing of `device` was read: no carry, no register position up to
    /// `through`.
    fn nothing_of(&self, device: &TestDevice, through: u64, when: &str) {
        assert_eq!(self.carries_of(device), Vec::<u64>::new(), "{when}: a carry was read");
        assert_eq!(
            self.read_of(device, through),
            Vec::<u64>::new(),
            "{when}: a register position was read"
        );
    }
}

/// `receiver` takes in what was sent to it, its own carry proven after: what
/// was read meanwhile.
async fn accept(receiver: &TestDevice) -> Reads {
    Reads::start();
    let received = receiver.sync().await;
    assert!(received.success, "{:?}", received.errors);
    Reads::taken()
}

/// `payer` pays `payee` `amount`, the payee takes it in, and the relationship
/// is made ready for its next payment: the position the payer paid at, and
/// what the payee's acceptance read.
async fn pays(payer: &TestDevice, payee: &TestDevice, amount: u64) -> (u64, Reads) {
    let sent = payer.send(payee, amount).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(payer);
    let read = accept(payee).await;
    let finalized = payer.sync().await;
    assert!(finalized.success, "{:?}", finalized.errors);
    let released = payee.sync().await;
    assert!(released.success, "{:?}", released.errors);
    (paid_at, read)
}

/// `device`'s admitted position, entered.
fn admitted_position(device: &TestDevice) -> u64 {
    device.enter();
    client_db::economic_lineage::get_admitted_coordinate()
        .expect("read")
        .expect("an admitted position")
        .0
}

/// The head of `payer` the entered `receiver` keeps, if any.
fn kept_of(receiver: &TestDevice, payer: &TestDevice) -> Option<u64> {
    receiver.enter();
    client_db::economic_lineage::kept_state_below(&payer.genesis, &payer.device_id, u64::MAX)
        .expect("the kept state reads")
        .map(|kept| kept.economic_position())
}

/// A PAYER WHO PAID OTHERS IS ACCEPTED THROUGH ITS CARRY, READING ONE POSITION
/// (carries the properties of the removed
/// `a_payment_after_the_payers_dealings_with_others_is_accepted`,
/// `acceptance_walks_the_history_once_then_one_position`,
/// `each_acceptance_reads_the_payer_from_what_the_receiver_kept` and
/// `the_poller_walks_a_contact_forward_before_its_payment_arrives`). A pays C
/// three times, then pays B, which kept nothing of A: B accepts through A's
/// carry, reading that carry and A's paying position alone, nothing of C, and
/// keeps A's head there. A pays C three times more while B is idle, then pays
/// B again: B, holding the older head, accepts across the gap the same way, at
/// the same cost. A second look at the accepted position reads it alone.
/// MUTATION CONTROL: reading the payer toward the step (the removed walk), or
/// accepting a step without its carry, turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payer_who_paid_others_is_accepted_through_its_carry_reading_one_position() {
    let (p, c) = three_devices().await;
    for _ in 0..3 {
        pays(&p.a, &c, 1).await;
    }
    let c_head = admitted_position(&c);
    assert_eq!(kept_of(&p.b, &p.a), None, "B kept nothing of A");

    let sent = p.a.send(&p.b, 1).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(&p.a);
    assert!(paid_at > 4, "A's faucet claim and three steps for C precede it");
    let first = accept(&p.b).await;
    assert_eq!(p.b.era_balance(), 1, "B took A's payment in");
    first.only_the_paying_step(&p.a, paid_at, paid_at + 1, "B, holding nothing of A");
    first.nothing_of(&c, c_head + 1, "B's first acceptance, of C");
    assert_eq!(kept_of(&p.b, &p.a), Some(paid_at), "B kept A's head from its carry");
    // B kept, beside A's head, the history root and authority fact of the carry it accepted that head through: A's
    // parent carry for a conditional carry of A one position on, the same as the carry's own (from the claim bytes
    // it was bound to).
    p.b.enter();
    let kept = client_db::economic_lineage::kept_state_below(&p.a.genesis, &p.a.device_id, u64::MAX)
        .expect("the kept state reads")
        .expect("B kept A's head");
    let carried = crate::sdk::payer_carries::accepted_carry(&p.a.genesis, &p.a.device_id, paid_at)
        .expect("the carry B accepted A's step through");
    assert_eq!(
        kept.kept_carry(),
        Some(&dsm::economic::peer_lineage::KeptCarry {
            history: carried.carried.history,
            authority: carried.carried.authority,
        })
    );
    assert_eq!(kept.parent_carry(), Some(carried.parent_carry().expect("the carry's claim bytes name it")));
    let finalized = p.a.sync().await;
    assert!(finalized.success, "{:?}", finalized.errors);
    let released = p.b.sync().await;
    assert!(released.success, "{:?}", released.errors);

    for _ in 0..3 {
        pays(&p.a, &c, 1).await;
    }
    let c_head = admitted_position(&c);
    assert_eq!(kept_of(&p.b, &p.a), Some(paid_at), "B was idle while A paid C");

    let sent = p.a.send(&p.b, 1).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_again = admitted_position(&p.a);
    assert!(paid_again > paid_at + 3, "three steps for C between A's payments to B");
    let second = accept(&p.b).await;
    assert_eq!(p.b.era_balance(), 2, "B took A's second payment in");
    second.only_the_paying_step(&p.a, paid_again, paid_again + 1, "B, holding A's older head");
    second.nothing_of(&c, c_head + 1, "B's second acceptance, of C");
    assert_eq!(kept_of(&p.b, &p.a), Some(paid_again), "B's head of A advanced");
    let cost = |r: &Reads, at: u64| r.positions_of(&p.a, at + 1).last().expect("the paying position").1;
    assert_eq!(
        cost(&second, paid_again),
        cost(&first, paid_at),
        "an acceptance across six steps of A's costs what the first did"
    );

    p.b.enter();
    Reads::start();
    let again = verify(p.a.genesis, p.a.device_id, paid_again)
        .await
        .expect("an accepted position verifies again");
    assert_eq!(again.validated_root().economic_position(), paid_again);
    Reads::taken().only_the_paying_step(&p.a, paid_again, paid_again + 1, "a second look");
}

/// A CREDIT'S SOURCE IS CHECKED THROUGH CARRIES (carries the properties of the
/// removed `a_credits_source_is_checked_from_what_the_receiver_kept`). C pays
/// A, and A pays B. B accepts A's payment through A's carry alone: A's credit
/// from C is inside it, so B reads nothing of C and none of A's positions but
/// the paying one. Asked for A's credit step itself, B checks it through A's
/// carry of it and its source through C's carry of the paying step: A's credit
/// position and C's paying position are read, nothing before either.
/// MUTATION CONTROL: accepting A's credit without its source accepted through
/// C's carry (`carried_step`'s `bound_debits`), or reading either register
/// toward the step, turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_credits_source_is_checked_through_carries() {
    let (p, c) = three_devices().await;
    let (c_paid_at, _) = pays(&c, &p.a, 30).await;
    let a_credited_at = admitted_position(&p.a);
    let sent = p.a.send(&p.b, 20).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let a_paid_at = admitted_position(&p.a);
    assert!(a_credited_at < a_paid_at, "A's credit precedes its payment to B");

    let accepted = accept(&p.b).await;
    assert_eq!(p.b.era_balance(), 20, "B took A's payment in");
    accepted.only_the_paying_step(&p.a, a_paid_at, a_paid_at + 1, "B's acceptance");
    accepted.nothing_of(&c, c_paid_at + 1, "B's acceptance, of C");

    p.b.enter();
    Reads::start();
    let credit = verify(p.a.genesis, p.a.device_id, a_credited_at)
        .await
        .expect("A's credit step is accepted through its carry, its source through C's");
    assert_eq!(credit.validated_root().economic_position(), a_credited_at);
    let read = Reads::taken();
    read.only_the_paying_step(&p.a, a_credited_at, a_paid_at + 1, "A's credit step");
    read.only_the_paying_step(&c, c_paid_at, c_paid_at + 1, "its source");
}

/// EVERY RECEIVER ACCEPTS THE PAYER ALIKE THROUGH ITS CARRY (carries the
/// properties of the removed `every_receiver_walks_the_payer_from_what_it_kept`
/// and `a_contact_with_a_history_is_walked_when_it_is_added`). D adds A after
/// A's funding; B added A before. A pays D, then pays B the same amount. Both
/// accept, both admit the credit as the same position of their own, and each
/// reads A's carry of its own payment and A's paying position alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn every_receiver_accepts_the_payer_alike_through_its_carry() {
    let p = Pair::boot(100, 0).await;
    let mut d = TestDevice::create("D", 0x0D);
    d.boot(&p.fleet).await;
    d.add_and_establish(&p.a).await;
    p.a.add_and_establish(&d).await;

    let (to_d_at, d_read) = pays(&p.a, &d, 10).await;
    let sent = p.a.send(&p.b, 10).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let to_b_at = admitted_position(&p.a);
    let b_read = accept(&p.b).await;

    assert_eq!(d.era_balance(), 10);
    assert_eq!(p.b.era_balance(), 10);
    assert_eq!(
        admitted_position(&d),
        admitted_position(&p.b),
        "both admit the credit as the same position of their own"
    );
    d_read.only_the_paying_step(&p.a, to_d_at, to_d_at + 1, "D, added after A's funding");
    b_read.only_the_paying_step(&p.a, to_b_at, to_b_at + 1, "B, added before it");
    assert_eq!(kept_of(&d, &p.a), Some(to_d_at));
    assert_eq!(kept_of(&p.b, &p.a), Some(to_b_at));
}

/// A READER CHECKS A PEER'S STEP THROUGH ITS CARRY ALONE (carries the
/// properties of the removed `a_read_walks_the_peer_from_what_the_reader_kept`).
/// A pays C twice; B, which takes nothing from A, checks each of A's paying
/// steps, each through A's carry of it, reading A's paying position alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_reader_checks_a_peers_step_through_its_carry_alone() {
    let (p, c) = three_devices().await;
    let sent = p.a.send(&c, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_at = admitted_position(&p.a);

    p.b.enter();
    Reads::start();
    let first = verify(p.a.genesis, p.a.device_id, paid_at)
        .await
        .expect("A's paying step is accepted through its carry");
    assert_eq!(first.validated_root().economic_position(), paid_at);
    Reads::taken().only_the_paying_step(&p.a, paid_at, paid_at + 1, "the first read");

    // C takes in A's first payment, which A's relationship with C waits for
    // before it sends again.
    accept(&c).await;
    let finalized = p.a.sync().await;
    assert!(finalized.success, "{:?}", finalized.errors);
    let released = c.sync().await;
    assert!(released.success, "{:?}", released.errors);
    let sent = p.a.send(&c, 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    let paid_again = admitted_position(&p.a);

    p.b.enter();
    Reads::start();
    let again = verify(p.a.genesis, p.a.device_id, paid_again)
        .await
        .expect("A's second paying step is accepted through its carry");
    assert_eq!(again.validated_root().economic_position(), paid_again);
    Reads::taken().only_the_paying_step(&p.a, paid_again, paid_again + 1, "the second read");
}
