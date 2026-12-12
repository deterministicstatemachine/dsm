//! A peer credit's acceptance bundle and both sides' EK chains, on the bytes of a credit Core's own check
//! accepted (`economic_credit.bin`, see `credit.rs`), each EK predecessor taken from authenticated keys.
//!
//! The vector carries every EK step the bundle's predecessors stand on, back to each relationship's first
//! (its predecessor absent, certified by the AK). Taken in once each, forward from the AK, they give the keys
//! the bundle's certificates must verify under; nothing is fetched behind them.

use std::collections::BTreeMap;
use vault_step::acceptance::{self, Party};
use vault_step::econ::{
    StepInputs, TAG_OPERATION_DIGEST, authority, debit_step_unsigned, faucet_manifest, successor_pair, vector_fields,
};
use vault_step::econ_program::{credit_vector_object, credit_vector_payer};
use vault_step::ek::{self, Keys};
use vault_step::reference::{D32, h};
use vault_step::spx;

const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

fn d32(f: &BTreeMap<&str, &[u8]>, name: &str) -> D32 {
    f[name].try_into().expect("32 bytes")
}

fn objects<'a>(f: &BTreeMap<&str, &'a [u8]>, ns: &str) -> Vec<(D32, &'a [u8])> {
    let n = u64::from_be_bytes(f["objects"].try_into().expect("a count"));
    (0..n)
        .filter(|i| f[format!("obj{i}_ns").as_str()] == ns.as_bytes())
        .map(|i| (d32(f, &format!("obj{i}_addr")), f[format!("obj{i}_bytes").as_str()]))
        .collect()
}

/// What the check needs from the vector, every value derived from Core's bytes.
struct Case<'a> {
    bundle: &'a [u8],
    bundle_addr: D32,
    steps: Vec<(D32, &'a [u8])>,
    a: (D32, [u8; spx::PK_BYTES]),
    b: (D32, [u8; spx::PK_BYTES]),
    a_cleared_digest: D32,
    a_child: D32,
    b_pair: (D32, D32),
    rel: D32,
}

fn case<'a>(f: &BTreeMap<&str, &'a [u8]>) -> Case<'a> {
    let [(bundle_addr, bundle)] = objects(f, "DSM/peer-transfer-acceptance/v1")[..] else {
        panic!("one acceptance bundle")
    };
    let payer: StepInputs<'a> = credit_vector_payer(f).expect("A's debit inputs");
    let debit = debit_step_unsigned(&payer).expect("A's debit, every check but its signatures");

    let (b_claim, _) = vault_step::econ::claim(f["b_claim_1"]).expect("B's claim");
    let (b_manifest, acceptance_addr) =
        faucet_manifest(credit_vector_object(f, "DSM/economic-admission-manifest/v1", &b_claim.manifest_addr).expect("B's manifest"))
            .expect("B's manifest decodes");
    assert_eq!(acceptance_addr, bundle_addr, "B's manifest names the bundle");
    let (b_genesis, b_device) = (d32(f, "b_genesis"), d32(f, "b_device"));
    let (b_authority, _) = authority(
        credit_vector_object(f, "DSM/economic-authority-evidence/v1", &b_manifest.authority_addr).expect("B's authority"),
        &b_genesis,
        &b_device,
        &b_manifest.authority_position,
    )
    .expect("B's authority");
    let b_pair = successor_pair(
        credit_vector_object(f, "DSM/economic-dsm-successor-evidence/v1", &b_manifest.successor_addr).expect("B's successor"),
    )
    .expect("B's successor tip");
    Case {
        bundle,
        bundle_addr,
        steps: objects(f, "DSM/ek-cert-step/v1"),
        a: (payer.device, debit.authority.key),
        b: (b_device, b_authority.key),
        a_cleared_digest: debit.successor.cleared_operation_digest,
        a_child: debit.successor.c_dsm_plus,
        b_pair,
        rel: ek::relationship(&payer.device, &b_device),
    }
}

/// Take in each side's chain behind the bundle, forward from the AK: a step whose predecessor is already in
/// the set (or absent) goes in; repeat until every step is in.
fn keys(c: &Case<'_>, signer_of: impl Fn(&ek::Step<'_>) -> (D32, [u8; spx::PK_BYTES])) -> Keys {
    let mut keys = Keys::default();
    let mut left: Vec<ek::Step<'_>> = c.steps.iter().map(|(_, bytes)| ek::step(bytes).expect("an EK step")).collect();
    while !left.is_empty() {
        let before = left.len();
        let mut i = 0;
        while i < left.len() {
            let (signer, ak) = signer_of(&left[i]);
            let ready = left[i].prior.is_none_or(|p| keys.get(&signer, &c.rel, &p).is_some());
            if ready {
                keys.take(&signer, &c.rel, &ak, &left[i]).expect("the step's certificate verifies under its predecessor");
                left.remove(i);
            } else {
                i += 1;
            }
        }
        assert!(left.len() < before, "every step stands on an authenticated predecessor");
    }
    keys
}

/// Which side a step is: the one whose AK (at a first step) or chain its certificate verifies under. In the
/// vector each side has one step, its relationship's first.
fn signer_by_ak<'c>(c: &'c Case<'_>) -> impl Fn(&ek::Step<'_>) -> (D32, [u8; spx::PK_BYTES]) + 'c {
    move |s| {
        let m = ek::cert_hash(&s.ek_pk, &s.h_n);
        if spx::verifies(&c.a.1, &m, s.cert) {
            c.a
        } else {
            c.b
        }
    }
}

#[test]
fn cores_acceptance_holds_from_authenticated_keys() {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let c = case(&f);
    let acc = acceptance::acceptance(c.bundle).expect("the bundle decodes as Core decodes it");
    assert_eq!(acc.addr, c.bundle_addr, "the bundle's address is its hash");
    assert_eq!(h(TAG_OPERATION_DIGEST, &[acc.operation]), c.a_cleared_digest, "the request carries A's cleared operation");
    assert_eq!(c.steps.len(), 2, "one EK step behind each side");
    for (addr, bytes) in &c.steps {
        let s = ek::step(bytes).expect("an EK step");
        assert_eq!(s.addr, *addr, "a step's address is its hash");
        assert!(s.prior.is_none(), "each is its relationship's first step");
    }
    let keys = keys(&c, signer_by_ak(&c));
    let (a, b) = (Party { device: c.a.0, ak: &c.a.1 }, Party { device: c.b.0, ak: &c.b.1 });
    acceptance::check(&acc, &a, &b, &keys, acc.operation, &c.a_child, &c.b_pair).expect("Core's acceptance holds");

    // The steps the bundle certifies are the next predecessors: each side's new key, at the receipt's parent tip.
    let a_next = acceptance::step_bytes(&acc.ek_pk_a, acc.ek_cert_a, &acc.parent_tip, acc.a_prior.as_ref());
    let b_next = acceptance::step_bytes(&acc.ek_pk_b, acc.ek_cert_b, &acc.parent_tip, acc.b_prior.as_ref());
    let mut keys = keys;
    for (signer, ak, bytes) in [(c.a.0, c.a.1, &a_next), (c.b.0, c.b.1, &b_next)] {
        let s = ek::step(bytes).expect("the new step decodes");
        keys.take(&signer, &c.rel, &ak, &s).expect("the new step is taken in from its predecessor");
        assert_eq!(keys.get(&signer, &c.rel, &s.addr), Some(&s.ek_pk));
        assert_eq!(keys.get(&signer, &[5; 32], &s.addr), None, "bound to its relationship");
    }
}

#[test]
fn a_predecessor_never_authenticated_is_refused() {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let c = case(&f);
    let acc = acceptance::acceptance(c.bundle).expect("the bundle");
    let (a, b) = (Party { device: c.a.0, ak: &c.a.1 }, Party { device: c.b.0, ak: &c.b.1 });
    // No keys taken in: both predecessors are absent from the set, and nothing is fetched.
    assert_eq!(
        acceptance::check(&acc, &a, &b, &Keys::default(), acc.operation, &c.a_child, &c.b_pair),
        Err(vault_step::econ::Refused("the EK predecessor is not an authenticated key"))
    );
    // A step whose predecessor is not in the set is not taken in.
    let (_, bytes) = c.steps[0];
    let s = ek::step(bytes).expect("an EK step");
    let orphan = acceptance::step_bytes(&s.ek_pk, s.cert, &s.h_n, Some(&[7; 32]));
    let orphan = ek::step(&orphan).expect("decodes");
    assert!(Keys::default().take(&c.a.0, &c.rel, &c.a.1, &orphan).is_err());
    // A predecessor authenticated on another relationship does not serve this one.
    let mut elsewhere = Keys::default();
    let first = ek::step(c.steps[0].1).expect("an EK step");
    let (signer, ak) = signer_by_ak(&c)(&first);
    elsewhere.take(&signer, &[5; 32], &ak, &first).expect("taken in on another relationship");
    let next = acceptance::step_bytes(&s.ek_pk, s.cert, &s.h_n, Some(&first.addr));
    let next = ek::step(&next).expect("decodes");
    assert_eq!(
        elsewhere.expected(&signer, &c.rel, &ak, next.prior.as_ref()),
        Err(vault_step::econ::Refused("the EK predecessor is not an authenticated key"))
    );
}

#[test]
fn a_step_is_taken_in_once_and_only_under_its_own_signer() {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let c = case(&f);
    let keys = keys(&c, signer_by_ak(&c));
    for (_, bytes) in &c.steps {
        let s = ek::step(bytes).expect("an EK step");
        let (signer, ak) = signer_by_ak(&c)(&s);
        let other = if signer == c.a.0 { c.b } else { c.a };
        assert!(keys.clone().take(&signer, &c.rel, &ak, &s).is_err(), "never twice");
        assert!(Keys::default().take(&other.0, &c.rel, &other.1, &s).is_err(), "not under the other device's AK");
    }
}

#[test]
fn each_acceptance_check_refuses_its_own_lie() {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let c = case(&f);
    let keys = keys(&c, signer_by_ak(&c));
    let (a, b) = (Party { device: c.a.0, ak: &c.a.1 }, Party { device: c.b.0, ak: &c.b.1 });
    let good = acceptance::acceptance(c.bundle).expect("the bundle");
    let refuse = |acc: &acceptance::Acceptance<'_>, op: &[u8], child: &D32, pair: &(D32, D32)| {
        acceptance::check(acc, &a, &b, &keys, op, child, pair).is_err()
    };
    let mut other_op = good.operation.to_vec();
    other_op[40] ^= 1;
    assert!(refuse(&good, &other_op, &c.a_child, &c.b_pair), "another operation");
    assert!(refuse(&good, good.operation, &[9; 32], &c.b_pair), "another debit successor");
    assert!(refuse(&good, good.operation, &c.a_child, &(c.b_pair.1, c.b_pair.0)), "another B pair");
    let swapped = acceptance::Acceptance { devid_a: good.devid_b, devid_b: good.devid_a, ..good.clone() };
    assert!(refuse(&swapped, good.operation, &c.a_child, &c.b_pair), "the parties swapped");
    let other_tip = acceptance::Acceptance { parent_tip: [3; 32], ..good.clone() };
    assert!(refuse(&other_tip, good.operation, &c.a_child, &c.b_pair), "certificates over another tip");
    let other_commitment = acceptance::Acceptance { commitment: [4; 32], ..good.clone() };
    assert!(refuse(&other_commitment, good.operation, &c.a_child, &c.b_pair), "signatures over another commitment");
    let keys_swapped = acceptance::Acceptance { ek_pk_a: good.ek_pk_b, ek_pk_b: good.ek_pk_a, ..good.clone() };
    assert!(refuse(&keys_swapped, good.operation, &c.a_child, &c.b_pair), "the EK keys swapped");
}

#[test]
fn a_changed_bundle_byte_is_refused_or_changes_what_is_signed() {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let c = case(&f);
    let keys = keys(&c, signer_by_ak(&c));
    let (a, b) = (Party { device: c.a.0, ak: &c.a.1 }, Party { device: c.b.0, ak: &c.b.1 });
    let good = acceptance::acceptance(c.bundle).expect("the bundle");
    // Bytes in each part: the request's operation, the receipt's committed fields, the countersign's pair.
    for at in [49_900, 50_100, 50_300, 150_250, 250_100, 250_130] {
        let mut bytes = c.bundle.to_vec();
        bytes[at] ^= 1;
        match acceptance::acceptance(&bytes) {
            Err(_) => {}
            Ok(acc) => assert!(
                acceptance::check(&acc, &a, &b, &keys, good.operation, &c.a_child, &c.b_pair).is_err(),
                "byte {at}: a changed bundle does not pass"
            ),
        }
    }
}

#[test]
fn the_committed_key_tree_opens_and_appends_as_the_set_admits() {
    use vault_step::ek::{KeyTree, key_appended, key_holds, key_leaf};
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let c = case(&f);
    let mut tree = KeyTree::default();
    for (_, bytes) in &c.steps {
        let s = ek::step(bytes).expect("an EK step");
        let (signer, _) = signer_by_ak(&c)(&s);
        let (e, n) = (tree.commitment(), tree.count());
        let leaf = key_leaf(&signer, &c.rel, &s.addr, &s.ek_pk);
        let after = key_appended(&e, n, &leaf, &tree.siblings(n)).expect("appended at the count");
        tree.append(&signer, &c.rel, &s.addr, &s.ek_pk);
        assert_eq!(after, tree.commitment(), "the append the program makes is the tree's");
        // A filled leaf cannot be written again: the siblings at an old index fold the old leaf, not the empty one.
        assert!(key_appended(&tree.commitment(), n, &leaf, &tree.siblings(n)).is_err());
    }
    for (_, bytes) in &c.steps {
        let s = ek::step(bytes).expect("an EK step");
        let (signer, _) = signer_by_ak(&c)(&s);
        let (i, key) = tree.find(&signer, &c.rel, &s.addr).expect("taken in");
        let leaf = key_leaf(&signer, &c.rel, &s.addr, &key);
        assert!(key_holds(&tree.commitment(), tree.count(), i, &leaf, &tree.siblings(i)));
        let other = if signer == c.a.0 { c.b.0 } else { c.a.0 };
        assert!(!key_holds(&tree.commitment(), tree.count(), i, &key_leaf(&other, &c.rel, &s.addr, &key), &tree.siblings(i)));
        assert!(!key_holds(&tree.commitment(), tree.count(), i, &key_leaf(&signer, &[5; 32], &s.addr, &key), &tree.siblings(i)));
        assert!(!key_holds(&tree.commitment(), tree.count() + 1, i, &leaf, &tree.siblings(i)), "bound to the count");
    }
}

/// The credit as the proofs split it (`credit_facts`): the acceptance fact from the bundle, the step's obligations
/// from the fact and the committed keys, and the five signatures under the keys and messages the fact names. On Core's bundle and each lie, the split
/// accepts exactly when Core's check does.
#[test]
fn the_split_check_is_cores_check() {
    use vault_step::credit_facts::{AcceptanceFact, Appends, KeyState, Keys as CreditKeys, Opened, Signers, obligations, signatures_hold};
    use vault_step::ek::KeyTree;
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let c = case(&f);
    let keys = keys(&c, signer_by_ak(&c));
    let (a, b) = (Party { device: c.a.0, ak: &c.a.1 }, Party { device: c.b.0, ak: &c.b.1 });
    let good = acceptance::acceptance(c.bundle).expect("the bundle");
    let cleared = h(TAG_OPERATION_DIGEST, &[good.operation]);
    // The register's keys before: each side's step behind the bundle (its relationship's first, prior absent),
    // taken in as an EK sync takes in steps made outside a credit.
    let rel = ek::relationship(&a.device, &b.device);
    let mut own = KeyTree::default();
    for (_, bytes) in &c.steps {
        let s = ek::step(bytes).expect("an EK step");
        let (signer, _) = signer_by_ak(&c)(&s);
        own.append(&signer, &rel, &s.addr, &s.ek_pk);
    }
    let (e, n) = (own.commitment(), own.count());
    let payer = KeyTree::default().commitment();
    let state = KeyState { own: &e, own_count: n, payer: &payer };
    let open = |signer: &D32, prior: Option<D32>| -> Option<Opened> {
        // The opening of the step the bundle names, when the register holds it; else the real step's opening.
        let (index, key) = match prior.and_then(|p| own.find(signer, &rel, &p)) {
            Some(found) => found,
            None => own.find(signer, &rel, &ek::step(c.steps[0].1).expect("a step").addr).or(own.find(signer, &rel, &ek::step(c.steps[1].1).expect("a step").addr))?,
        };
        prior.map(|_| Opened { keys: CreditKeys::Own, count: n, index, key, siblings: own.siblings(index) })
    };
    let split = |acc: &acceptance::Acceptance<'_>, op: &D32, child: &D32, pair: &(D32, D32)| -> bool {
        let (oa, ob) = (open(&a.device, acc.a_prior), open(&b.device, acc.b_prior));
        let signers = Signers { sender_ak: *a.ak, prev_a: oa.as_ref().map_or(*a.ak, |o| o.key), prev_b: ob.as_ref().map_or(*b.ak, |o| o.key) };
        let fact = AcceptanceFact::of(acc, &signers);
        let mut after = own.clone();
        let sib_a = after.siblings(n);
        after.append(&a.device, &rel, &fact.a_step, &fact.ek_pk_a);
        let appends = Appends { a: sib_a, b: after.siblings(n + 1) };
        match obligations(&fact, &a, &b, op, child, pair, &state, oa.as_ref(), ob.as_ref(), &appends) {
            Err(e) => {
                eprintln!("split refuses: {e:?}");
                false
            }
            Ok(o) => {
                after.append(&b.device, &rel, &fact.b_step, &fact.ek_pk_b);
                assert_eq!(o.keys_after, after.commitment(), "the keys after are the tree's with both steps");
                signatures_hold(acc, &fact)
            }
        }
    };
    let core = |acc: &acceptance::Acceptance<'_>, op: &[u8], child: &D32, pair: &(D32, D32)| {
        acceptance::check(acc, &a, &b, &keys, op, child, pair).is_ok()
    };
    assert!(core(&good, good.operation, &c.a_child, &c.b_pair));
    assert!(split(&good, &cleared, &c.a_child, &c.b_pair), "the split accepts Core's credit");
    let mut other_op = good.operation.to_vec();
    other_op[40] ^= 1;
    let other_cleared = h(TAG_OPERATION_DIGEST, &[&other_op]);
    let swapped = acceptance::Acceptance { devid_a: good.devid_b, devid_b: good.devid_a, ..good.clone() };
    let other_tip = acceptance::Acceptance { parent_tip: [3; 32], ..good.clone() };
    let other_commitment = acceptance::Acceptance { commitment: [4; 32], ..good.clone() };
    let keys_swapped = acceptance::Acceptance { ek_pk_a: good.ek_pk_b, ek_pk_b: good.ek_pk_a, ..good.clone() };
    let mut bad_sig = good.sig_a.to_vec();
    bad_sig[100] ^= 1;
    let bad_sig_a = acceptance::Acceptance { sig_a: &bad_sig, ..good.clone() };
    let prior_named = acceptance::Acceptance { a_prior: Some([6; 32]), ..good.clone() };
    let cases: Vec<(&str, &acceptance::Acceptance<'_>, (&[u8], D32), D32, (D32, D32))> = vec![
        ("another operation", &good, (&other_op, other_cleared), c.a_child, c.b_pair),
        ("another debit successor", &good, (good.operation, cleared), [9; 32], c.b_pair),
        ("another B pair", &good, (good.operation, cleared), c.a_child, (c.b_pair.1, c.b_pair.0)),
        ("the parties swapped", &swapped, (good.operation, cleared), c.a_child, c.b_pair),
        ("certificates over another tip", &other_tip, (good.operation, cleared), c.a_child, c.b_pair),
        ("signatures over another commitment", &other_commitment, (good.operation, cleared), c.a_child, c.b_pair),
        ("the EK keys swapped", &keys_swapped, (good.operation, cleared), c.a_child, c.b_pair),
        ("sig_a changed", &bad_sig_a, (good.operation, cleared), c.a_child, c.b_pair),
        ("a predecessor no key opens", &prior_named, (good.operation, cleared), c.a_child, c.b_pair),
    ];
    for (what, acc, (op, op_cleared), child, pair) in cases {
        assert!(!core(acc, op, &child, &pair), "{what}: Core accepts");
        assert!(!split(acc, &op_cleared, &child, &pair), "{what}: the split accepts");
    }
}

/// The EK sync: each relationship's ESTABLISH step taken in once, from the AK (its prior absent), its certificate
/// verified, appended at the count; the keys after are the tree's. A step under the other device's AK, a changed
/// certificate byte, siblings of another count, and a prior the keys do not hold are refused.
#[test]
fn the_ek_sync_takes_each_step_in_once_from_its_predecessor() {
    use vault_step::credit_facts::{Keys as CreditKeys, Opened, SyncStep, ek_sync_step};
    use vault_step::ek::KeyTree;
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let c = case(&f);
    let mut tree = KeyTree::default();
    for (_, bytes) in &c.steps {
        let s = ek::step(bytes).expect("an EK step");
        let (signer, ak) = signer_by_ak(&c)(&s);
        let counterparty = if signer == c.a.0 { c.b.0 } else { c.a.0 };
        let other_ak = if signer == c.a.0 { c.b.1 } else { c.a.1 };
        let (e, n) = (tree.commitment(), tree.count());
        fn step(signer: D32, ak: [u8; spx::PK_BYTES], bytes: &[u8], append: Vec<D32>) -> SyncStep<'_> {
            SyncStep { bytes, signer, ak, opened: None, append }
        }
        let after = ek_sync_step(&e, n, &counterparty, &step(signer, ak, bytes, tree.siblings(n))).expect("taken in");
        assert!(ek_sync_step(&e, n, &counterparty, &step(signer, other_ak, bytes, tree.siblings(n))).is_err(), "under the other AK");
        let mut changed = bytes.to_vec();
        changed[2000] ^= 1;
        assert!(ek_sync_step(&e, n, &counterparty, &step(signer, ak, &changed, tree.siblings(n))).is_err(), "a changed certificate");
        if n > 0 {
            assert!(ek_sync_step(&e, n, &counterparty, &step(signer, ak, bytes, tree.siblings(n - 1))).is_err(), "another count's siblings");
        }
        // Opened when the step names no prior: refused (a first step is checked under the AK).
        let opened = Opened { keys: CreditKeys::Own, count: n, index: 0, key: ak, siblings: tree.siblings(0) };
        let with_opening = SyncStep { opened: Some(opened), ..step(signer, ak, bytes, tree.siblings(n)) };
        assert!(ek_sync_step(&e, n, &counterparty, &with_opening).is_err(), "an opening for a first step");
        tree.append(&signer, &c.rel, &s.addr, &s.ek_pk);
        assert_eq!(after, tree.commitment(), "the sync's keys are the tree's");
    }
    // A step naming a prior the keys do not hold.
    let s0 = ek::step(c.steps[0].1).expect("a step");
    let (signer, ak) = signer_by_ak(&c)(&s0);
    let counterparty = if signer == c.a.0 { c.b.0 } else { c.a.0 };
    let named = acceptance::step_bytes(&s0.ek_pk, s0.cert, &s0.h_n, Some(&[8; 32]));
    let (index, key) = tree.find(&signer, &c.rel, &s0.addr).expect("taken in");
    let opened = Opened { keys: CreditKeys::Own, count: tree.count(), index, key, siblings: tree.siblings(index) };
    let s = SyncStep { bytes: &named, signer, ak, opened: Some(opened), append: tree.siblings(tree.count()) };
    assert!(ek_sync_step(&tree.commitment(), tree.count(), &counterparty, &s).is_err(), "a prior the keys do not hold");
}
