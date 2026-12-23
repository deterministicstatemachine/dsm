// SPDX-License-Identifier: MIT OR Apache-2.0

//! The econ-proof module's own tests: the engine and its two programs pinned; the history
//! witness kept from the last merge alone; from Core's repeated-payments vector (every object in it passed Core's
//! checks through the production route), A's faucet claim carried from RC_1, the payer's carry and the payee's credit
//! carry made by this module's engine, the bundle bound to the native debit, and every refusal the owner named; and,
//! from the faucet reserve's lineage vector (Core's verdicts on three releases in a row), the reserve-lineage carry
//! extended forward, its bundle, and each claim bound to its own release's carry.

use super::bind::{self, NativeDebit, NativeOwn};
use super::engine::{self, Node, RawCredit, RawStep, Recorder, D32};
use super::history;
use super::transport;
use econ_aggregation::{GuestVersion, OutputClaims};
use econ_vault_step as vs;
use std::collections::BTreeMap;

const VECTOR: &[u8] =
    include_bytes!("../../../../../../research/leanvm_econ/vectors/economic_credit_repeated.bin");
const RESERVE_VECTOR: &[u8] =
    include_bytes!("../../../../../../research/leanvm_econ/vectors/reserve_lineage.bin");
const TOKEN_VECTOR: &[u8] =
    include_bytes!("../../../../../../research/leanvm_econ/vectors/token_range.bin");
const SOFI_VECTOR: &[u8] =
    include_bytes!("../../../../../../research/leanvm_econ/vectors/sofi_range.bin");
const RESOLVED_VECTOR: &[u8] =
    include_bytes!("../../../../../../research/leanvm_econ/vectors/sofi_resolved.bin");

const NS_MANIFEST: &str = "DSM/economic-admission-manifest/v1";
const NS_WITNESS: &str = "DSM/economic-transition-witness/v1";
const NS_SUCCESSOR: &str = "DSM/economic-dsm-successor-evidence/v1";
const NS_AUTHORITY: &str = "DSM/economic-authority-evidence/v1";

// ── The engine ──────────────────────────────────────────────────────────────

#[test]
fn the_engine_is_pinned() {
    engine::engine_pinned().expect("the engine is the pinned one");
    assert_eq!(econ_verifier::TAG, b"leanvm-e1");
    assert_eq!(engine::econ_program_iv(), engine::ECON_PROGRAM_IV);
    // Its first program (vault steps alone) is another program: a proof of it is no proof of the economic one.
    let first = engine::hex(
        &econ_aggregation::guest_of(GuestVersion::V1)
            .bytecode()
            .fiat_shamir_iv(),
    );
    assert_eq!(
        first,
        "7f489e0e997e500b879cb88c0ceebf2ca13c7951c1f3a2aa1ac798b4f21b38d6"
    );
    assert_ne!(first, engine::econ_program_iv());
}

// ── The history witness ─────────────────────────────────────────────────────

#[test]
fn the_history_witness_follows_from_the_last_merge_alone() {
    let mut tree = vs::history::Fixed::default();
    let mut kept = history::first();
    for q in 1..=300u64 {
        assert_eq!(kept, tree.siblings(q), "the witness for position {q}");
        let byte = (q % 251) as u8;
        let entry = vs::history::Entry {
            network: [1; 32],
            genesis: [2; 32],
            device: [3; 32],
            position: q,
            claim: [byte; 32],
            root: [byte.wrapping_add(7); 32],
        };
        kept = history::next(&kept, &entry).expect("the next witness");
        tree.append(&entry);
    }
    let bytes = history::to_bytes(&kept);
    assert_eq!(
        history::from_bytes(&bytes).expect("the witness decodes"),
        kept
    );
    history::from_bytes(&bytes[1..]).expect_err("a witness cut short");
}

/// A setup's kept siblings, as the job keeps them: taken at the leaf the setup names (the position before it) from the
/// witness that leaf's merge used, then brought up to date with every later position's path. Setups at positions
/// far apart, next to each other, and across subtree boundaries, with every kind of position between them; each
/// kept set equals the whole tree's siblings of its leaf after every write.
#[test]
fn a_setups_siblings_follow_every_later_write_wherever_it_stands() {
    let setups = [2u64, 3, 9, 16, 17, 33, 64, 65, 100, 129, 255, 256, 257, 300];
    let mut tree = vs::history::Fixed::default();
    let mut witness = history::first();
    let mut before = history::first();
    let mut kept: BTreeMap<u64, Vec<D32>> = BTreeMap::new();
    for q in 1..=320u64 {
        let byte = (q % 251) as u8;
        let entry = vs::history::Entry {
            network: [1; 32],
            genesis: [2; 32],
            device: [3; 32],
            position: q,
            claim: [byte; 32],
            root: [byte.wrapping_add(7); 32],
        };
        let path = history::path(&witness, &entry).expect("the path");
        for (at, siblings) in kept.iter_mut() {
            history::track(siblings, *at, q, &path);
        }
        if setups.contains(&q) {
            let mut siblings = before.clone();
            history::track(&mut siblings, q - 1, q, &path);
            kept.insert(q - 1, siblings);
        }
        before = witness.clone();
        witness = history::next(&witness, &entry).expect("the next witness");
        tree.append(&entry);
        for (at, siblings) in &kept {
            assert_eq!(
                siblings,
                &tree.siblings(*at),
                "the setup leaf {at}'s siblings after position {q}"
            );
        }
    }
    assert_eq!(kept.len(), setups.len());
}

// ── Carries from Core's vector ──────────────────────────────────────────────

fn fields() -> BTreeMap<&'static str, &'static [u8]> {
    vs::econ::vector_fields(VECTOR).expect("Core's vector")
}

fn d32(f: &BTreeMap<&str, &[u8]>, name: &str) -> D32 {
    f[name].try_into().expect("32 bytes")
}

fn object(f: &BTreeMap<&'static str, &'static [u8]>, ns: &str, addr: &D32) -> Vec<u8> {
    vs::econ_program::credit_vector_object(f, ns, addr)
        .expect("an object Core read")
        .to_vec()
}

fn root(f: &BTreeMap<&str, &[u8]>, side: &str, q: u64) -> D32 {
    if q == 0 {
        vs::econ::empty_root()
    } else {
        d32(f, &format!("{side}_root_{q}"))
    }
}

/// A side's position `q` as the SDK reads it off the device: the claim and the four objects its manifest names.
fn raw(f: &BTreeMap<&'static str, &'static [u8]>, side: &str, q: u64) -> RawStep {
    let claim = f[format!("{side}_claim_{q}").as_str()].to_vec();
    let (c, _) = vs::econ::claim(&claim).expect("the claim");
    let manifest = object(f, NS_MANIFEST, &c.manifest_addr);
    let decoded =
        dsm::economic::decode::decode_admission_manifest(&manifest).expect("Core's manifest");
    let successor_addr = match decoded.substrate {
        dsm::economic::claim::AdmissionSubstrate::DsmSuccessor { evidence_addr } => evidence_addr,
        dsm::economic::claim::AdmissionSubstrate::OfflineBoundary { .. } => {
            panic!("a successor step")
        }
    };
    RawStep {
        network: f["network"].to_vec(),
        genesis: d32(f, &format!("{side}_genesis")),
        device: d32(f, &format!("{side}_device")),
        position_prev: q - 1,
        root_prev: root(f, side, q - 1),
        witness: object(f, NS_WITNESS, &decoded.transition_witness_addr),
        successor: object(f, NS_SUCCESSOR, &successor_addr),
        authority: object(f, NS_AUTHORITY, &decoded.authority_evidence_addr),
        claim,
        manifest,
    }
}

fn credit_of(r: RawStep) -> RawCredit {
    RawCredit {
        genesis: r.genesis,
        device: r.device,
        position_prev: r.position_prev,
        root_prev: r.root_prev,
        claim: r.claim,
        manifest: r.manifest,
        witness: r.witness,
        successor: r.successor,
        authority: r.authority,
    }
}

/// A's faucet claim at position 1 in Core's vector, a generation-1 release from R_0, as the wallet proves it: RC_1
/// from R_0 in its one proof ([`engine::extend_reserve`]), then A's carry of the claim in its one proof over it
/// ([`engine::prove_faucet`]).
fn vector_faucet_carry(f: &BTreeMap<&'static str, &'static [u8]>) -> Node {
    let (_, release) =
        vs::econ_program::vector_faucet(f, vs::econ_program::Side::A).expect("the faucet claim");
    let mut rec = Recorder::new("faucet position=1".into());
    let rc1 =
        engine::extend_reserve(None, release, &history::first(), &mut rec).expect("RC_1 from R_0");
    let a1 = engine::prove_faucet(
        &raw(f, "a", 1),
        release,
        &rc1,
        None,
        &history::first(),
        &mut rec,
    )
    .expect("A's faucet carry");
    let names: Vec<&str> = rec.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(
        names,
        ["reserve 1 step", "faucet claim"],
        "RC_1 and the claim, one proof each"
    );
    a1
}

fn set_id(r: &RawStep) -> D32 {
    vs::econ::claim(&r.claim)
        .expect("the claim")
        .0
        .storage_set_id
}

fn claim_ref(r: &RawStep) -> D32 {
    dsm::economic::claim_envelope::economic_root_claim_envelope_digest(&r.claim)
}

/// What the payee's native acceptance holds of A's debit at `q`.
fn native_debit(f: &BTreeMap<&'static str, &'static [u8]>, q: u64) -> NativeDebit {
    let r = raw(f, "a", q);
    NativeDebit {
        network: f["network"].to_vec(),
        set_id: set_id(&r),
        genesis: r.genesis,
        device: r.device,
        position: q,
        root: root(f, "a", q),
        claim_ref: claim_ref(&r),
    }
}

fn bundle_of(carry: &Node, debit: &RawStep) -> bind::Bundle {
    let (carry, carry_bytes) =
        bind::decode_carry(&bind::encode_carry(carry).expect("the carry encodes"))
            .expect("the carry decodes");
    let objects = bind::decode_objects(&bind::encode_objects(debit).expect("the objects encode"))
        .expect("the objects decode");
    bind::Bundle {
        carry,
        carry_bytes,
        objects,
    }
}

/// Payment 1 of Core's vector (A pays B at A's position 2, B's position 1), carried through this module: A's carry
/// proven, published as a bundle, bound by B to the debit Core accepted, B's credit carry proven from it and checked
/// against B's native post-state; then every refusal: a valid carry of another payment, a stale earlier carry of the
/// same payer, a carry of another device, a carry altered after it was made.
#[test]
fn a_payment_carried_end_to_end_and_every_unbound_carry_refused() {
    engine::init().expect("the engines");
    let f = fields();
    let a1 = vector_faucet_carry(&f);
    let a1_raw = raw(&f, "a", 1);
    let a1_own = NativeOwn {
        set_id: set_id(&a1_raw),
        genesis: a1_raw.genesis,
        device: a1_raw.device,
        position: 1,
        root: root(&f, "a", 1),
        claim_entry: dsm::storage_cell::entry_digest(&a1_raw.claim),
    };
    bind::check_own_carry(&a1, &a1_own).expect("A's faucet carry is its native post-state");
    let a2_raw = raw(&f, "a", 2);
    let mut rec = Recorder::new("payer position=2".into());
    let a2 = engine::prove_payment(
        &a2_raw,
        &a1,
        &history::next(
            &history::first(),
            &history::entry_of(&a1.0.economic.expect("A1 states")),
        )
        .expect("A's witness for 2"),
        &mut rec,
    )
    .expect("A's debit carry");
    let names: Vec<&str> = rec.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(names, ["debit payment"], "the debit is one proof");
    let a2_own = NativeOwn {
        set_id: set_id(&a2_raw),
        genesis: a2_raw.genesis,
        device: a2_raw.device,
        position: 2,
        root: root(&f, "a", 2),
        claim_entry: dsm::storage_cell::entry_digest(&a2_raw.claim),
    };
    bind::check_own_carry(&a2, &a2_own).expect("A's carry is its native post-state");

    // B binds A's bundle to the debit its native acceptance holds.
    let native1 = native_debit(&f, 2);
    let payer_debit = bind::check_payer_bundle(&bundle_of(&a2, &a2_raw), &native1)
        .expect("A's bundle binds to payment 1");
    assert_eq!(
        payer_debit, a2_raw,
        "the payer's debit the credit proof reads is the one Core accepted"
    );

    // B's credit carry, from A's bound carry, checked against B's native post-state.
    let b1_raw = raw(&f, "b", 1);
    let mut rec = Recorder::new("payee position=1".into());
    let b1 = engine::prove_credit(
        &credit_of(b1_raw.clone()),
        &payer_debit,
        || Ok(a2.clone()),
        None,
        &history::first(),
        &mut rec,
    )
    .expect("B's credit carry");
    let names: Vec<&str> = rec.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(
        names,
        ["credit"],
        "the credit is one proof, the payer's carry its source child"
    );
    let b1_own = NativeOwn {
        set_id: set_id(&b1_raw),
        genesis: b1_raw.genesis,
        device: b1_raw.device,
        position: 1,
        root: root(&f, "b", 1),
        claim_entry: dsm::storage_cell::entry_digest(&b1_raw.claim),
    };
    bind::check_own_carry(&b1, &b1_own).expect("B's carry is its native post-state");
    let wrong = NativeOwn {
        position: 2,
        ..b1_own.clone()
    };
    bind::check_own_carry(&b1, &wrong).expect_err("a carry checked against another position");
    let wrong = NativeOwn {
        root: root(&f, "b", 3),
        ..b1_own
    };
    bind::check_own_carry(&b1, &wrong).expect_err("a carry checked against another root");

    // A valid carry of another payment: A's carry of payment 1 with its objects, offered for payment 3 (A's debit at
    // 4): its objects are refused before the payee proves anything from them.
    let native3 = native_debit(&f, 4);
    let why = bind::check_payer_bundle(&bundle_of(&a2, &a2_raw), &native3)
        .expect_err("another payment's carry");
    assert!(why.contains("not the claim Core accepted"), "{why}");
    // The same carry with payment 3's own objects: still another payment's carry.
    let why = bind::check_payer_bundle(&bundle_of(&a2, &raw(&f, "a", 4)), &native3)
        .expect_err("another payment's carry");
    assert!(why.contains("another payment"), "{why}");

    // A stale earlier carry of the same payer: A's faucet carry at 1, offered for its debit at 2.
    let why =
        bind::check_payer_bundle(&bundle_of(&a1, &a2_raw), &native1).expect_err("a stale carry");
    assert!(why.contains("stale"), "{why}");

    // A carry of another device: B's carry, offered as A's.
    let why = bind::check_payer_bundle(&bundle_of(&b1, &a2_raw), &native1)
        .expect_err("another device's carry");
    assert!(
        why.contains("another register") || why.contains("another device"),
        "{why}"
    );
    // And A's carry where the payee's native acceptance names another device of the same register.
    let other_device = NativeDebit {
        device: [0x5A; 32],
        ..native1.clone()
    };
    let why = bind::check_payer_bundle(&bundle_of(&a2, &a2_raw), &other_device)
        .expect_err("another device");
    assert!(why.contains("names another position"), "{why}");
    // The carry alone, against that device, with objects already bound: refused as another device's.
    let why = bind::check_payer_carry(&a2, &other_device, &payer_debit)
        .expect_err("another device's carry");
    assert!(why.contains("another device"), "{why}");

    // A carry whose objects are not the accepted claim's.
    let mut swapped = a2_raw.clone();
    swapped.successor = raw(&f, "a", 4).successor;
    bind::check_payer_bundle(&bundle_of(&a2, &swapped), &native1)
        .expect_err("objects of another debit");

    // A carry altered after it was made: refused by the proof, or the bundle does not decode.
    let mut bytes = bind::encode_carry(&a2).expect("the carry encodes");
    let at = bind::CARRY_MAGIC.len() + 4 + 4 + a2.0.to_bytes().len() + 4 + 1000;
    bytes[at] ^= 1;
    if let Ok((altered, _)) = bind::decode_carry(&bytes) {
        let why = bind::check_payer_carry(&altered, &native1, &payer_debit)
            .expect_err("an altered carry");
        assert!(why.contains("does not verify"), "{why}");
    }
    // Missing: no bundle at all leaves nothing to bind (the job records it as a FAIL; see `job::fetch_bound`).
    assert!(
        bind::decode_carry(&[]).err().is_some(),
        "nothing is no carry"
    );
    assert!(
        bind::decode_objects(&[]).err().is_some(),
        "nothing is no objects record"
    );
}

/// A's debit of payment 1 in one proof (`engine::prove_payment`) over A's faucet carry: one stage, its time, words and
/// peak memory printed; Core verifies and binds it to the debit it accepts (`verified_carry`, `bind_to_debit`); and B's
/// credit carry, proven with it as the source, is verified and bound by Core to B's credit funded by that debit
/// (`bind_to_credit`).
#[test]
fn a_payment_in_one_proof_is_the_carry_core_accepts_and_the_payees_source() {
    use dsm::economic::payer_carry::{bind_to_credit, bind_to_debit, verified_carry};
    engine::init().expect("the engines");
    let f = fields();
    let a1 = vector_faucet_carry(&f);
    let a2_raw = raw(&f, "a", 2);
    let witness2 = history::next(
        &history::first(),
        &history::entry_of(&a1.0.economic.expect("A1 states")),
    )
    .expect("A's witness for 2");
    let mut rec = Recorder::new("payer position=2".into());
    let t_one = std::time::Instant::now();
    let a2 = engine::prove_payment(&a2_raw, &a1, &witness2, &mut rec)
        .expect("A's debit carry in one proof");
    let one_ms = t_one.elapsed().as_millis();
    let names: Vec<&str> = rec.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(names, ["debit payment"], "one proof");
    assert!(engine::verify(&a2), "the one proof verifies");
    let shown = |r: &Recorder| {
        r.stages
            .iter()
            .map(|s| {
                format!(
                    "{}: words {} peak {:?} KiB",
                    s.stage, s.committed_words, s.peak_rss_kb
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    eprintln!(
        "PAYMENT one proof: {one_ms} ms proving, {} bytes [{}]",
        bind::encode_carry(&a2).expect("the carry encodes").len(),
        shown(&rec)
    );

    let record = |n: &Node| bind::encode_carry(n).expect("the carry encodes");
    let (ga, da) = (a2_raw.genesis, a2_raw.device);
    let carried =
        verified_carry(&record(&a2), &ga, &da, 2).expect("Core verifies A's one-proof carry");
    assert_eq!(
        (carried.position, carried.root_prev, carried.root),
        (2, root(&f, "a", 1), root(&f, "a", 2))
    );
    assert_eq!(
        carried.claim,
        dsm::storage_cell::entry_digest(&a2_raw.claim)
    );
    bind_to_debit(&carried, &debit_objects(&a2_raw))
        .expect("Core binds it to the debit it accepts");

    let b1_raw = raw(&f, "b", 1);
    let b1 = engine::prove_credit(
        &credit_of(b1_raw.clone()),
        &a2_raw,
        || Ok(a2.clone()),
        None,
        &history::first(),
        &mut Recorder::new("payee position=1".into()),
    )
    .expect("B's credit carry, A's one-proof carry the source");
    let carried_b = verified_carry(&record(&b1), &b1_raw.genesis, &b1_raw.device, 1)
        .expect("Core verifies B's credit carry");
    bind_to_credit(
        &carried_b,
        &debit_objects(&b1_raw),
        &debit_objects(&a2_raw),
        &root(&f, "a", 1),
    )
    .expect("Core binds B's carry to the credit it accepts, funded by A's debit");
}

/// The debit objects of `r`, as Core's acceptance reads them by address.
fn debit_objects(r: &RawStep) -> dsm::economic::payer_carry::DebitObjects<'_> {
    dsm::economic::payer_carry::DebitObjects {
        network: &r.network,
        claim: &r.claim,
        manifest: &r.manifest,
        witness: &r.witness,
        successor: &r.successor,
        authority: &r.authority,
    }
}

/// DSM Amendment A47 through Core's own check (`dsm::economic::payer_carry`), on carries this module's prover made
/// from Core's vector: A's carry of payment 1 is verified and bound to the debit Core accepts; then each carry the
/// owner's "Missing or invalid proofs must result in rejection" covers is refused by Core, each for its own reason:
/// none at all, a valid carry of another payment, a stale carry, another device's carry, a tampered carry, and a
/// proof of a vault step alone.
/// MUTATION CONTROL: dropping any one of Core's checks (position, register, device, claim, source fact, the proof)
/// turns its line red.
#[test]
fn core_accepts_a_step_only_through_its_own_bound_carry() {
    use dsm::economic::payer_carry::{bind_to_debit, verified_carry, CarryRefusal};
    engine::init().expect("the engines");
    let f = fields();
    let a1 = vector_faucet_carry(&f);
    let a2_raw = raw(&f, "a", 2);
    let witness2 = history::next(
        &history::first(),
        &history::entry_of(&a1.0.economic.expect("A1 states")),
    )
    .expect("A's witness for 2");
    let a2 = engine::prove_payment(
        &a2_raw,
        &a1,
        &witness2,
        &mut Recorder::new("payer position=2".into()),
    )
    .expect("A's debit carry");
    let b1_raw = raw(&f, "b", 1);
    let b1 = engine::prove_credit(
        &credit_of(b1_raw),
        &a2_raw,
        || Ok(a2.clone()),
        None,
        &history::first(),
        &mut Recorder::new("payee position=1".into()),
    )
    .expect("B's credit carry");
    let record = |n: &Node| bind::encode_carry(n).expect("the carry encodes");
    let (ga, da) = (a2_raw.genesis, a2_raw.device);

    // The step's own carry: verified and bound by Core.
    let carried =
        verified_carry(&record(&a2), &ga, &da, 2).expect("A's carry of payment 1 verifies");
    assert_eq!(
        (carried.position, carried.root_prev, carried.root),
        (2, root(&f, "a", 1), root(&f, "a", 2))
    );
    assert_eq!(
        carried.claim,
        dsm::storage_cell::entry_digest(&a2_raw.claim)
    );
    bind_to_debit(&carried, &debit_objects(&a2_raw))
        .expect("the carry binds the debit Core accepts");

    let stated = a2.0.economic.expect("A2 states");
    assert_eq!(
        (carried.history, carried.authority),
        (stated.history, stated.authority)
    );

    // 1. No carry: nothing is no carry record.
    assert!(matches!(
        verified_carry(&[], &ga, &da, 2),
        Err(CarryRefusal::NotACarryRecord(_))
    ));

    // 2. A valid carry of another payment: A's carry of payment 1, offered for payment 3 (A's debit at 4).
    assert_eq!(
        verified_carry(&record(&a2), &ga, &da, 4).expect_err("another payment's carry"),
        CarryRefusal::OtherPosition { carry: 2, debit: 4 }
    );
    let a4_raw = raw(&f, "a", 4);
    assert_eq!(
        bind_to_debit(&carried, &debit_objects(&a4_raw)).expect_err("another payment's debit"),
        CarryRefusal::OtherClaim
    );
    // The same claim with another debit's objects: the terms are not the carry's.
    let mut swapped = a2_raw.clone();
    swapped.successor = a4_raw.successor.clone();
    bind_to_debit(&carried, &debit_objects(&swapped)).expect_err("objects of another debit");

    // 3. A stale carry: A's faucet carry at 1, offered for its debit at 2.
    assert_eq!(
        verified_carry(&record(&a1), &ga, &da, 2).expect_err("a stale carry"),
        CarryRefusal::OtherPosition { carry: 1, debit: 2 }
    );

    // 4. Another device's carry: B's carry offered as A's, and A's carry where the step names another device.
    assert_eq!(
        verified_carry(&record(&b1), &ga, &da, 2).expect_err("B's carry as A's"),
        CarryRefusal::OtherRegister
    );
    assert_eq!(
        verified_carry(&record(&a2), &ga, &[0x5A; 32], 2).expect_err("another device"),
        CarryRefusal::OtherDevice
    );

    // 5. A tampered carry: one bit of its proof flipped.
    let mut bytes = record(&a2);
    let at = bind::CARRY_MAGIC.len() + 4 + 4 + a2.0.to_bytes().len() + 4 + 1000;
    bytes[at] ^= 1;
    match verified_carry(&bytes, &ga, &da, 2) {
        Err(CarryRefusal::DoesNotVerify | CarryRefusal::NotACarryRecord(_)) => {}
        other => panic!("a tampered carry is refused, not {other:?}"),
    }
    // Its statement altered: the root it claims.
    let mut forged = a2.clone();
    if let Some(s) = forged.0.economic.as_mut() {
        s.root = root(&f, "a", 3);
    }
    assert_eq!(
        verified_carry(&record(&forged), &ga, &da, 2).expect_err("a forged statement"),
        CarryRefusal::DoesNotVerify
    );

    // 6. A proof of the engine's first program (a vault step alone), under a statement naming A's step as a carry
    // owing nothing.
    let v = &vs::fixture::chain(11, 1)[0];
    let (vault_claims, vault_proof, _) =
        econ_aggregation::aggregate_with_vault::<econ_prover::StableProver>(
            &[],
            Vec::new(),
            Vec::new(),
            None,
            OutputClaims::All,
            1,
            &[econ_aggregation::VaultStep {
                witness: v.witness.clone(),
                r_prev: v.r_prev,
            }],
        )
        .expect("the first program proves a vault step");
    let claims = econ_aggregation::AggregateClaims::from_bytes(&vault_claims.to_bytes())
        .expect("the vault claims decode");
    let mut statement = carried_statement(&a2);
    statement.kind = econ_aggregation::EconomicKind::Carry;
    let economic = econ_aggregation::EconomicClaims {
        claims,
        economic: Some(statement),
    };
    let mut vault_record = bind::CARRY_MAGIC.to_vec();
    let mut node = Vec::new();
    for field in [economic.to_bytes(), vault_proof.to_bytes()] {
        node.extend_from_slice(
            &u32::try_from(field.len())
                .expect("a field under 4 GiB")
                .to_be_bytes(),
        );
        node.extend_from_slice(&field);
    }
    vault_record.extend_from_slice(
        &u32::try_from(node.len())
            .expect("a node under 4 GiB")
            .to_be_bytes(),
    );
    vault_record.extend_from_slice(&node);
    // A vault proof as a carry: it decodes and does not verify under the economic program.
    assert_eq!(
        verified_carry(&vault_record, &ga, &da, 2).expect_err("a vault proof"),
        CarryRefusal::DoesNotVerify
    );
}

/// A payee's credit through Core's own check (`dsm::economic::payer_carry::bind_to_credit`), on carries this module's
/// prover made from Core's vector: B's credit carry of payment 1 is verified and bound to B's credit and to A's debit
/// it was funded by; then each carry a sender checking B's release must refuse is refused by Core, each for its own
/// reason: none at all, a debit carry offered for a credit (and a credit carry for a debit), another credit's carry, a
/// stale carry, another device's carry, a tampered carry, and a credit bound to a debit it does not name.
/// MUTATION CONTROL: dropping any one of `bind_to_credit`'s checks (claim, register set, roots, source, statement)
/// turns its line red.
#[test]
fn core_accepts_a_credit_only_through_its_own_bound_carry() {
    use dsm::economic::payer_carry::{bind_to_credit, bind_to_debit, verified_carry, CarryRefusal};
    engine::init().expect("the engines");
    let f = fields();
    let a1 = vector_faucet_carry(&f);
    let a2_raw = raw(&f, "a", 2);
    let witness2 = history::next(
        &history::first(),
        &history::entry_of(&a1.0.economic.expect("A1 states")),
    )
    .expect("A's witness for 2");
    let a2 = engine::prove_payment(
        &a2_raw,
        &a1,
        &witness2,
        &mut Recorder::new("payer position=2".into()),
    )
    .expect("A's debit carry");
    let b1_raw = raw(&f, "b", 1);
    let b1 = engine::prove_credit(
        &credit_of(b1_raw.clone()),
        &a2_raw,
        || Ok(a2.clone()),
        None,
        &history::first(),
        &mut Recorder::new("payee position=1".into()),
    )
    .expect("B's credit carry");
    // B pays A back (payment 2, B's debit at 2): B's debit carry, from its credit carry.
    let b2_raw = raw(&f, "b", 2);
    let witness_b2 = history::next(
        &history::first(),
        &history::entry_of(&b1.0.economic.expect("B1 states")),
    )
    .expect("B's witness for 2");
    let b2 = engine::prove_payment(
        &b2_raw,
        &b1,
        &witness_b2,
        &mut Recorder::new("payer position=2".into()),
    )
    .expect("B's debit carry");
    let record = |n: &Node| bind::encode_carry(n).expect("the carry encodes");
    let (ga, da) = (a2_raw.genesis, a2_raw.device);
    let (gb, db) = (b1_raw.genesis, b1_raw.device);
    let a_root_1 = root(&f, "a", 1);

    // B's own credit carry: verified, bound to B's credit and to the debit of A's it names.
    let carried = verified_carry(&record(&b1), &gb, &db, 1).expect("B's credit carry verifies");
    assert_eq!(
        (carried.position, carried.root_prev, carried.root),
        (1, root(&f, "b", 0), root(&f, "b", 1))
    );
    assert_eq!(
        carried.claim,
        dsm::storage_cell::entry_digest(&b1_raw.claim)
    );
    bind_to_credit(
        &carried,
        &debit_objects(&b1_raw),
        &debit_objects(&a2_raw),
        &a_root_1,
    )
    .expect("the carry binds the credit Core accepts, funded by A's debit");

    // 1. No carry: nothing is no carry record.
    assert!(matches!(
        verified_carry(&[], &gb, &db, 1),
        Err(CarryRefusal::NotACarryRecord(_))
    ));

    // 2. A debit carry offered for a credit: B's debit carry at 2 is no carry of its credit at 1, and bound as a
    // credit to its own step it is refused as no credit. A credit carry offered for a debit is refused the other way.
    assert_eq!(
        verified_carry(&record(&b2), &gb, &db, 1).expect_err("a debit carry for the credit"),
        CarryRefusal::OtherPosition { carry: 2, debit: 1 }
    );
    let carried_b2 = verified_carry(&record(&b2), &gb, &db, 2).expect("B's debit carry verifies");
    assert!(matches!(
        bind_to_credit(
            &carried_b2,
            &debit_objects(&b2_raw),
            &debit_objects(&a2_raw),
            &a_root_1
        ),
        Err(CarryRefusal::NotACoveredCredit(_))
    ));
    assert!(matches!(
        bind_to_debit(&carried, &debit_objects(&b1_raw)),
        Err(CarryRefusal::NotACoveredDebit(_))
    ));

    // 3. Another credit's carry: B's carry of payment 1, offered for its credit of payment 3 (B's position 3).
    let b3_raw = raw(&f, "b", 3);
    let a4_raw = raw(&f, "a", 4);
    assert_eq!(
        verified_carry(&record(&b1), &gb, &db, 3).expect_err("another credit's carry"),
        CarryRefusal::OtherPosition { carry: 1, debit: 3 }
    );
    assert_eq!(
        bind_to_credit(
            &carried,
            &debit_objects(&b3_raw),
            &debit_objects(&a4_raw),
            &root(&f, "a", 3)
        )
        .expect_err("another credit's objects"),
        CarryRefusal::OtherClaim
    );

    // 4. A stale carry: B's debit carry at 2, offered for its credit at 3.
    assert_eq!(
        verified_carry(&record(&b2), &gb, &db, 3).expect_err("a stale carry"),
        CarryRefusal::OtherPosition { carry: 2, debit: 3 }
    );

    // 5. Another device's carry: A's carry offered as B's, and B's carry where the credit names another device.
    assert_eq!(
        verified_carry(&record(&a2), &gb, &db, 2).expect_err("A's carry as B's"),
        CarryRefusal::OtherRegister
    );
    assert_eq!(
        verified_carry(&record(&b1), &gb, &[0x5B; 32], 1).expect_err("another device"),
        CarryRefusal::OtherDevice
    );
    assert_eq!(
        verified_carry(&record(&b1), &ga, &da, 1).expect_err("B's carry as A's"),
        CarryRefusal::OtherRegister
    );

    // 6. A tampered carry: one bit of its proof flipped, or the credit statement it gives altered.
    let mut bytes = record(&b1);
    let at = bind::CARRY_MAGIC.len() + 4 + 4 + b1.0.to_bytes().len() + 4 + 1000;
    bytes[at] ^= 1;
    match verified_carry(&bytes, &gb, &db, 1) {
        Err(CarryRefusal::DoesNotVerify | CarryRefusal::NotACarryRecord(_)) => {}
        other => panic!("a tampered carry is refused, not {other:?}"),
    }
    let mut forged = b1.clone();
    if let Some(s) = forged.0.economic.as_mut() {
        s.anchors = [0x7E; 32];
    }
    assert_eq!(
        verified_carry(&record(&forged), &gb, &db, 1).expect_err("a forged statement"),
        CarryRefusal::DoesNotVerify
    );
    // The statement Core recomputes is the carry's own: a carry whose statement names other terms is refused.
    let reworded = dsm::economic::payer_carry::CarriedState {
        terms: [0x7E; 32],
        ..carried.clone()
    };
    assert_eq!(
        bind_to_credit(
            &reworded,
            &debit_objects(&b1_raw),
            &debit_objects(&a2_raw),
            &a_root_1
        )
        .expect_err("other terms"),
        CarryRefusal::OtherCreditStatement
    );

    // 7. The credit's source: bound to a debit of A's it does not name (A's debit of payment 3), or to its own debit
    // from another root before it, it is refused.
    assert_eq!(
        bind_to_credit(
            &carried,
            &debit_objects(&b1_raw),
            &debit_objects(&a4_raw),
            &root(&f, "a", 3)
        )
        .expect_err("a debit the credit does not name"),
        CarryRefusal::OtherSource
    );
    match bind_to_credit(
        &carried,
        &debit_objects(&b1_raw),
        &debit_objects(&a2_raw),
        &root(&f, "a", 2),
    ) {
        Err(CarryRefusal::NotACoveredCredit(_) | CarryRefusal::OtherCreditStatement) => {}
        other => panic!("the payer's debit from another root is refused, not {other:?}"),
    }
    // Objects of another credit under this credit's claim: refused.
    let mut swapped = b1_raw.clone();
    swapped.successor = b3_raw.successor.clone();
    match bind_to_credit(
        &carried,
        &debit_objects(&swapped),
        &debit_objects(&a2_raw),
        &a_root_1,
    ) {
        Err(CarryRefusal::NotACoveredCredit(_) | CarryRefusal::OtherCreditStatement) => {}
        other => panic!("objects of another credit are refused, not {other:?}"),
    }
}

/// The statement a carry states.
fn carried_statement(n: &Node) -> econ_aggregation::EconomicStatement {
    n.0.economic.expect("a carry states its step")
}

#[test]
fn the_store_keeps_the_latest_carries_and_the_last_two_witnesses() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut store = super::store::Store::open(dir.path()).expect("the store");
    let witness = history::to_bytes(&history::first());
    for q in 1..=5u64 {
        store
            .put_carry(q, "debit", &[q as u8; 4], &witness)
            .expect("kept");
    }
    assert_eq!(store.carry_at(5).expect("read"), Some(vec![5; 4]));
    assert_eq!(store.carry_at(4).expect("read"), Some(vec![4; 4]));
    assert_eq!(store.carry_at(3).expect("read"), None);
    assert_eq!(store.history_for(6).expect("read"), Some(witness));
    assert_eq!(
        store.history_for(5).expect("read"),
        Some(history::to_bytes(&history::first()))
    );
    assert_eq!(store.history_for(4).expect("read"), None);
    let mut row = super::store::MetricsRow::new("payee", 7);
    row.reason = "the payer's carry is missing".into();
    store.record(&row).expect("recorded");
    assert_eq!(store.job_verdict(7).expect("read").as_deref(), Some("FAIL"));
    let tsv = std::fs::read_to_string(dir.path().join(super::store::TSV_FILE)).expect("the TSV");
    let lines: Vec<&str> = tsv.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].split('\t').count(), lines[1].split('\t').count());
    assert!(lines[1].contains("FAIL") && lines[1].contains("the payer's carry is missing"));
}

#[test]
fn the_locator_names_payer_device_and_position() {
    let l = super::transport::locator(&[1; 32], &[2; 32], 3);
    assert_ne!(l, super::transport::locator(&[1; 32], &[2; 32], 4));
    assert_ne!(l, super::transport::locator(&[1; 32], &[9; 32], 3));
    assert_ne!(l, super::transport::locator(&[9; 32], &[2; 32], 3));
}

// ── The faucet reserve's lineage ────────────────────────────────────────────

fn reserve_field(
    f: &BTreeMap<&'static str, &'static [u8]>,
    row: &str,
    name: &str,
) -> &'static [u8] {
    f[format!("{row}_{name}").as_str()]
}

/// A row of the reserve vector: the claimant's position as the SDK reads it off the device, and its release.
fn reserve_row(f: &BTreeMap<&'static str, &'static [u8]>, row: &str) -> (RawStep, &'static [u8]) {
    let d = |name: &str| -> D32 { reserve_field(f, row, name).try_into().expect("32 bytes") };
    let raw = RawStep {
        network: f["network"].to_vec(),
        genesis: d("genesis"),
        device: d("device"),
        position_prev: u64::from_be_bytes(
            reserve_field(f, row, "position_prev")
                .try_into()
                .expect("8 bytes"),
        ),
        root_prev: d("root_prev"),
        claim: reserve_field(f, row, "claim").to_vec(),
        manifest: reserve_field(f, row, "manifest").to_vec(),
        witness: reserve_field(f, row, "witness").to_vec(),
        successor: reserve_field(f, row, "successor").to_vec(),
        authority: reserve_field(f, row, "authority").to_vec(),
    };
    (raw, reserve_field(f, row, "release"))
}

/// The reserve lineage carried forward as claimants carry it: RC_1 from R_0, published with the siblings of leaf 2,
/// extended to RC_2 by the next release; each carry the state Core's verdicts name. Every extension Core refuses is
/// refused before anything is proven. B's claim at generation 2 is discharged against RC_2 and refused against RC_1,
/// a valid carry of another release.
#[test]
fn the_reserve_lineage_carried_forward_and_each_claim_bound_to_its_release() {
    engine::init().expect("the engines");
    let f = vs::econ::vector_fields(RESERVE_VECTOR).expect("the reserve vector");
    let set_id: D32 = f["storage_set_id"].try_into().expect("32 bytes");
    let (_, rel1) = reserve_row(&f, "g1");
    let (g2, rel2) = reserve_row(&f, "g2");
    let (_, rel3) = reserve_row(&f, "g3c");
    assert_eq!(
        g2.position_prev, 0,
        "B's claim is at its register's first position"
    );

    let mut rec = Recorder::new("reserve".into());
    let rc1 =
        engine::extend_reserve(None, rel1, &history::first(), &mut rec).expect("RC_1 from R_0");
    assert!(engine::verify(&rc1), "RC_1 verifies");
    let c1 = engine::reserve_carry_of(&rc1).expect("RC_1 is a reserve carry");
    assert_eq!(c1.generation, 1);
    assert_eq!(
        (c1.root, c1.digest),
        (d32(&f, "g1_x"), d32(&f, "g1_d")),
        "RC_1 is the state Core's verdict names"
    );

    // Published with the siblings of leaf 2; a reader takes it for generation 1 under the set, and nothing else.
    let s2 = history::next(&history::first(), &c1.entry()).expect("the siblings of leaf 2");
    let bundle = transport::ReserveBundle {
        carry: rc1.clone(),
        siblings: s2.clone(),
    };
    let read = transport::decode_reserve_bundle(
        &transport::encode_reserve_bundle(&bundle).expect("encodes"),
    )
    .expect("decodes");
    transport::reserve_bundle_names(&read, &set_id, 1).expect("RC_1's bundle names generation 1");
    transport::reserve_bundle_names(&read, &set_id, 2).expect_err("not generation 2's");
    transport::reserve_bundle_names(&read, &[0x77; 32], 1).expect_err("not another set's");
    let stale = transport::ReserveBundle {
        carry: rc1.clone(),
        siblings: history::first(),
    };
    transport::reserve_bundle_names(&stale, &set_id, 1)
        .expect_err("siblings that do not show leaf 2 empty");
    let why = transport::decode_reserve_bundle(&[])
        .err()
        .expect("nothing is no bundle");
    assert!(why.contains("cut short"), "{why}");
    assert_ne!(
        transport::reserve_locator(&set_id, 1),
        transport::reserve_locator(&set_id, 2)
    );
    assert_ne!(
        transport::reserve_locator(&set_id, 1),
        transport::reserve_locator(&[0x77; 32], 1)
    );

    // What Core refuses is refused before any proof.
    let proven = rec.stages.len();
    engine::extend_reserve(Some(&rc1), rel3, &s2, &mut rec)
        .expect_err("generation 3 does not succeed generation 1");
    engine::extend_reserve(None, rel2, &history::first(), &mut rec)
        .expect_err("generation 2 does not succeed R_0");
    engine::extend_reserve(Some(&rc1), rel2, &history::first(), &mut rec)
        .expect_err("stale siblings");
    engine::extend_reserve(Some(&rc1), rel1, &s2, &mut rec).expect_err("release 1 again");
    assert_eq!(
        rec.stages.len(),
        proven,
        "nothing was proven for a refused extension"
    );

    let rc2 = engine::extend_reserve(Some(&rc1), rel2, &s2, &mut rec).expect("RC_2 extends RC_1");
    let c2 = engine::reserve_carry_of(&rc2).expect("RC_2 is a reserve carry");
    assert_eq!(
        (c2.generation, c2.root, c2.digest),
        (2, d32(&f, "g2_x"), d32(&f, "g2_d")),
        "RC_2 is Core's state"
    );
    assert_eq!(c2.step_prev, c1.step, "RC_2's parent cell is R_1's");

    // B's claim, bound to its own release's carry.
    let mut rec = Recorder::new("faucet position=1".into());
    let why = engine::prove_faucet(&g2, rel2, &rc1, None, &history::first(), &mut rec)
        .expect_err("RC_1 is another release's carry");
    assert!(why.contains("reserve carry's"), "{why}");
    engine::prove_faucet(&g2, rel1, &rc2, None, &history::first(), &mut rec)
        .expect_err("another release than the claim's");
    let b = engine::prove_faucet(&g2, rel2, &rc2, None, &history::first(), &mut rec)
        .expect("B's faucet carry from RC_2");
    let own = NativeOwn {
        set_id,
        genesis: g2.genesis,
        device: g2.device,
        position: 1,
        root: d32(&f, "g2_root"),
        claim_entry: dsm::storage_cell::entry_digest(&g2.claim),
    };
    bind::check_own_carry(&b, &own).expect("B's carry is its native post-state");
    // The same claim read as if it stood at a later position: its claim names position 1, so it is refused (a real
    // claim at a later position is carried from its parent: see the next test).
    let later = RawStep {
        position_prev: 1,
        ..g2
    };
    engine::prove_faucet(&later, rel2, &rc2, Some(&b), &history::first(), &mut rec)
        .expect_err("a claim read at another position");
}

// ── Every other step kind the economic program proves, through Core's own check ──

/// The carry record of `n`.
fn record_of(n: &Node) -> Vec<u8> {
    bind::encode_carry(n).expect("the carry encodes")
}

/// `n`'s carry record with one bit of its proof flipped: refused by the proof, or no carry record at all.
fn tampered(n: &Node) -> Vec<u8> {
    let mut bytes = record_of(n);
    let at = bind::CARRY_MAGIC.len() + 4 + 4 + n.0.to_bytes().len() + 4 + 1000;
    bytes[at] ^= 1;
    bytes
}

/// `n` with the step statement it states replaced: its proof no longer verifies what it states.
fn forged(n: &Node) -> Vec<u8> {
    let mut forged = n.clone();
    if let Some(s) = forged.0.economic.as_mut() {
        s.anchors = [0x7E; 32];
    }
    record_of(&forged)
}

/// A faucet claim at a register's second position, onto its present balance, through Core's own check
/// (`dsm::economic::payer_carry::bind_to_faucet`), on carries this module's prover made from the faucet reserve's
/// lineage vector (Core's g3: A's second claim, generation 3, from position 1 to 2): A's carry of it, proven from its
/// first claim's carry and RC_3, is verified and bound to the claim and the release Core established; then each carry
/// the owner's "Missing or invalid proofs must result in rejection" covers is refused by Core, each for its own reason:
/// none at all, another step's carry, a stale carry, another device's carry, a tampered carry, and a release of
/// another generation.
/// MUTATION CONTROL: dropping any one of `bind_to_faucet`'s checks (claim, roots, statement) turns its line red.
#[test]
fn core_accepts_a_faucet_claim_at_any_position_only_through_its_own_bound_carry() {
    use dsm::economic::payer_carry::{
        bind_to_debit, bind_to_faucet, verified_carry, CarriedState, CarryRefusal,
    };
    engine::init().expect("the engines");
    let f = vs::econ::vector_fields(RESERVE_VECTOR).expect("the reserve vector");
    let (g1, rel1) = reserve_row(&f, "g1");
    let (g2, rel2) = reserve_row(&f, "g2");
    let (g3, rel3) = reserve_row(&f, "g3");
    assert_eq!(
        (g1.position_prev, g3.position_prev),
        (0, 1),
        "A's claims at its positions 1 and 2"
    );
    assert_eq!(
        (g1.genesis, g1.device),
        (g3.genesis, g3.device),
        "both claims are A's"
    );

    // The reserve's lineage to generation 3, A's release at 1 and at 3, B's at 2.
    let mut rec = Recorder::new("reserve".into());
    let rc1 = engine::extend_reserve(None, rel1, &history::first(), &mut rec).expect("RC_1");
    let s2 = history::next(
        &history::first(),
        &engine::reserve_carry_of(&rc1).expect("RC_1").entry(),
    )
    .expect("leaf 2");
    let rc2 = engine::extend_reserve(Some(&rc1), rel2, &s2, &mut rec).expect("RC_2");
    let s3 =
        history::next(&s2, &engine::reserve_carry_of(&rc2).expect("RC_2").entry()).expect("leaf 3");
    let rc3 = engine::extend_reserve(Some(&rc2), rel3, &s3, &mut rec)
        .expect("RC_3 of A's second release");

    // A's first claim, K_1, then its second, extending K_1, discharged against RC_3.
    let mut rec = Recorder::new("faucet position=1".into());
    let k1 = engine::prove_faucet(&g1, rel1, &rc1, None, &history::first(), &mut rec)
        .expect("A's first claim");
    let w2 = history::next(
        &history::first(),
        &history::entry_of(&carried_statement(&k1)),
    )
    .expect("A's witness for 2");
    let mut rec = Recorder::new("faucet position=2".into());
    engine::prove_faucet(&g3, rel3, &rc3, None, &w2, &mut rec)
        .expect_err("a later claim with no parent carry");
    engine::prove_faucet(&g3, rel3, &rc2, Some(&k1), &w2, &mut rec)
        .expect_err("RC_2 is another release's carry");
    let k2 = engine::prove_faucet(&g3, rel3, &rc3, Some(&k1), &w2, &mut rec)
        .expect("A's second claim from K_1 and RC_3");
    let names: Vec<&str> = rec.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(
        names,
        ["faucet claim"],
        "the claim at 2 is one proof over K_1 and RC_3"
    );
    let s = carried_statement(&k2);
    assert_eq!(
        (s.position, s.root_prev),
        (2, g3.root_prev),
        "K_2 extends K_1"
    );

    let (ga, da) = (g3.genesis, g3.device);
    let carried =
        verified_carry(&record_of(&k2), &ga, &da, 2).expect("A's second claim's carry verifies");
    assert_eq!(carried.claim, dsm::storage_cell::entry_digest(&g3.claim));
    bind_to_faucet(&carried, &debit_objects(&g3), rel3)
        .expect("the carry binds the claim Core accepts");
    let carried1 = verified_carry(&record_of(&k1), &ga, &da, 1).expect("K_1 verifies");
    bind_to_faucet(&carried1, &debit_objects(&g1), rel1).expect("K_1 binds A's first claim");

    // 1. No carry.
    assert!(matches!(
        verified_carry(&[], &ga, &da, 2),
        Err(CarryRefusal::NotACarryRecord(_))
    ));

    // 2. Another step's carry: K_2's carry bound to A's first claim, K_1's to the second, and K_2's bound as a
    // debit.
    assert_eq!(
        bind_to_faucet(&carried, &debit_objects(&g1), rel1).expect_err("the first claim"),
        CarryRefusal::OtherClaim
    );
    assert_eq!(
        bind_to_faucet(&carried1, &debit_objects(&g3), rel3).expect_err("the second claim"),
        CarryRefusal::OtherClaim
    );
    assert!(matches!(
        bind_to_debit(&carried, &debit_objects(&g3)),
        Err(CarryRefusal::NotACoveredDebit(_))
    ));

    // 3. A stale carry: K_1 offered for position 2.
    assert_eq!(
        verified_carry(&record_of(&k1), &ga, &da, 2).expect_err("a stale carry"),
        CarryRefusal::OtherPosition { carry: 1, debit: 2 }
    );

    // 4. Another device's carry: B's claim's carry offered as A's, and A's where the claim names another device.
    let kb = engine::prove_faucet(
        &g2,
        rel2,
        &rc2,
        None,
        &history::first(),
        &mut Recorder::new("faucet position=1".into()),
    )
    .expect("B's claim");
    assert_eq!(
        verified_carry(&record_of(&kb), &ga, &da, 1).expect_err("B's carry as A's"),
        CarryRefusal::OtherRegister
    );
    assert_eq!(
        verified_carry(&record_of(&k2), &ga, &[0x5A; 32], 2).expect_err("another device"),
        CarryRefusal::OtherDevice
    );

    // 5. A tampered carry: its proof, its statement, or the statement Core recomputes.
    match verified_carry(&tampered(&k2), &ga, &da, 2) {
        Err(CarryRefusal::DoesNotVerify | CarryRefusal::NotACarryRecord(_)) => {}
        other => panic!("a tampered carry is refused, not {other:?}"),
    }
    assert_eq!(
        verified_carry(&forged(&k2), &ga, &da, 2).expect_err("a forged statement"),
        CarryRefusal::DoesNotVerify
    );
    let reworded = CarriedState {
        terms: [0x7E; 32],
        ..carried.clone()
    };
    assert_eq!(
        bind_to_faucet(&reworded, &debit_objects(&g3), rel3).expect_err("other terms"),
        CarryRefusal::OtherStepStatement
    );
    let reworded = CarriedState {
        root_prev: g1.root_prev,
        ..carried.clone()
    };
    assert_eq!(
        bind_to_faucet(&reworded, &debit_objects(&g3), rel3).expect_err("another root before"),
        CarryRefusal::OtherRootBefore
    );

    // 6. The release: another generation's than the one the claim names.
    assert!(matches!(
        bind_to_faucet(&carried, &debit_objects(&g3), rel2),
        Err(CarryRefusal::NotACoveredFaucet(_))
    ));
}

/// The token vector's register `a`: its faucet claim, its creation of a token, a transfer of the token and a burn of
/// it, as the SDK reads each position off the device.
fn token_row(f: &BTreeMap<&'static str, &'static [u8]>, row: &str) -> RawStep {
    let field = |name: &str| -> &'static [u8] { f[format!("{row}_{name}").as_str()] };
    let d = |name: &str| -> D32 { field(name).try_into().expect("32 bytes") };
    RawStep {
        network: f["network"].to_vec(),
        genesis: d("genesis"),
        device: d("device"),
        position_prev: u64::from_be_bytes(field("position_prev").try_into().expect("8 bytes")),
        root_prev: d("root_prev"),
        claim: field("claim").to_vec(),
        manifest: field("manifest").to_vec(),
        witness: field("witness").to_vec(),
        successor: field("successor").to_vec(),
        authority: field("authority").to_vec(),
    }
}

/// A token creation and a burn of the token, through Core's own check (`bind_to_creation`, and `bind_to_debit` for a
/// burn), on carries this module's prover made from the token vector (Core's register `a`: a1 faucet claim, a2 the
/// creation, a3 a transfer of the token, a4 its burn): each carry, proven from the one before it, is verified and
/// bound to the step Core accepts; then each carry the owner's "Missing or invalid proofs must result in rejection"
/// covers is refused by Core, each for its own reason: none at all, another step's carry, a stale carry, another
/// device's carry, a tampered carry.
/// MUTATION CONTROL: dropping any one of the checks (claim, roots, the creation's statement, the burn's statement)
/// turns its line red.
#[test]
fn core_accepts_a_creation_and_a_burn_only_through_their_own_bound_carries() {
    use dsm::economic::payer_carry::{
        bind_to_creation, bind_to_debit, bind_to_faucet, verified_carry, CarriedState, CarryRefusal,
    };
    engine::init().expect("the engines");
    let f = vs::econ::vector_fields(TOKEN_VECTOR).expect("the token vector");
    let kind = |row: &str| {
        std::str::from_utf8(f[format!("{row}_kind").as_str()])
            .expect("a kind")
            .to_string()
    };
    assert_eq!(
        [kind("a2"), kind("a3"), kind("a4")],
        ["create", "debit", "burn"]
    );
    let (a1, a2, a3, a4) = (
        token_row(&f, "a1"),
        token_row(&f, "a2"),
        token_row(&f, "a3"),
        token_row(&f, "a4"),
    );
    let release = f["a1_release"];
    let policy = f["a2_policy"];

    // K_1 from RC_1, then the creation, the transfer and the burn, each from the carry before it.
    let mut rec = Recorder::new("register a".into());
    let rc1 = engine::extend_reserve(None, release, &history::first(), &mut rec).expect("RC_1");
    let k1 =
        engine::prove_faucet(&a1, release, &rc1, None, &history::first(), &mut rec).expect("K_1");
    let next = |w: &[D32], k: &Node| {
        history::next(w, &history::entry_of(&carried_statement(k))).expect("the next witness")
    };
    let w2 = next(&history::first(), &k1);
    let mut rec = Recorder::new("creator position=2".into());
    let mut wrong_policy = policy.to_vec();
    if let Some(last) = wrong_policy.last_mut() {
        *last ^= 1;
    }
    engine::prove_create(&a2, &wrong_policy, Some(&k1), &w2, &mut rec)
        .expect_err("a policy that is not the token's");
    assert!(
        rec.stages.is_empty(),
        "nothing was proven for a policy that is not the token's"
    );
    let k2 =
        engine::prove_create(&a2, policy, Some(&k1), &w2, &mut rec).expect("the creation's carry");
    let names: Vec<&str> = rec.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(names, ["creation"], "the creation is one proof");
    let w3 = next(&w2, &k2);
    let k3 = engine::prove_payment(&a3, &k2, &w3, &mut Recorder::new("payer position=3".into()))
        .expect("the transfer's carry");
    let w4 = next(&w3, &k3);
    let mut rec = Recorder::new("payer position=4".into());
    let k4 = engine::prove_payment(&a4, &k3, &w4, &mut rec).expect("the burn's carry");
    let names: Vec<&str> = rec.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(names, ["burn payment"], "the burn is one proof");

    let (ga, da) = (a2.genesis, a2.device);
    let created =
        verified_carry(&record_of(&k2), &ga, &da, 2).expect("the creation's carry verifies");
    assert_eq!(
        (created.root_prev, created.claim),
        (a2.root_prev, dsm::storage_cell::entry_digest(&a2.claim))
    );
    bind_to_creation(&created, &debit_objects(&a2))
        .expect("the carry binds the creation Core accepts");
    let sent = verified_carry(&record_of(&k3), &ga, &da, 3).expect("the transfer's carry verifies");
    bind_to_debit(&sent, &debit_objects(&a3)).expect("the carry binds the token's transfer");
    let burnt = verified_carry(&record_of(&k4), &ga, &da, 4).expect("the burn's carry verifies");
    bind_to_debit(&burnt, &debit_objects(&a4)).expect("the carry binds the burn Core accepts");

    // 1. No carry.
    assert!(matches!(
        verified_carry(&[], &ga, &da, 2),
        Err(CarryRefusal::NotACarryRecord(_))
    ));
    assert!(matches!(
        verified_carry(&[], &ga, &da, 4),
        Err(CarryRefusal::NotACarryRecord(_))
    ));

    // 2. Another step's carry: the transfer's carry bound to the creation, the creation's to the burn, the burn's to
    // the transfer; and each bound as another kind.
    assert_eq!(
        bind_to_creation(&sent, &debit_objects(&a2)).expect_err("a transfer's carry"),
        CarryRefusal::OtherClaim
    );
    assert_eq!(
        bind_to_debit(&created, &debit_objects(&a4)).expect_err("a creation's carry"),
        CarryRefusal::OtherClaim
    );
    assert_eq!(
        bind_to_debit(&burnt, &debit_objects(&a3)).expect_err("a burn's carry"),
        CarryRefusal::OtherClaim
    );
    assert!(matches!(
        bind_to_debit(&created, &debit_objects(&a2)),
        Err(CarryRefusal::NotACoveredDebit(_))
    ));
    assert!(matches!(
        bind_to_creation(&burnt, &debit_objects(&a4)),
        Err(CarryRefusal::NotACoveredCreation(_))
    ));
    assert!(matches!(
        bind_to_faucet(&created, &debit_objects(&a2), release),
        Err(CarryRefusal::NotACoveredFaucet(_))
    ));

    // 3. A stale carry: K_1 for the creation, the transfer's for the burn.
    assert_eq!(
        verified_carry(&record_of(&k1), &ga, &da, 2).expect_err("a stale carry"),
        CarryRefusal::OtherPosition { carry: 1, debit: 2 }
    );
    assert_eq!(
        verified_carry(&record_of(&k3), &ga, &da, 4).expect_err("a stale carry"),
        CarryRefusal::OtherPosition { carry: 3, debit: 4 }
    );

    // 4. Another device's carry.
    assert_eq!(
        verified_carry(&record_of(&k2), &ga, &[0x5A; 32], 2).expect_err("another device"),
        CarryRefusal::OtherDevice
    );
    assert_eq!(
        verified_carry(&record_of(&k4), &[0x5A; 32], &da, 4).expect_err("another register"),
        CarryRefusal::OtherRegister
    );

    // 5. A tampered carry: its proof, its statement, or the statement Core recomputes from the step's objects.
    for (k, q) in [(&k2, 2), (&k4, 4)] {
        match verified_carry(&tampered(k), &ga, &da, q) {
            Err(CarryRefusal::DoesNotVerify | CarryRefusal::NotACarryRecord(_)) => {}
            other => panic!("a tampered carry is refused, not {other:?}"),
        }
        assert_eq!(
            verified_carry(&forged(k), &ga, &da, q).expect_err("a forged statement"),
            CarryRefusal::DoesNotVerify
        );
    }
    let reworded = CarriedState {
        terms: [0x7E; 32],
        ..created.clone()
    };
    assert_eq!(
        bind_to_creation(&reworded, &debit_objects(&a2)).expect_err("other terms"),
        CarryRefusal::OtherStepStatement
    );
    // A burn's carry stating the transfer's terms (the token, amount and kind of another step): refused.
    let reworded = CarriedState {
        terms: sent.terms,
        ..burnt.clone()
    };
    assert_eq!(
        bind_to_debit(&reworded, &debit_objects(&a4)).expect_err("other terms"),
        CarryRefusal::OtherStepStatement
    );
    let reworded = CarriedState {
        root_prev: a1.root_prev,
        ..created.clone()
    };
    assert_eq!(
        bind_to_creation(&reworded, &debit_objects(&a2)).expect_err("another root before"),
        CarryRefusal::OtherRootBefore
    );
}

/// The single-root SoFi steps through Core's own check (`bind_to_sofi_step`), on carries this module's prover made
/// from the SoFi step vector (Core's register `a`: a1 faucet claim, a2 a token creation, a3 a market vault creation,
/// a4 and a5 escrow vault creations, a6 a setup with its own market vault, each accepted by Core): each carry, proven
/// from the one before it, is verified and bound to the step Core accepts, the kind it binds being the step's; then
/// each carry the owner's "Missing or invalid proofs must result in rejection" covers is refused by Core, each by name:
/// a statement of another kind or still owing facts, another register's or device's, another position's, a tampered
/// or forged carry, another step's carry, a step bound as another kind, and each bound field changed.
#[test]
fn core_accepts_each_sofi_step_only_through_its_own_bound_carry() {
    use dsm::economic::payer_carry::{
        bind_to_creation, bind_to_debit, bind_to_sofi_step, verified_carry, CarriedState,
        CarryRefusal,
    };
    use vs::econ::SofiKind;
    engine::init().expect("the engines");
    let f = vs::econ::vector_fields(SOFI_VECTOR).expect("the SoFi step vector");
    let kind = |row: &str| {
        std::str::from_utf8(f[format!("{row}_kind").as_str()])
            .expect("a kind")
            .to_string()
    };
    assert_eq!(
        ["a1", "a2", "a3", "a4", "a5", "a6"].map(kind),
        ["faucet", "create", "vault", "escrow", "escrow", "setup"]
    );
    let rows = ["a1", "a2", "a3", "a4", "a5", "a6"].map(|r| token_row(&f, r));
    let release = f["a1_release"];

    // K_1 from RC_1, the creation, then each SoFi step, each from the carry before it.
    let mut rec = Recorder::new("register a".into());
    let rc1 = engine::extend_reserve(None, release, &history::first(), &mut rec).expect("RC_1");
    let k1 = engine::prove_faucet(&rows[0], release, &rc1, None, &history::first(), &mut rec)
        .expect("K_1");
    let next = |w: &[D32], k: &Node| {
        history::next(w, &history::entry_of(&carried_statement(k))).expect("the next witness")
    };
    let w2 = next(&history::first(), &k1);
    let k2 = engine::prove_create(
        &rows[1],
        f["a2_policy"],
        Some(&k1),
        &w2,
        &mut Recorder::new("creator position=2".into()),
    )
    .expect("the creation's carry");
    let mut carries = vec![k1, k2];
    let mut witness = w2;
    for (q, raw) in rows.iter().enumerate().skip(2) {
        witness = next(&witness, &carries[q - 1]);
        let mut rec = Recorder::new(format!("sofi position={}", q + 1));
        let k = engine::prove_sofi(raw, Some(&carries[q - 1]), &witness, &mut rec)
            .expect("the SoFi step's carry");
        let names: Vec<&str> = rec.stages.iter().map(|s| s.stage.as_str()).collect();
        assert_eq!(names, ["sofi"], "the SoFi step is one proof");
        carries.push(k);
    }

    let (ga, da) = (rows[0].genesis, rows[0].device);
    let expected = [
        (2, SofiKind::Vault),
        (3, SofiKind::Escrow),
        (4, SofiKind::Escrow),
        (5, SofiKind::Setup),
    ];
    let mut verified = Vec::new();
    for (i, kind) in expected {
        let q = i as u64 + 1;
        let c = verified_carry(&record_of(&carries[i]), &ga, &da, q)
            .expect("the SoFi step's carry verifies");
        assert_eq!(
            (c.position, c.root_prev, c.root),
            (q, rows[i].root_prev, carried_statement(&carries[i]).root)
        );
        assert_eq!(c.claim, dsm::storage_cell::entry_digest(&rows[i].claim));
        assert_eq!(
            bind_to_sofi_step(&c, &debit_objects(&rows[i])),
            Ok(kind),
            "position {q}"
        );
        assert!(dsm::economic::payer_carry::carries_sofi_operation(
            &rows[i].successor
        ));
        verified.push(c);
    }
    let (vault, escrow, setup) = (&verified[0], &verified[1], &verified[3]);

    // 1. No carry.
    assert!(matches!(
        verified_carry(&[], &ga, &da, 3),
        Err(CarryRefusal::NotACarryRecord(_))
    ));

    // 2. A statement of another kind, or one still owing facts: refused before the proof is evaluated.
    for (i, k) in [(2usize, &carries[2]), (3, &carries[3]), (5, &carries[5])] {
        let q = i as u64 + 1;
        let mut step = k.clone();
        if let Some(s) = step.0.economic.as_mut() {
            s.kind = econ_aggregation::EconomicKind::Step;
        }
        assert!(matches!(
            verified_carry(&record_of(&step), &ga, &da, q),
            Err(CarryRefusal::NotACarry(_))
        ));
        let mut owing = k.clone();
        if let Some(s) = owing.0.economic.as_mut() {
            s.owed = [0x0F; 32];
        }
        assert_eq!(
            verified_carry(&record_of(&owing), &ga, &da, q).expect_err("a carry owing facts"),
            CarryRefusal::OwesFacts
        );
        // 3. Another register's, another device's, another position's.
        assert_eq!(
            verified_carry(&record_of(k), &[0x5A; 32], &da, q).expect_err("another register"),
            CarryRefusal::OtherRegister
        );
        assert_eq!(
            verified_carry(&record_of(k), &ga, &[0x5A; 32], q).expect_err("another device"),
            CarryRefusal::OtherDevice
        );
        assert_eq!(
            verified_carry(&record_of(k), &ga, &da, q + 1).expect_err("another position"),
            CarryRefusal::OtherPosition {
                carry: q,
                debit: q + 1
            }
        );
        // 4. A tampered carry, and a forged statement.
        match verified_carry(&tampered(k), &ga, &da, q) {
            Err(CarryRefusal::DoesNotVerify | CarryRefusal::NotACarryRecord(_)) => {}
            other => panic!("a tampered carry is refused, not {other:?}"),
        }
        assert_eq!(
            verified_carry(&forged(k), &ga, &da, q).expect_err("a forged statement"),
            CarryRefusal::DoesNotVerify
        );
    }

    // 5. Another step's carry, and each step bound as another kind.
    assert_eq!(
        bind_to_sofi_step(vault, &debit_objects(&rows[3])),
        Err(CarryRefusal::OtherClaim)
    );
    assert_eq!(
        bind_to_sofi_step(setup, &debit_objects(&rows[2])),
        Err(CarryRefusal::OtherClaim)
    );
    let created = verified_carry(&record_of(&carries[1]), &ga, &da, 2)
        .expect("the creation's carry verifies");
    assert!(matches!(
        bind_to_sofi_step(&created, &debit_objects(&rows[1])),
        Err(CarryRefusal::NotACoveredSofiStep(_))
    ));
    assert!(matches!(
        bind_to_debit(vault, &debit_objects(&rows[2])),
        Err(CarryRefusal::NotACoveredDebit(_))
    ));
    assert!(matches!(
        bind_to_creation(escrow, &debit_objects(&rows[3])),
        Err(CarryRefusal::NotACoveredCreation(_))
    ));

    // 6. Each bound field changed, for each kind.
    for (c, i) in [(vault, 2usize), (escrow, 3), (setup, 5)] {
        let d = debit_objects(&rows[i]);
        let with = |change: &dyn Fn(&mut CarriedState)| {
            let mut changed = c.clone();
            change(&mut changed);
            bind_to_sofi_step(&changed, &d)
        };
        assert_eq!(
            with(&|x| x.claim = [0x5A; 32]),
            Err(CarryRefusal::OtherClaim)
        );
        assert_eq!(
            with(&|x| x.register_set = [0x5A; 32]),
            Err(CarryRefusal::OtherRegisterSet)
        );
        assert_eq!(with(&|x| x.root = [0x5A; 32]), Err(CarryRefusal::OtherRoot));
        assert_eq!(
            with(&|x| x.root_prev = [0x5A; 32]),
            Err(CarryRefusal::OtherRootBefore)
        );
        assert_eq!(
            with(&|x| x.terms = [0x5A; 32]),
            Err(CarryRefusal::OtherStepStatement)
        );
    }
}

/// The trade of a row of the resolved vector, its vaults' steps as the row states them.
mod sofi_trade {
    use econ_vault_step as vault_step;
    include!("../../../../../../research/leanvm_econ/crates/vault_step/tests/common/sofi_trade.rs");
    /// The proof of `row`'s trade over `children`, as Core makes it (`dsm::sofi::vault_proof`).
    pub(super) fn proven(
        f: &std::collections::BTreeMap<&'static str, &'static [u8]>,
        row: &str,
        history: &[[u8; 32]],
        children: &[super::Node],
        opened: &[econ_vault_step::econ_origin::Origins],
    ) -> Result<super::Node, econ_aggregation::AggregateError> {
        let trade = trade_row(f, row);
        let w = econ_aggregation::EconomicResolved {
            resolved: vault_step::econ_resolved_program::Resolved {
                held: f[format!("{row}_held").as_str()],
                parent_envelope: f.get(format!("{row}_parent").as_str()).copied(),
                trade: Some(trade.trade()),
            },
            history: history.to_vec(),
            opened: opened.to_vec(),
        };
        let (claims, proof, _) = econ_aggregation::aggregate_economic_work::<
            econ_prover::StableProver,
        >(
            children, 1, econ_aggregation::EconomicWork::Resolved(&w)
        )?;
        Ok((claims, proof))
    }
}

/// Resolved SoFi positions (Core's `derive_resolved`) in a register: register B of the SoFi vector (b1 its faucet
/// claim from RC_2, b2 and b3 setups), then `sofi_resolved.bin`'s r1 (a realized swap over b3's single-root claim), r2
/// (a realized swap over r1's conditional claim), r3 (a void position over r2's), d7 (a payment of 100 T over r3's
/// carry, its claim naming r3's `C_q`), b4 (a setup), r4 (a realized escrow release) and m1 (a realized route of two
/// legs over r4's conditional claim). A realized position's carry is its trade's one proof, over its parent's and its
/// vaults' proofs; a void one's is [`engine::prove_void`]'s. Each is this device's native post-state
/// (`check_own_carry`: the root and claim entry Core admitted), and the payment's carry is the one Core accepts
/// (`verified_carry`, `bind_to_debit`). Refused: r3 over b3's carry (not its parent), r1 claimed void (a carry of the
/// parent's root where Core installed the realize root), r3 under another `C_q`. A vault's first trade is proven over
/// its owner's creation carry too: register A's a3 (the market) and a4 (the escrow), register C's k3 (m1's second).
#[test]
fn a_resolved_sofi_position_is_one_proof_and_the_register_goes_on_from_it() {
    use dsm::economic::payer_carry::{bind_to_debit, verified_carry};
    engine::init().expect("the engine");
    let f = vs::econ::vector_fields(SOFI_VECTOR).expect("the SoFi step vector");
    let rf = vs::econ::vector_fields(RESOLVED_VECTOR).expect("the resolved vector");
    let field = |row: &str, name: &str| -> &'static [u8] { rf[format!("{row}_{name}").as_str()] };
    let d = |row: &str, name: &str| -> D32 { field(row, name).try_into().expect("32 bytes") };
    let void = |row: &str| engine::RawVoid {
        held: field(row, "held").to_vec(),
        parent_envelope: rf.get(format!("{row}_parent").as_str()).map(|b| b.to_vec()),
    };
    let next = |w: &[D32], k: &Node| {
        history::next(w, &history::entry_of(&carried_statement(k))).expect("the next witness")
    };

    // Register B up to b3: RC_1 and RC_2 (RC_3 is register C's), b1 from RC_2, then the two setups.
    let mut rec = Recorder::new("register b".into());
    let rc1 =
        engine::extend_reserve(None, f["a1_release"], &history::first(), &mut rec).expect("RC_1");
    let s2 = history::next(
        &history::first(),
        &engine::reserve_carry_of(&rc1).expect("RC_1").entry(),
    )
    .expect("leaf 2");
    let rc2 = engine::extend_reserve(Some(&rc1), f["b1_release"], &s2, &mut rec).expect("RC_2");
    let s3 =
        history::next(&s2, &engine::reserve_carry_of(&rc2).expect("RC_2").entry()).expect("leaf 3");
    let rc3 = engine::extend_reserve(Some(&rc2), rf["k1_release"], &s3, &mut rec).expect("RC_3");
    // The owners' creations: each register from its faucet claim to its vault.
    let mut created = |fields: &std::collections::BTreeMap<&'static str, &'static [u8]>,
                       release: &str,
                       reserve: &Node,
                       rows: [&'static str; 3]|
     -> Vec<Node> {
        let [first, token, vault] = rows.map(|r| token_row(fields, r));
        let first = engine::prove_faucet(
            &first,
            fields[release],
            reserve,
            None,
            &history::first(),
            &mut rec,
        )
        .expect("the owner's faucet claim");
        let mut witness = next(&history::first(), &first);
        let token = engine::prove_create(
            &token,
            fields[format!("{}_policy", rows[1]).as_str()],
            Some(&first),
            &witness,
            &mut rec,
        )
        .expect("the owner's token");
        witness = next(&witness, &token);
        let vault = engine::prove_sofi(&vault, Some(&token), &witness, &mut rec).expect("a vault");
        witness = next(&witness, &vault);
        match rows[2] {
            "a3" => {
                let escrow =
                    engine::prove_sofi(&token_row(fields, "a4"), Some(&vault), &witness, &mut rec)
                        .expect("the escrow vault");
                vec![vault, escrow]
            }
            _ => vec![vault],
        }
    };
    let of_a = created(&f, "a1_release", &rc1, ["a1", "a2", "a3"]);
    let of_c = created(&rf, "k1_release", &rc3, ["k1", "k2", "k3"]);
    let (market, escrow, second) = (&of_a[0], &of_a[1], &of_c[0]);
    let opened = [econ_vault_step::econ_origin::Origins::from([
        econ_aggregation::creation_of(&carried_statement(market)).digest(),
        econ_vault_step::econ_origin::Origins::default()[1],
    ])];
    let b = ["b1", "b2", "b3"].map(|r| token_row(&f, r));
    let b1 = engine::prove_faucet(
        &b[0],
        f["b1_release"],
        &rc2,
        None,
        &history::first(),
        &mut rec,
    )
    .expect("b1");
    let mut witness = next(&history::first(), &b1);
    let b2 = engine::prove_sofi(&b[1], Some(&b1), &witness, &mut rec).expect("b2");
    witness = next(&witness, &b2);
    let b3 = engine::prove_sofi(&b[2], Some(&b2), &witness, &mut rec).expect("b3");
    witness = next(&witness, &b3);
    let (g, dev, set_id) = (b[0].genesis, b[0].device, set_id(&b[2]));
    let native = |row: &str| NativeOwn {
        set_id,
        genesis: g,
        device: dev,
        position: u64::from_be_bytes(field(row, "position_prev").try_into().expect("8 bytes")) + 1,
        root: d(row, "root"),
        claim_entry: d(row, "claim_entry"),
    };

    // Refused before any proof is made: r3 over a carry that is not its parent.
    let proven = rec.stages.len();
    let why = engine::prove_void(&void("r3"), &b3, &witness, &mut rec).expect_err("r3 over b3");
    assert!(why.contains(econ_aggregation::PARENT_MISSING), "{why}");
    assert_eq!(
        rec.stages.len(),
        proven,
        "nothing was proven for a refused position"
    );

    // r1, realized, claimed void: a proof of the parent's root, which is not the root Core installed.
    let k = engine::prove_void(&void("r1"), &b3, &witness, &mut rec)
        .expect("a void outcome is always provable: Core selects the outcome");
    let why = bind::check_own_carry(&k, &native("r1")).expect_err("r1 claimed void");
    assert!(why.contains("root"), "{why}");

    // Each position over the carry before it, each this device's native post-state; d7, the payment over the void
    // position's carry, is the one Core accepts for it.
    let mut parent = b3;
    let mut first_vault = None;
    for row in ["r1", "r2", "r3", "d7", "b4", "r4", "m1"] {
        let mut rec = Recorder::new(format!("resolved {row}"));
        let k = match row {
            "d7" => {
                let d7 = token_row(&rf, "d7");
                assert_eq!(
                    d7.root_prev,
                    d("r3", "root"),
                    "d7 spends the void position's root"
                );
                let pay = engine::prove_payment(&d7, &parent, &witness, &mut rec)
                    .expect("the payment's carry over the resolved positions");
                let c = verified_carry(&record_of(&pay), &g, &dev, 7)
                    .expect("Core verifies the payment's carry");
                assert_eq!((c.root_prev, c.root), (d7.root_prev, d("d7", "root")));
                bind_to_debit(&c, &debit_objects(&d7))
                    .expect("Core binds it to the payment it accepts");
                pay
            }
            "b4" => engine::prove_sofi(&token_row(&rf, "b4"), Some(&parent), &witness, &mut rec)
                .expect("the setup's carry"),
            "r3" => {
                let mut other = void(row);
                other.held[0] ^= 1;
                engine::prove_void(&other, &parent, &witness, &mut rec)
                    .expect_err("r3 under another C_q");
                engine::prove_void(&void(row), &parent, &witness, &mut rec)
                    .expect("the void position's carry")
            }
            realized => {
                let mut children = vec![parent.clone()];
                let opened = match realized {
                    "r1" => {
                        sofi_trade::proven(&rf, realized, &witness, &children, &[])
                            .expect_err("the vault's first trade without its creation");
                        children.push(market.clone());
                        &[][..]
                    }
                    "r4" => {
                        children.push(escrow.clone());
                        &[][..]
                    }
                    "m1" => {
                        children.extend(first_vault.clone());
                        children.push(second.clone());
                        &opened[..]
                    }
                    _ => &opened[..],
                };
                sofi_trade::proven(&rf, realized, &witness, &children, opened)
                    .expect("the trade's proof")
            }
        };
        if !["d7", "b4"].contains(&row) {
            bind::check_own_carry(&k, &native(row)).expect("the carry is the native post-state");
        }
        if row == "r2" {
            first_vault = Some(k.clone());
        }
        witness = next(&witness, &k);
        parent = k;
    }
}
