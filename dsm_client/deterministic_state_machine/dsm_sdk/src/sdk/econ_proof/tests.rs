// SPDX-License-Identifier: MIT OR Apache-2.0

//! The econ-proof module's own tests: the two engines pinned apart and refusing each other's proofs; the history
//! witness kept from the last merge alone; from Core's repeated-payments vector (every object in it passed Core's
//! checks through the production route), A's faucet claim carried from RC_1, the payer's carry and the payee's credit
//! carry made by this module's engine, the bundle bound to the native debit, and every refusal the owner named; and,
//! from the faucet reserve's lineage vector (Core's verdicts on three releases in a row), the reserve-lineage carry
//! extended forward, its bundle, and each claim bound to its own release's carry.

use super::bind::{self, NativeDebit, NativeOwn};
use super::engine::{self, Node, RawCredit, RawStep, Recorder, D32};
use super::history;
use super::transport;
use econ_aggregation::{aggregate_economic, GuestVersion, OutputClaims};
use econ_isa::Prover as _;
use econ_vault_step as vs;
use std::collections::BTreeMap;

const VECTOR: &[u8] = include_bytes!("../../../../../../research/leanvm_econ/vectors/economic_credit_repeated.bin");
const RESERVE_VECTOR: &[u8] = include_bytes!("../../../../../../research/leanvm_econ/vectors/reserve_lineage.bin");

const NS_MANIFEST: &str = "DSM/economic-admission-manifest/v1";
const NS_WITNESS: &str = "DSM/economic-transition-witness/v1";
const NS_SUCCESSOR: &str = "DSM/economic-dsm-successor-evidence/v1";
const NS_AUTHORITY: &str = "DSM/economic-authority-evidence/v1";

// ── The two engines ─────────────────────────────────────────────────────────

#[test]
fn the_two_engines_are_pinned_apart() {
    engine::engines_pinned().expect("both engines are the pinned ones");
    assert_eq!(econ_verifier::TAG, b"leanvm-e1");
    assert_eq!(vault_verifier::TAG, b"leanvm-b3");
    assert_ne!(engine::econ_program_iv(), engine::vault_program_iv());
    // Beta's vault program, as the vault engine this build links (the crates Core links, unchanged from main)
    // computes it: the digest main's build gives.
    assert_eq!(engine::vault_program_iv(), engine::VAULT_PROGRAM_IV);
    assert_eq!(engine::econ_program_iv(), engine::ECON_PROGRAM_IV);
    // The economic engine's own first program is not beta's vault program: e1 changed it, so a vault proof Core
    // makes is never a proof of either of the economic engine's programs.
    let e1_v1 = engine::hex(&econ_aggregation::guest_of(GuestVersion::V1).bytecode().fiat_shamir_iv());
    assert_eq!(e1_v1, "7f489e0e997e500b879cb88c0ceebf2ca13c7951c1f3a2aa1ac798b4f21b38d6");
    assert_ne!(e1_v1, engine::vault_program_iv());
}

/// A vault proof made by Core's engine and an economic proof made by the economic engine: each engine accepts its
/// own and refuses the other's, whichever way the bytes are read.
#[test]
fn each_engine_refuses_the_others_proof() {
    use vault_isa::Prover as _;
    vault_prover::StableProver::init();
    econ_prover::StableProver::init();

    let f = &vault_step_b3::fixture::chain(11, 1)[0];
    let step = vault_aggregation::VaultStep { witness: f.witness.clone(), r_prev: f.r_prev };
    let (vault_claims, vault_proof, _) = vault_aggregation::aggregate_with_vault::<vault_prover::StableProver>(
        &[],
        Vec::new(),
        Vec::new(),
        None,
        vault_aggregation::OutputClaims::All,
        1,
        &[step],
    )
    .expect("Core's engine proves a vault step");
    assert!(vault_proof.verify(&vault_claims), "the vault engine accepts its own proof");

    let g = &econ_vault_step::fixture::chain(11, 1)[0];
    let step2 = econ_aggregation::VaultStep { witness: g.witness.clone(), r_prev: g.r_prev };
    let econ_node = aggregate_economic::<econ_prover::StableProver>(
        &[],
        vec![],
        vec![],
        None,
        OutputClaims::All,
        1,
        std::slice::from_ref(&step2),
        None,
    )
    .expect("the economic engine proves");
    assert!(econ_node.1.verify_economic(&econ_node.0), "the economic engine accepts its own proof");

    // The economic proof, read by the vault engine: its bytes decode, and the proof is refused.
    let proof = vault_aggregation::AggregateProof::from_bytes(&econ_node.1.to_bytes())
        .expect("the economic proof's bytes decode for the vault engine");
    let claims = vault_aggregation::AggregateClaims::from_bytes(&econ_node.0.claims.to_bytes())
        .expect("the economic claims' bytes decode for the vault engine");
    assert!(!proof.verify(&claims), "the vault engine accepted an economic proof");
    // The vault proof, read by the economic engine, as either of its programs: the bytes decode, and it is refused.
    let vault_bytes = vault_proof.to_bytes();
    let claims_bytes = vault_claims.to_bytes();
    let proof = econ_aggregation::AggregateProof::from_bytes(&vault_bytes).expect("the vault proof decodes as V1");
    let claims = econ_aggregation::AggregateClaims::from_bytes(&claims_bytes).expect("the vault claims decode");
    assert!(!proof.verify(&claims), "the economic engine's first program accepted a vault proof");
    let proof = econ_aggregation::AggregateProof::from_bytes_of(GuestVersion::V2, &vault_bytes).expect("the vault proof decodes as V2");
    let economic = econ_aggregation::EconomicClaims { claims, economic: None };
    assert!(!proof.verify_economic(&economic), "the economic engine accepted a vault proof");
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
    assert_eq!(history::from_bytes(&bytes).expect("the witness decodes"), kept);
    history::from_bytes(&bytes[1..]).expect_err("a witness cut short");
}

// ── Carries from Core's vector ──────────────────────────────────────────────

fn fields() -> BTreeMap<&'static str, &'static [u8]> {
    vs::econ::vector_fields(VECTOR).expect("Core's vector")
}

fn d32(f: &BTreeMap<&str, &[u8]>, name: &str) -> D32 {
    f[name].try_into().expect("32 bytes")
}

fn object(f: &BTreeMap<&'static str, &'static [u8]>, ns: &str, addr: &D32) -> Vec<u8> {
    vs::econ_program::credit_vector_object(f, ns, addr).expect("an object Core read").to_vec()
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
    let decoded = dsm::economic::decode::decode_admission_manifest(&manifest).expect("Core's manifest");
    let successor_addr = match decoded.substrate {
        dsm::economic::claim::AdmissionSubstrate::DsmSuccessor { evidence_addr } => evidence_addr,
        dsm::economic::claim::AdmissionSubstrate::OfflineBoundary { .. } => panic!("a successor step"),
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
/// from R_0 ([`engine::extend_reserve`]), then A's carry of the claim discharged against it ([`engine::prove_faucet`]).
fn vector_faucet_carry(f: &BTreeMap<&'static str, &'static [u8]>) -> Node {
    let (_, release) = vs::econ_program::vector_faucet(f, vs::econ_program::Side::A).expect("the faucet claim");
    let mut rec = Recorder::new("faucet position=1".into());
    let rc1 = engine::extend_reserve(None, release, &history::first(), &mut rec).expect("RC_1 from R_0");
    let a1 = engine::prove_faucet(&raw(f, "a", 1), release, &rc1, &history::first(), &mut rec).expect("A's faucet carry");
    let names: Vec<&str> = rec.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(
        names,
        [
            "reserve 1 release leaf",
            "reserve 1 step",
            "reserve 1 entry authority leaf",
            "reserve 1 discharge",
            "faucet step",
            "faucet merge",
            "faucet successor leaf",
            "authority leaf",
            "facts",
            "reserve fact",
            "discharge",
        ]
    );
    a1
}

fn set_id(r: &RawStep) -> D32 {
    vs::econ::claim(&r.claim).expect("the claim").0.storage_set_id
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
    let (carry, carry_bytes) = bind::decode_carry(&bind::encode_carry(carry).expect("the carry encodes")).expect("the carry decodes");
    let objects = bind::decode_objects(&bind::encode_objects(debit).expect("the objects encode")).expect("the objects decode");
    bind::Bundle { carry, carry_bytes, objects }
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
    let a2 = engine::prove_debit(&a2_raw, &a1, &history::next(&history::first(), &history::entry_of(&a1.0.economic.expect("A1 states"))).expect("A's witness for 2"), &mut rec)
        .expect("A's debit carry");
    assert!(rec.stages.iter().any(|s| s.stage == "discharge"), "the debit was discharged");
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
    let payer_debit = bind::check_payer_bundle(&bundle_of(&a2, &a2_raw), &native1).expect("A's bundle binds to payment 1");
    assert_eq!(payer_debit, a2_raw, "the payer's debit the credit proof reads is the one Core accepted");

    // B's credit carry, from A's bound carry, checked against B's native post-state.
    let b1_raw = raw(&f, "b", 1);
    let mut rec = Recorder::new("payee position=1".into());
    let b1 = engine::prove_credit(&credit_of(b1_raw.clone()), &payer_debit, || Ok(a2.clone()), None, &history::first(), &mut rec)
        .expect("B's credit carry");
    let names: Vec<&str> = rec.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(names, ["credit step", "credit merge", "authority leaf", "credit facts", "fold", "discharge"]);
    let b1_own = NativeOwn {
        set_id: set_id(&b1_raw),
        genesis: b1_raw.genesis,
        device: b1_raw.device,
        position: 1,
        root: root(&f, "b", 1),
        claim_entry: dsm::storage_cell::entry_digest(&b1_raw.claim),
    };
    bind::check_own_carry(&b1, &b1_own).expect("B's carry is its native post-state");
    let wrong = NativeOwn { position: 2, ..b1_own.clone() };
    bind::check_own_carry(&b1, &wrong).expect_err("a carry checked against another position");
    let wrong = NativeOwn { root: root(&f, "b", 3), ..b1_own };
    bind::check_own_carry(&b1, &wrong).expect_err("a carry checked against another root");

    // A valid carry of another payment: A's carry of payment 1 with its objects, offered for payment 3 (A's debit at
    // 4): its objects are refused before the payee proves anything from them.
    let native3 = native_debit(&f, 4);
    let why = bind::check_payer_bundle(&bundle_of(&a2, &a2_raw), &native3).expect_err("another payment's carry");
    assert!(why.contains("not the claim Core accepted"), "{why}");
    // The same carry with payment 3's own objects: still another payment's carry.
    let why = bind::check_payer_bundle(&bundle_of(&a2, &raw(&f, "a", 4)), &native3).expect_err("another payment's carry");
    assert!(why.contains("another payment"), "{why}");

    // A stale earlier carry of the same payer: A's faucet carry at 1, offered for its debit at 2.
    let why = bind::check_payer_bundle(&bundle_of(&a1, &a2_raw), &native1).expect_err("a stale carry");
    assert!(why.contains("stale"), "{why}");

    // A carry of another device: B's carry, offered as A's.
    let why = bind::check_payer_bundle(&bundle_of(&b1, &a2_raw), &native1).expect_err("another device's carry");
    assert!(why.contains("another register") || why.contains("another device"), "{why}");
    // And A's carry where the payee's native acceptance names another device of the same register.
    let other_device = NativeDebit { device: [0x5A; 32], ..native1.clone() };
    let why = bind::check_payer_bundle(&bundle_of(&a2, &a2_raw), &other_device).expect_err("another device");
    assert!(why.contains("names another position"), "{why}");
    // The carry alone, against that device, with objects already bound: refused as another device's.
    let why = bind::check_payer_carry(&a2, &other_device, &payer_debit).expect_err("another device's carry");
    assert!(why.contains("another device"), "{why}");

    // A carry whose objects are not the accepted claim's.
    let mut swapped = a2_raw.clone();
    swapped.successor = raw(&f, "a", 4).successor;
    bind::check_payer_bundle(&bundle_of(&a2, &swapped), &native1).expect_err("objects of another debit");

    // A carry altered after it was made: refused by the proof, or the bundle does not decode.
    let mut bytes = bind::encode_carry(&a2).expect("the carry encodes");
    let at = bind::CARRY_MAGIC.len() + 4 + 4 + a2.0.to_bytes().len() + 4 + 1000;
    bytes[at] ^= 1;
    if let Ok((altered, _)) = bind::decode_carry(&bytes) {
        let why = bind::check_payer_carry(&altered, &native1, &payer_debit).expect_err("an altered carry");
        assert!(why.contains("does not verify"), "{why}");
    }
    // Missing: no bundle at all leaves nothing to bind (the job records it as a FAIL; see `job::fetch_bound`).
    assert!(bind::decode_carry(&[]).err().is_some(), "nothing is no carry");
    assert!(bind::decode_objects(&[]).err().is_some(), "nothing is no objects record");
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
/// proof of the vault engine.
/// MUTATION CONTROL: dropping any one of Core's checks (position, register, device, claim, source fact, the proof)
/// turns its line red.
#[test]
fn core_accepts_a_step_only_through_its_own_bound_carry() {
    use dsm::economic::payer_carry::{bind_to_debit, verified_carry, CarryRefusal};
    engine::init().expect("the engines");
    let f = fields();
    let a1 = vector_faucet_carry(&f);
    let a2_raw = raw(&f, "a", 2);
    let witness2 = history::next(&history::first(), &history::entry_of(&a1.0.economic.expect("A1 states"))).expect("A's witness for 2");
    let a2 = engine::prove_debit(&a2_raw, &a1, &witness2, &mut Recorder::new("payer position=2".into())).expect("A's debit carry");
    let b1_raw = raw(&f, "b", 1);
    let b1 = engine::prove_credit(&credit_of(b1_raw), &a2_raw, || Ok(a2.clone()), None, &history::first(), &mut Recorder::new("payee position=1".into()))
        .expect("B's credit carry");
    let record = |n: &Node| bind::encode_carry(n).expect("the carry encodes");
    let (ga, da) = (a2_raw.genesis, a2_raw.device);

    // The step's own carry: verified and bound by Core.
    let carried = verified_carry(&record(&a2), &ga, &da, 2).expect("A's carry of payment 1 verifies");
    assert_eq!((carried.position, carried.root_prev, carried.root), (2, root(&f, "a", 1), root(&f, "a", 2)));
    assert_eq!(carried.claim, dsm::storage_cell::entry_digest(&a2_raw.claim));
    bind_to_debit(&carried, &debit_objects(&a2_raw)).expect("the carry binds the debit Core accepts");

    // 1. No carry: nothing is no carry record.
    assert!(matches!(verified_carry(&[], &ga, &da, 2), Err(CarryRefusal::NotACarryRecord(_))));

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
    assert_eq!(verified_carry(&record(&b1), &ga, &da, 2).expect_err("B's carry as A's"), CarryRefusal::OtherRegister);
    assert_eq!(verified_carry(&record(&a2), &ga, &[0x5A; 32], 2).expect_err("another device"), CarryRefusal::OtherDevice);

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
    assert_eq!(verified_carry(&record(&forged), &ga, &da, 2).expect_err("a forged statement"), CarryRefusal::DoesNotVerify);

    // 6. A proof of the vault engine, under a statement naming A's step as a carry owing nothing.
    use vault_isa::Prover as _;
    vault_prover::StableProver::init();
    let v = &vault_step_b3::fixture::chain(11, 1)[0];
    let (vault_claims, vault_proof, _) = vault_aggregation::aggregate_with_vault::<vault_prover::StableProver>(
        &[],
        Vec::new(),
        Vec::new(),
        None,
        vault_aggregation::OutputClaims::All,
        1,
        &[vault_aggregation::VaultStep { witness: v.witness.clone(), r_prev: v.r_prev }],
    )
    .expect("the vault engine proves");
    let claims = econ_aggregation::AggregateClaims::from_bytes(&vault_claims.to_bytes()).expect("the vault claims decode");
    let mut statement = carried_statement(&a2);
    statement.kind = econ_aggregation::EconomicKind::Carry;
    let economic = econ_aggregation::EconomicClaims { claims, economic: Some(statement) };
    let mut vault_record = bind::CARRY_MAGIC.to_vec();
    let mut node = Vec::new();
    for field in [economic.to_bytes(), vault_proof.to_bytes()] {
        node.extend_from_slice(&u32::try_from(field.len()).expect("a field under 4 GiB").to_be_bytes());
        node.extend_from_slice(&field);
    }
    vault_record.extend_from_slice(&u32::try_from(node.len()).expect("a node under 4 GiB").to_be_bytes());
    vault_record.extend_from_slice(&node);
    assert_eq!(verified_carry(&vault_record, &ga, &da, 2).expect_err("a vault proof"), CarryRefusal::DoesNotVerify);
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
    let witness2 = history::next(&history::first(), &history::entry_of(&a1.0.economic.expect("A1 states"))).expect("A's witness for 2");
    let a2 = engine::prove_debit(&a2_raw, &a1, &witness2, &mut Recorder::new("payer position=2".into())).expect("A's debit carry");
    let b1_raw = raw(&f, "b", 1);
    let b1 = engine::prove_credit(&credit_of(b1_raw.clone()), &a2_raw, || Ok(a2.clone()), None, &history::first(), &mut Recorder::new("payee position=1".into()))
        .expect("B's credit carry");
    // B pays A back (payment 2, B's debit at 2): B's debit carry, from its credit carry.
    let b2_raw = raw(&f, "b", 2);
    let witness_b2 = history::next(&history::first(), &history::entry_of(&b1.0.economic.expect("B1 states"))).expect("B's witness for 2");
    let b2 = engine::prove_debit(&b2_raw, &b1, &witness_b2, &mut Recorder::new("payer position=2".into())).expect("B's debit carry");
    let record = |n: &Node| bind::encode_carry(n).expect("the carry encodes");
    let (ga, da) = (a2_raw.genesis, a2_raw.device);
    let (gb, db) = (b1_raw.genesis, b1_raw.device);
    let a_root_1 = root(&f, "a", 1);

    // B's own credit carry: verified, bound to B's credit and to the debit of A's it names.
    let carried = verified_carry(&record(&b1), &gb, &db, 1).expect("B's credit carry verifies");
    assert_eq!((carried.position, carried.root_prev, carried.root), (1, root(&f, "b", 0), root(&f, "b", 1)));
    assert_eq!(carried.claim, dsm::storage_cell::entry_digest(&b1_raw.claim));
    bind_to_credit(&carried, &debit_objects(&b1_raw), &debit_objects(&a2_raw), &a_root_1)
        .expect("the carry binds the credit Core accepts, funded by A's debit");

    // 1. No carry: nothing is no carry record.
    assert!(matches!(verified_carry(&[], &gb, &db, 1), Err(CarryRefusal::NotACarryRecord(_))));

    // 2. A debit carry offered for a credit: B's debit carry at 2 is no carry of its credit at 1, and bound as a
    // credit to its own step it is refused as no credit. A credit carry offered for a debit is refused the other way.
    assert_eq!(
        verified_carry(&record(&b2), &gb, &db, 1).expect_err("a debit carry for the credit"),
        CarryRefusal::OtherPosition { carry: 2, debit: 1 }
    );
    let carried_b2 = verified_carry(&record(&b2), &gb, &db, 2).expect("B's debit carry verifies");
    assert!(matches!(
        bind_to_credit(&carried_b2, &debit_objects(&b2_raw), &debit_objects(&a2_raw), &a_root_1),
        Err(CarryRefusal::NotACoveredCredit(_))
    ));
    assert!(matches!(bind_to_debit(&carried, &debit_objects(&b1_raw)), Err(CarryRefusal::NotACoveredDebit(_))));

    // 3. Another credit's carry: B's carry of payment 1, offered for its credit of payment 3 (B's position 3).
    let b3_raw = raw(&f, "b", 3);
    let a4_raw = raw(&f, "a", 4);
    assert_eq!(
        verified_carry(&record(&b1), &gb, &db, 3).expect_err("another credit's carry"),
        CarryRefusal::OtherPosition { carry: 1, debit: 3 }
    );
    assert_eq!(
        bind_to_credit(&carried, &debit_objects(&b3_raw), &debit_objects(&a4_raw), &root(&f, "a", 3))
            .expect_err("another credit's objects"),
        CarryRefusal::OtherClaim
    );

    // 4. A stale carry: B's debit carry at 2, offered for its credit at 3.
    assert_eq!(
        verified_carry(&record(&b2), &gb, &db, 3).expect_err("a stale carry"),
        CarryRefusal::OtherPosition { carry: 2, debit: 3 }
    );

    // 5. Another device's carry: A's carry offered as B's, and B's carry where the credit names another device.
    assert_eq!(verified_carry(&record(&a2), &gb, &db, 2).expect_err("A's carry as B's"), CarryRefusal::OtherRegister);
    assert_eq!(verified_carry(&record(&b1), &gb, &[0x5B; 32], 1).expect_err("another device"), CarryRefusal::OtherDevice);
    assert_eq!(verified_carry(&record(&b1), &ga, &da, 1).expect_err("B's carry as A's"), CarryRefusal::OtherRegister);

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
    assert_eq!(verified_carry(&record(&forged), &gb, &db, 1).expect_err("a forged statement"), CarryRefusal::DoesNotVerify);
    // The statement Core recomputes is the carry's own: a carry whose statement names other terms is refused.
    let reworded = dsm::economic::payer_carry::CarriedState { terms: [0x7E; 32], ..carried.clone() };
    assert_eq!(
        bind_to_credit(&reworded, &debit_objects(&b1_raw), &debit_objects(&a2_raw), &a_root_1)
            .expect_err("other terms"),
        CarryRefusal::OtherCreditStatement
    );

    // 7. The credit's source: bound to a debit of A's it does not name (A's debit of payment 3), or to its own debit
    // from another root before it, it is refused.
    assert_eq!(
        bind_to_credit(&carried, &debit_objects(&b1_raw), &debit_objects(&a4_raw), &root(&f, "a", 3))
            .expect_err("a debit the credit does not name"),
        CarryRefusal::OtherSource
    );
    match bind_to_credit(&carried, &debit_objects(&b1_raw), &debit_objects(&a2_raw), &root(&f, "a", 2)) {
        Err(CarryRefusal::NotACoveredCredit(_) | CarryRefusal::OtherCreditStatement) => {}
        other => panic!("the payer's debit from another root is refused, not {other:?}"),
    }
    // Objects of another credit under this credit's claim: refused.
    let mut swapped = b1_raw.clone();
    swapped.successor = b3_raw.successor.clone();
    match bind_to_credit(&carried, &debit_objects(&swapped), &debit_objects(&a2_raw), &a_root_1) {
        Err(CarryRefusal::NotACoveredCredit(_) | CarryRefusal::OtherCreditStatement) => {}
        other => panic!("objects of another credit are refused, not {other:?}"),
    }
}

/// The statement a carry states.
fn carried_statement(n: &Node) -> econ_aggregation::EconomicStatement {
    n.0.economic.expect("a carry states its step")
}

#[test]
fn the_store_keeps_the_latest_carries_and_one_witness() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut store = super::store::Store::open(dir.path()).expect("the store");
    let witness = history::to_bytes(&history::first());
    for q in 1..=5u64 {
        store.put_carry(q, "debit", &[q as u8; 4], &witness).expect("kept");
    }
    assert_eq!(store.carry_at(5).expect("read"), Some(vec![5; 4]));
    assert_eq!(store.carry_at(4).expect("read"), Some(vec![4; 4]));
    assert_eq!(store.carry_at(3).expect("read"), None);
    assert_eq!(store.history_for(6).expect("read"), Some(witness));
    assert_eq!(store.history_for(5).expect("read"), None);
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

fn reserve_field(f: &BTreeMap<&'static str, &'static [u8]>, row: &str, name: &str) -> &'static [u8] {
    f[format!("{row}_{name}").as_str()]
}

/// A row of the reserve vector: the claimant's position as the SDK reads it off the device, and its release.
fn reserve_row(f: &BTreeMap<&'static str, &'static [u8]>, row: &str) -> (RawStep, &'static [u8]) {
    let d = |name: &str| -> D32 { reserve_field(f, row, name).try_into().expect("32 bytes") };
    let raw = RawStep {
        network: f["network"].to_vec(),
        genesis: d("genesis"),
        device: d("device"),
        position_prev: u64::from_be_bytes(reserve_field(f, row, "position_prev").try_into().expect("8 bytes")),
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
    assert_eq!(g2.position_prev, 0, "B's claim is at its register's first position");

    let mut rec = Recorder::new("reserve".into());
    let rc1 = engine::extend_reserve(None, rel1, &history::first(), &mut rec).expect("RC_1 from R_0");
    assert!(engine::verify(&rc1), "RC_1 verifies");
    let c1 = engine::reserve_carry_of(&rc1).expect("RC_1 is a reserve carry");
    assert_eq!(c1.generation, 1);
    assert_eq!((c1.root, c1.digest), (d32(&f, "g1_x"), d32(&f, "g1_d")), "RC_1 is the state Core's verdict names");

    // Published with the siblings of leaf 2; a reader takes it for generation 1 under the set, and nothing else.
    let s2 = history::next(&history::first(), &c1.entry()).expect("the siblings of leaf 2");
    let bundle = transport::ReserveBundle { carry: rc1.clone(), siblings: s2.clone() };
    let read = transport::decode_reserve_bundle(&transport::encode_reserve_bundle(&bundle).expect("encodes")).expect("decodes");
    transport::reserve_bundle_names(&read, &set_id, 1).expect("RC_1's bundle names generation 1");
    transport::reserve_bundle_names(&read, &set_id, 2).expect_err("not generation 2's");
    transport::reserve_bundle_names(&read, &[0x77; 32], 1).expect_err("not another set's");
    let stale = transport::ReserveBundle { carry: rc1.clone(), siblings: history::first() };
    transport::reserve_bundle_names(&stale, &set_id, 1).expect_err("siblings that do not show leaf 2 empty");
    let why = transport::decode_reserve_bundle(&[]).err().expect("nothing is no bundle");
    assert!(why.contains("cut short"), "{why}");
    assert_ne!(transport::reserve_locator(&set_id, 1), transport::reserve_locator(&set_id, 2));
    assert_ne!(transport::reserve_locator(&set_id, 1), transport::reserve_locator(&[0x77; 32], 1));

    // What Core refuses is refused before any proof.
    let proven = rec.stages.len();
    engine::extend_reserve(Some(&rc1), rel3, &s2, &mut rec).expect_err("generation 3 does not succeed generation 1");
    engine::extend_reserve(None, rel2, &history::first(), &mut rec).expect_err("generation 2 does not succeed R_0");
    engine::extend_reserve(Some(&rc1), rel2, &history::first(), &mut rec).expect_err("stale siblings");
    engine::extend_reserve(Some(&rc1), rel1, &s2, &mut rec).expect_err("release 1 again");
    assert_eq!(rec.stages.len(), proven, "nothing was proven for a refused extension");

    let rc2 = engine::extend_reserve(Some(&rc1), rel2, &s2, &mut rec).expect("RC_2 extends RC_1");
    let c2 = engine::reserve_carry_of(&rc2).expect("RC_2 is a reserve carry");
    assert_eq!((c2.generation, c2.root, c2.digest), (2, d32(&f, "g2_x"), d32(&f, "g2_d")), "RC_2 is Core's state");
    assert_eq!(c2.step_prev, c1.step, "RC_2's parent cell is R_1's");

    // B's claim, bound to its own release's carry.
    let mut rec = Recorder::new("faucet position=1".into());
    let why = engine::prove_faucet(&g2, rel2, &rc1, &history::first(), &mut rec).expect_err("RC_1 is another release's carry");
    assert!(why.contains("reserve carry's"), "{why}");
    engine::prove_faucet(&g2, rel1, &rc2, &history::first(), &mut rec).expect_err("another release than the claim's");
    let b = engine::prove_faucet(&g2, rel2, &rc2, &history::first(), &mut rec).expect("B's faucet carry from RC_2");
    let own = NativeOwn {
        set_id,
        genesis: g2.genesis,
        device: g2.device,
        position: 1,
        root: d32(&f, "g2_root"),
        claim_entry: dsm::storage_cell::entry_digest(&g2.claim),
    };
    bind::check_own_carry(&b, &own).expect("B's carry is its native post-state");
    // A claim at a later position is refused: the step proves the activation state only.
    let later = RawStep { position_prev: 1, ..g2 };
    let why = engine::prove_faucet(&later, rel2, &rc2, &history::first(), &mut rec).expect_err("a claim at position 2");
    assert!(why.contains("first position only"), "{why}");
}
