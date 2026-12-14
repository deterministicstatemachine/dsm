// SPDX-License-Identifier: MIT OR Apache-2.0

//! The econ-proof module's own tests: the two engines pinned apart and refusing each other's proofs; the history
//! witness kept from the last merge alone; and, from Core's repeated-payments vector (every object in it passed Core's
//! checks through the production route), the payer's carry and the payee's credit carry made by this module's engine,
//! the bundle bound to the native debit, and every refusal the owner named.

use super::bind::{self, NativeDebit, NativeOwn};
use super::engine::{self, Node, RawCredit, RawStep, Recorder, D32};
use super::history;
use econ_aggregation::{
    aggregate_economic, aggregate_economic_work, EconomicDischarge, EconomicFacts, EconomicMerge, EconomicStep,
    EconomicStepKind, EconomicWork, GuestVersion, OutputClaims,
};
use econ_isa::Prover as _;
use econ_vault_step as vs;
use std::collections::BTreeMap;

const VECTOR: &[u8] = include_bytes!("../../../../../../research/leanvm_econ/vectors/economic_credit_repeated.bin");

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

    // The economic proof, read by the vault engine.
    let as_vault = vault_aggregation::AggregateProof::from_bytes(&econ_node.1.to_bytes())
        .zip(vault_aggregation::AggregateClaims::from_bytes(&econ_node.0.claims.to_bytes()));
    if let Some((proof, claims)) = as_vault {
        assert!(!proof.verify(&claims), "the vault engine accepted an economic proof");
    }
    // The vault proof, read by the economic engine, as either of its programs.
    let vault_bytes = vault_proof.to_bytes();
    let claims_bytes = vault_claims.to_bytes();
    if let Some((proof, claims)) = econ_aggregation::AggregateProof::from_bytes(&vault_bytes)
        .zip(econ_aggregation::AggregateClaims::from_bytes(&claims_bytes))
    {
        assert!(!proof.verify(&claims), "the economic engine's first program accepted a vault proof");
    }
    if let Some(proof) = econ_aggregation::AggregateProof::from_bytes_of(GuestVersion::V2, &vault_bytes) {
        if let Some(claims) = econ_aggregation::AggregateClaims::from_bytes(&claims_bytes) {
            let economic = econ_aggregation::EconomicClaims { claims, economic: None };
            assert!(!proof.verify_economic(&economic), "the economic engine accepted a vault proof");
        }
    }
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

fn facts(kids: Vec<(usize, Vec<D32>)>) -> EconomicFacts {
    EconomicFacts {
        kids,
        authority: None,
        successor: None,
        credit_successor: None,
        faucet_successor: None,
        release: None,
        source: None,
        successor_run: None,
    }
}

fn proven(made: Result<(econ_aggregation::EconomicClaims, econ_aggregation::AggregateProof, econ_isa::Stats), econ_aggregation::AggregateError>) -> Node {
    let (claims, proof, _) = made.expect("a proof");
    (claims, proof)
}

/// Test only: A's faucet claim at position 1 in Core's vector, a generation-1 release from R_0, proven as the research
/// build proves it, to give A's debit at 2 a parent. The wallet itself proves no faucet claim until the reserve-lineage
/// carry is wired ([`engine::prove_faucet`]).
fn vector_faucet_carry(f: &BTreeMap<&'static str, &'static [u8]>) -> Node {
    use vs::econ_final_program as fp;
    type P = econ_prover::StableProver;
    let w = |kids: &[Node], work: EconomicWork<'_>| proven(aggregate_economic_work::<P>(kids, 1, work));
    let (first, release) = vs::econ_program::vector_faucet(f, vs::econ_program::Side::A).expect("the faucet claim");
    let faucet = vs::econ::faucet_step(&first, release).expect("Core's faucet claim");
    let step = EconomicStep { step: EconomicStepKind::Faucet(faucet.clone()), position_prev: 0, root_prev: first.root_prev };
    let step1 = proven(aggregate_economic::<P>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step)));
    let owed = fp::Owed::of_faucet(&faucet);
    let merge = EconomicMerge { claim: first.claim.to_vec(), owed, history: history::first() };
    let carry = w(&[step1], EconomicWork::Merge(&merge));
    let o = &faucet.owed;
    let fa = fp::authority_fact_of(first.authority).expect("Core's authority");
    let succ = fp::faucet_successor_fact_unchecked(first.successor, &o[3].key, &o[3].message);
    let rel = fp::release_fact_unchecked(release);
    let leaf_a = w(&[], EconomicWork::Facts(&EconomicFacts { authority: Some(first.authority.to_vec()), ..facts(vec![]) }));
    let leaf_s = w(
        &[],
        EconomicWork::Facts(&EconomicFacts { faucet_successor: Some((first.successor.to_vec(), o[3].key, o[3].message)), ..facts(vec![]) }),
    );
    let leaf_r = w(&[], EconomicWork::Facts(&EconomicFacts { release: Some(release.to_vec()), ..facts(vec![]) }));
    let n2 = w(&[leaf_a, leaf_s], EconomicWork::Facts(&facts(vec![(0, vec![fa]), (1, vec![succ])])));
    let all = w(&[n2, leaf_r], EconomicWork::Facts(&facts(vec![(0, vec![fa, succ]), (1, vec![rel])])));
    w(&[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }))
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
    bind::decode_bundle(&bind::encode_bundle(carry, debit).expect("the bundle encodes")).expect("the bundle decodes")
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
    let b1 = engine::prove_credit(&credit_of(b1_raw.clone()), &payer_debit, &a2, None, &history::first(), &mut rec)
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

    // A valid carry of another payment: A's carry of payment 1, offered for payment 3 (A's debit at 4).
    let native3 = native_debit(&f, 4);
    let why = bind::check_payer_bundle(&bundle_of(&a2, &a2_raw), &native3).expect_err("another payment's carry");
    assert!(why.contains("another payment"), "{why}");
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
    assert!(why.contains("another device"), "{why}");

    // A carry whose objects are not the accepted claim's.
    let mut swapped = a2_raw.clone();
    swapped.successor = raw(&f, "a", 4).successor;
    bind::check_payer_bundle(&bundle_of(&a2, &swapped), &native1).expect_err("objects of another debit");

    // A carry altered after it was made: refused by the proof, or the bundle does not decode.
    let mut bytes = bind::encode_bundle(&a2, &a2_raw).expect("the bundle encodes");
    let at = bind::BUNDLE_MAGIC.len() + 4 + 4 + a2.0.to_bytes().len() + 4 + 1000;
    bytes[at] ^= 1;
    if let Ok(altered) = bind::decode_bundle(&bytes) {
        let why = bind::check_payer_bundle(&altered, &native1).expect_err("an altered carry");
        assert!(why.contains("does not verify"), "{why}");
    }
    // Missing: no bundle at all leaves nothing to bind (the job records it as a FAIL; see `job::fetch_bound`).
    assert!(bind::decode_bundle(&[]).err().is_some(), "nothing is no bundle");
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

#[test]
fn a_faucet_position_has_no_carry_until_the_reserve_carry_is_wired() {
    let f = fields();
    let mut rec = Recorder::new("faucet position=1".into());
    let why = engine::prove_faucet(&raw(&f, "a", 1), &[], &mut rec).expect_err("no faucet carry");
    assert!(why.contains("no reserve carry"), "{why}");
    assert!(rec.stages.is_empty());
}
