//! Research build: successor evidence at the store's cap (1,048,576 bytes, `storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`,
//! the one bound Core puts on it), built by Core's producers and accepted by Core
//! (`research/reserve_vectors/tests/long_successor_vectors.rs`).
//!
//! Every transition is one proof (`EconomicWork::Transition`), its successor evidence read in one segment, whatever its
//! length: every run no step reads enters the digests as its whole chunks' chaining values (`guests/succ_seg.py`,
//! ss_skip), so what is compressed is the fields read and the chunks at each run's ends. There is no second path.
//!
//! - The debit: Core's register of `economic_debit_step.bin` (its K_1 proven here in its one proof over RC_1) paying
//!   at position 2 with evidence whose own signature field fills it to the cap: its one proof, verified.
//! - The faucet claim: the same register's faucet claim at position 1 with entropy filling its evidence to the cap:
//!   its one proof over RC_1, verified.
//! - The credit's own evidence (`csucc`): the payee's own transfer to itself at the cap, Core's verifier accepting it:
//!   one segment, its read run in `vault_step`'s `succ_seg_segments` (`evidence_at_the_store_cap_in_the_payments_read`).

use aggregation::{
    AggregateProof, EconomicClaims, EconomicKind, EconomicStepKind, EconomicTransition, EconomicWork,
    aggregate_economic_work,
};
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::{self, StepInputs};
use vault_step::econ_final_program as efp;
use vault_step::spx::PK_BYTES;
use vault_step::successor_seg_program::{Plan, compressed, hashed};

type D32 = [u8; 32];
type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;
type Proven = (EconomicClaims, AggregateProof);

const REGISTER: &[u8] = include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");
const LONG: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/long_successor.bin");
const CAP: usize = 1_048_576;

fn fields(vector: &'static [u8]) -> Fields {
    econ::vector_fields(vector).expect("a vector of named fields")
}

fn d32(bytes: &[u8]) -> D32 {
    bytes.try_into().expect("32 bytes")
}

struct Step {
    inputs: StepInputs<'static>,
    key: [u8; PK_BYTES],
    release: Option<&'static [u8]>,
}

fn step(f: &Fields, row: &str) -> Step {
    let named = |name: &str| -> Option<&'static [u8]> { f.get(format!("{row}_{name}").as_str()).copied() };
    let field = |name: &str| named(name).unwrap_or_else(|| panic!("the vector has no {row}_{name}"));
    assert_eq!(field("verdict"), b"accepted", "{row}: Core's verdict");
    Step {
        inputs: StepInputs {
            network: f["network"],
            storage_set_id: d32(f["storage_set_id"]),
            genesis: d32(field("genesis")),
            device: d32(field("device")),
            position_prev: u64::from_be_bytes(field("position_prev").try_into().expect("a position")),
            root_prev: d32(field("root_prev")),
            claim: field("claim"),
            manifest: field("manifest"),
            witness: field("witness"),
            successor: field("successor"),
            authority: field("authority"),
        },
        key: field("ak").try_into().expect("a key"),
        release: named("release"),
    }
}

fn entry_of(c: &aggregation::EconomicStatement) -> vault_step::history::Entry {
    vault_step::history::Entry { network: c.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim, root: c.root }
}

/// A faucet claim at position 1's one proof's input, RC_1 the child at 0.
fn faucet_of<'a>(first: &StepInputs<'a>, faucet: econ::FaucetStep<'a>) -> EconomicTransition<'a> {
    EconomicTransition {
        owed: efp::Owed::of_faucet(&faucet),
        step: EconomicStepKind::Faucet(faucet),
        position_prev: 0,
        root_prev: first.root_prev,
        claim: first.claim,
        history: vault_step::history::Fixed::default().siblings(1),
        successor: first.successor,
        source: Some(0),
    }
}

fn rc1(release: &[u8]) -> Proven {
    aggregation::reserve::extend::<StableProver>(None, release, &vault_step::history::Fixed::default().siblings(1))
        .unwrap_or_else(|e| panic!("RC_1: {e:?}"))
        .0
}

/// Core's register of `economic_debit_step.bin` at position 1: K_1 in its one proof over RC_1, its history after
/// position 1, and the root position 1 leaves.
fn register_at_1() -> (Proven, vault_step::history::Fixed, D32) {
    StableProver::init();
    let f = fields(REGISTER);
    let (first, release) = econ::vector_first(&f).expect("position 1");
    let faucet = econ::faucet_step(&first, release).unwrap_or_else(|e| panic!("the step reference: {}", e.0));
    let root = faucet.witness.root;
    let (claims, proof, stats) = aggregate_economic_work::<StableProver>(&[rc1(release)], 1, EconomicWork::Transition(&faucet_of(&first, faucet)))
        .unwrap_or_else(|e| panic!("the faucet claim: {e}"));
    assert!(proof.verify_economic(&claims), "K_1 verifies");
    eprintln!("LONG the register's faucet claim: committed={}", stats.total_committed);
    let s1 = claims.economic.expect("K_1");
    assert_eq!((s1.kind, s1.position, s1.owed), (EconomicKind::Carry, 1, [0; 32]), "K_1");
    let mut history = vault_step::history::Fixed::default();
    history.append(&entry_of(&s1));
    ((claims, proof), history, root)
}

/// The debit at the store's cap: Core accepts the step at position 2 whose evidence's own signature field fills it to
/// 1,048,576 bytes. Its one proof over K_1 proves and verifies, a carry at 2 owing nothing.
#[test]
fn core_accepts_and_the_guest_proves_a_debit_at_the_store_cap() {
    let (k1, history, root_1) = register_at_1();
    let f = fields(LONG);
    let s = step(&f, "debit");
    let i = &s.inputs;
    assert_eq!((i.position_prev, i.root_prev), (1, root_1), "a step at 2 of the register");
    assert_eq!(i.successor.len(), CAP, "evidence at the store's cap");
    let debit = econ::debit_step(i).unwrap_or_else(|e| panic!("the step reference: {}", e.0));
    assert_eq!(debit.owed[3].key, s.key);
    let payment = EconomicTransition {
        owed: efp::Owed::of(&debit),
        step: EconomicStepKind::Debit(debit),
        position_prev: 1,
        root_prev: i.root_prev,
        claim: i.claim,
        history: history.siblings(2),
        successor: i.successor,
        source: None,
    };
    let plan = Plan::transition(i.successor);
    let (h, c) = (hashed(i.successor, &plan)[0], compressed(i.successor, &plan)[0]);
    let t = std::time::Instant::now();
    let (claims, proof, stats) =
        aggregate_economic_work::<StableProver>(std::slice::from_ref(&k1), 1, EconomicWork::Transition(&payment))
            .unwrap_or_else(|e| panic!("the debit at the cap: {e}"));
    let ms = t.elapsed().as_millis();
    assert!(proof.verify_economic(&claims), "the debit's carry verifies");
    let k2 = claims.economic.expect("K_2");
    assert_eq!((k2.kind, k2.position, k2.owed), (EconomicKind::Carry, 2, [0; 32]), "K_2");
    eprintln!(
        "LONG debit at the cap: {h} bytes hashed, {c} compressed; cycles={} rows={:?} committed={} memory_used={} prove_ms={ms}",
        stats.cycles, stats.table_heights, stats.total_committed, stats.memory_used
    );
}

/// The faucet claim at the store's cap: Core accepts the claim at position 1 whose entropy fills its evidence to
/// 1,048,576 bytes. Its one proof over RC_1 proves and verifies, K_1 owing nothing.
#[test]
fn core_accepts_and_the_guest_proves_a_faucet_claim_at_the_store_cap() {
    StableProver::init();
    let f = fields(LONG);
    let s = step(&f, "faucet");
    let release = s.release.expect("the claim's release");
    assert_eq!(s.inputs.successor.len(), CAP, "evidence at the store's cap");
    let faucet = econ::faucet_step(&s.inputs, release).unwrap_or_else(|e| panic!("the step reference: {}", e.0));
    assert_eq!(faucet.owed[3].key, s.key);
    let plan = Plan::transition(s.inputs.successor);
    let (h, c) = (hashed(s.inputs.successor, &plan)[0], compressed(s.inputs.successor, &plan)[0]);
    let t = std::time::Instant::now();
    let (claims, proof, stats) =
        aggregate_economic_work::<StableProver>(&[rc1(release)], 1, EconomicWork::Transition(&faucet_of(&s.inputs, faucet)))
            .unwrap_or_else(|e| panic!("the faucet claim at the cap: {e}"));
    let ms = t.elapsed().as_millis();
    assert!(proof.verify_economic(&claims), "K_1 verifies");
    let k1 = claims.economic.expect("K_1");
    assert_eq!((k1.kind, k1.position, k1.owed), (EconomicKind::Carry, 1, [0; 32]), "K_1");
    eprintln!(
        "LONG faucet claim at the cap: {h} bytes hashed, {c} compressed; cycles={} rows={:?} committed={} memory_used={} prove_ms={ms}",
        stats.cycles, stats.table_heights, stats.total_committed, stats.memory_used
    );
}

/// The credit's own evidence at the store's cap: Core's verifier accepts the payee's own transfer to itself whose
/// signature field fills the evidence to 1,048,576 bytes. It is one segment, of a few thousand compressed bytes; the
/// read itself runs in `vault_step`'s `succ_seg_segments` (`evidence_at_the_store_cap_in_the_payments_read`).
#[test]
fn core_accepts_and_the_guest_proves_a_credits_own_evidence_at_the_store_cap() {
    let f = fields(LONG);
    assert_eq!(f["credit_verdict"], b"accepted", "Core's verdict");
    let evidence = f["credit_successor"];
    assert_eq!(evidence.len(), CAP, "evidence at the store's cap");
    let _key: [u8; PK_BYTES] = f["credit_ak"].try_into().expect("a key");
    let _ = (d32(f["credit_genesis"]), d32(f["credit_device"]));
    let plan = Plan::transition(evidence);
    let (h, c) = (hashed(evidence, &plan)[0], compressed(evidence, &plan)[0]);
    assert_eq!(plan.segments.len(), 1, "one segment");
    assert!(c < 10_000, "the credit's own evidence at the cap compresses {c} bytes");
    eprintln!("LONG the credit's own evidence at the cap: {h} bytes hashed, {c} compressed, one segment");
}
