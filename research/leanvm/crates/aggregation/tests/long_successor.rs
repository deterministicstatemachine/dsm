//! Research build: successor evidence at the store's cap (1,048,576 bytes, `storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`,
//! the one bound Core puts on it), built by Core's producers and accepted by Core
//! (`research/reserve_vectors/tests/long_successor_vectors.rs`), proven through the SDK's call
//! (`aggregation::successor::prove`): the read cut where the planner says, each proof under 2^24 committed words, the
//! device's signature verified in the proof holding its bytes.
//!
//! - The debit: Core's register of `economic_debit_step.bin` (its carry K_1 proven here as `core_shapes` proves it)
//!   paying at position 2 with evidence whose own signature field fills it to the cap: the step, the merge, the
//!   evidence's fact in segments, the discharge to K_2 owing nothing at the root Core's witness names.
//! - The faucet claim: the same register's faucet claim at position 1 with entropy filling its evidence to the cap:
//!   the step, the merge, the authority leaf, the evidence's fact in segments, F_res from RC_1, the discharge to K_1.
//! - The credit's own evidence (`csucc`): the payee's own transfer to itself at the cap, Core's verifier accepting it:
//!   the credit successor fact in segments, the fact the stream reference states of it.
//!
//! Each proof's committed words are printed with, for the proof holding the device's signature, the words at Core's
//! signature bound (16,830 chain steps, every digit 0): the rows the signature's real chain steps leave short added
//! to BLAKE3, and its digits equal to 15 added back to JUMP and taken back from MUL (the formula of
//! `measure_payments`, which agrees with every padded run measured), through the prover's own layout.

use aggregation::successor::{self as succ, Of};
use aggregation::{
    AggregateError, AggregateProof, EconomicClaims, EconomicDischarge, EconomicFacts, EconomicKind, EconomicMerge,
    EconomicStep, EconomicStepKind, EconomicWork, OutputClaims, aggregate_economic, aggregate_economic_work,
};
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::{self, StepInputs};
use vault_step::econ_final_program as efp;
use vault_step::spx::PK_BYTES;
use vault_step::successor_stream as stream;

type D32 = [u8; 32];
type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;
type Proven = (EconomicClaims, AggregateProof);

const REGISTER: &[u8] = include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");
const LONG: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/long_successor.bin");
const CAP: usize = 1_048_576;
const GATE: usize = 1 << 24;
/// Core's SPX256f bound on a signature's WOTS chain steps: 17 layers of 990.
const STEP_BOUND: u32 = 16_830;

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

fn leaf_of() -> EconomicFacts {
    EconomicFacts {
        kids: vec![],
        authority: None,
        successor: None,
        credit_successor: None,
        faucet_successor: None,
        release: None,
        release_head: None,
        source: None,
        reserve: None,
        successor_run: None,
    }
}

fn work(what: &str, children: &[Proven], w: EconomicWork<'_>) -> Proven {
    let t = std::time::Instant::now();
    let (claims, proof, stats) = aggregate_economic_work::<StableProver>(children, 1, w).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(proof.verify_economic(&claims), "{what}: the proof verifies");
    assert!(stats.total_committed < GATE, "{what}: {} committed words", stats.total_committed);
    eprintln!("NODE {what}: committed={} prove_ms={}", stats.total_committed, t.elapsed().as_millis());
    (claims, proof)
}

fn entry_of(c: &aggregation::EconomicStatement) -> vault_step::history::Entry {
    vault_step::history::Entry { network: c.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim, root: c.root }
}

/// The committed words the prover's layout gives for `rows` and `memory` (`measure_payments::committed_of`).
fn committed_of(memory: usize, rows: [usize; 7]) -> usize {
    let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
    l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
}

/// A signature's WOTS chain steps and its digits equal to 15.
fn steps_and_d15(key: &[u8; PK_BYTES], signed: &D32, signature: &[u8]) -> (u32, u32) {
    let walk = vault_step::spx::walk(key, signed, signature);
    let (mut message, mut steps, mut d15) = (walk.fors_pk, 0, 0);
    for root in &walk.roots {
        let digits = vault_step::spx::wots_digits(&message);
        steps += digits.iter().map(|d| 15 - d).sum::<u32>();
        d15 += digits.iter().filter(|&&d| d == 15).count() as u32;
        message = *root;
    }
    (steps, d15)
}

/// The words of a proof holding one signature at Core's signature bound: every digit 0 (the most JUMP), and every
/// message digit 15 (the most MUL, 1,088 a signature), the larger.
fn at_bound(s: &Stats, steps: u32, d15: u32) -> usize {
    let pad = (STEP_BOUND - steps) as usize;
    let mut r = s.table_heights;
    r[6] += pad;
    r[4] += d15 as usize;
    r[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, r);
    r[1] += 2 * 1088;
    jump.max(committed_of(s.memory_used, r))
}

/// The proofs of one evidence's fact, each printed and held under the gate, the last at the signature bound too.
fn proven_fact(name: &str, evidence: &[u8], key: [u8; PK_BYTES], signed: D32, of: Of) -> succ::Proofs {
    StableProver::init();
    assert_eq!(evidence.len(), CAP, "{name}: at the store's cap");
    let t = std::time::Instant::now();
    let p = succ::prove::<StableProver>(evidence, key, signed, of).unwrap_or_else(|e| panic!("{name}: {e}"));
    let n = p.count();
    assert!(n > 1, "{name}: past one proof's budget");
    let summary = stream::read(evidence).expect("Core's evidence");
    let (steps, d15) = steps_and_d15(&key, &signed, stream::signature(evidence, &summary));
    let mut worst = 0;
    for (k, (s, ms)) in p.stats.iter().enumerate() {
        let last = k + 1 == n;
        let bound = if last { at_bound(s, steps, d15) } else { s.total_committed };
        assert!(s.total_committed < GATE, "{name} proof {k}: {} committed words", s.total_committed);
        assert!(bound < GATE, "{name} proof {k}: {bound} committed words at the signature bound");
        worst = worst.max(bound);
        eprintln!(
            "LONG {name} proof {k} of {n} ({}): committed={} at_bound={bound} margin={} prove_ms={ms} rows={:?} memory={}",
            if last { "facts, last segment, the signature" } else { "segment" },
            s.total_committed,
            GATE - bound,
            s.table_heights,
            s.memory_used
        );
    }
    for (k, seg) in p.segments.iter().enumerate() {
        assert!(seg.1.verify_economic(&seg.0), "{name}: segment {k} verifies");
    }
    assert!(p.facts.1.verify_economic(&p.facts.0), "{name}: the facts node verifies");
    eprintln!(
        "LONG {name}: {n} proofs, cuts {:?}, signature {steps} chain steps ({d15} digits 15), worst at bound {worst}, margin {}, {} ms in all",
        p.cuts,
        GATE - worst,
        t.elapsed().as_millis()
    );
    p
}

/// Core's register of `economic_debit_step.bin` at position 1: its carry K_1 (the step, the merge, the three owed
/// facts, the discharge), its history after position 1, and the root position 1 leaves.
fn register_at_1() -> (Proven, vault_step::history::Fixed, D32) {
    StableProver::init();
    let f = fields(REGISTER);
    let (first, release) = econ::vector_first(&f).expect("position 1");
    faucet_carry("the register's faucet claim", &first, release, None)
}

/// A faucet claim at position 1 proven to its carry owing nothing: the step, the merge, the authority leaf, the
/// successor fact (a leaf, or `long` the proofs of it in segments), F_res from RC_1, the discharge.
fn faucet_carry(name: &str, first: &StepInputs<'_>, release: &[u8], long: Option<succ::Proofs>) -> (Proven, vault_step::history::Fixed, D32) {
    let faucet = econ::faucet_step(first, release).unwrap_or_else(|e| panic!("{name}: the step reference: {}", e.0));
    let step = EconomicStep { step: EconomicStepKind::Faucet(faucet.clone()), position_prev: 0, root_prev: first.root_prev };
    let step1 = aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step))
        .map(|(claims, proof, _)| (claims, proof))
        .unwrap_or_else(|e| panic!("{name}: step 1: {e}"));
    let mut history = vault_step::history::Fixed::default();
    let merge = EconomicMerge { claim: first.claim.to_vec(), owed: efp::Owed::of_faucet(&faucet), history: history.siblings(1) };
    let carry = work(&format!("{name}: merge 1"), &[step1], EconomicWork::Merge(&merge));
    let c1 = carry.0.economic.expect("the carry");
    history.append(&entry_of(&c1));
    let o = &faucet.owed;
    let authority = work(&format!("{name}: the authority leaf"), &[], EconomicWork::Facts(&EconomicFacts { authority: Some(first.authority.to_vec()), ..leaf_of() }));
    let fs = stream::faucet_successor_fact(first.successor, &first.genesis, &first.device, &o[3].key).expect("Core's claim");
    let successor = match long {
        Some(p) => {
            assert_eq!(p.facts.0.economic.expect("a list").network, vault_step::facts::list(&[fs]), "{name}: the fact in segments");
            p.facts
        }
        None => work(
            &format!("{name}: the faucet successor leaf"),
            &[],
            EconomicWork::Facts(&EconomicFacts { faucet_successor: Some((first.successor.to_vec(), o[3].key, o[3].message)), ..leaf_of() }),
        ),
    };
    let rc1 = aggregation::reserve::extend::<StableProver>(None, release, &vault_step::history::Fixed::default().siblings(1))
        .unwrap_or_else(|e| panic!("{name}: RC_1: {e:?}"))
        .carry;
    let fa = efp::authority_fact_of(first.authority).expect("Core's authority");
    let two = work(
        &format!("{name}: facts 1-2"),
        &[authority, successor],
        EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fa]), (1, vec![fs])], ..leaf_of() }),
    );
    let all = work(
        &format!("{name}: facts 1-3"),
        &[two, rc1],
        EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fa, fs])], reserve: Some(1), ..leaf_of() }),
    );
    let k1 = work(&format!("{name}: discharge 1"), &[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }));
    let s1 = k1.0.economic.expect("K_1");
    assert_eq!((s1.kind, s1.position, s1.owed), (EconomicKind::Carry, 1, [0; 32]), "{name}: K_1");
    (k1, history, faucet.witness.root)
}

/// The debit at the store's cap: Core accepts the step at position 2 whose evidence's own signature field fills it to
/// 1,048,576 bytes. The guest proves the step over K_1, the merge, the evidence's fact in the planner's segments, and
/// the discharge to K_2 owing nothing at the root Core's witness names. A whole read of the evidence is refused
/// before proving: one proof holds no more than its budget.
#[test]
fn core_accepts_and_the_guest_proves_a_debit_at_the_store_cap() {
    let (k1, history, root_1) = register_at_1();
    let f = fields(LONG);
    let s = step(&f, "debit");
    let i = &s.inputs;
    assert_eq!((i.position_prev, i.root_prev), (1, root_1), "a step at 2 of the register");
    let debit = econ::debit_step(i).unwrap_or_else(|e| panic!("the step reference: {}", e.0));
    let step2 = EconomicStep { step: EconomicStepKind::Debit(debit.clone()), position_prev: 1, root_prev: i.root_prev };
    let step2 = aggregate_economic::<StableProver>(std::slice::from_ref(&k1), vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step2))
        .map(|(claims, proof, _)| (claims, proof))
        .expect("the step");
    let merge = EconomicMerge { claim: i.claim.to_vec(), owed: efp::Owed::of(&debit), history: history.siblings(2) };
    let carry = work("debit: the merge", &[step2], EconomicWork::Merge(&merge));
    let c2 = carry.0.economic.expect("the carry");
    let (key, signed) = (debit.owed[3].key, debit.owed[3].message);
    assert_eq!(key, s.key);
    let fact = stream::successor_fact(i.successor, &i.genesis, &i.device, &key).expect("Core accepts the evidence");
    assert_eq!(c2.owed, vault_step::facts::list(&[fact]), "the carry owes the evidence's fact alone");
    let whole = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&EconomicFacts { successor: Some((i.successor.to_vec(), key, signed)), ..leaf_of() }));
    assert!(matches!(whole, Err(AggregateError::InvalidInput(_))), "a whole read of 1 MiB is refused before proving");
    let p = proven_fact("debit", i.successor, key, signed, Of::Debit);
    assert_eq!(p.facts.0.economic.expect("a list").network, c2.owed, "the facts proven are the owed list");
    let k2 = work("debit: the discharge", &[carry, p.facts], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }));
    let s2 = k2.0.economic.expect("K_2");
    assert_eq!((s2.kind, s2.position, s2.root, s2.owed), (EconomicKind::Carry, 2, debit.witness.root, [0; 32]), "K_2");
}

/// The faucet claim at the store's cap: Core accepts the claim at position 1 whose entropy fills its evidence to
/// 1,048,576 bytes. The guest proves it to its carry K_1 owing nothing, the evidence's fact in the planner's segments.
#[test]
fn core_accepts_and_the_guest_proves_a_faucet_claim_at_the_store_cap() {
    StableProver::init();
    let f = fields(LONG);
    let s = step(&f, "faucet");
    let release = s.release.expect("the claim's release");
    let faucet = econ::faucet_step(&s.inputs, release).unwrap_or_else(|e| panic!("the step reference: {}", e.0));
    let (key, signed) = (faucet.owed[3].key, faucet.owed[3].message);
    assert_eq!(key, s.key);
    let p = proven_fact("faucet", s.inputs.successor, key, signed, Of::Faucet);
    faucet_carry("faucet", &s.inputs, release, Some(p));
}

/// The credit's own evidence at the store's cap: Core's verifier accepts the payee's own transfer to itself whose
/// signature field fills the evidence to 1,048,576 bytes. The guest proves, in the planner's segments, the credit
/// successor fact the stream reference states of it: what a credit's carry owes of its payee's own evidence.
#[test]
fn core_accepts_and_the_guest_proves_a_credits_own_evidence_at_the_store_cap() {
    let f = fields(LONG);
    assert_eq!(f["credit_verdict"], b"accepted", "Core's verdict");
    let (genesis, device) = (d32(f["credit_genesis"]), d32(f["credit_device"]));
    let key: [u8; PK_BYTES] = f["credit_ak"].try_into().expect("a key");
    let evidence = f["credit_successor"];
    let summary = stream::read(evidence).expect("Core's evidence");
    let signed = stream::signed(&summary, &genesis, &device);
    let fact = stream::credit_successor_fact(evidence, &genesis, &device, &key).expect("the reference's fact");
    let p = proven_fact("credit", evidence, key, signed, Of::Credit);
    assert_eq!(p.facts.0.economic.expect("a list").network, vault_step::facts::list(&[fact]), "the credit successor fact");
}
