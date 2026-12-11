//! The finality program proves Core's Final reading of the vector's root cells, and nothing else.
mod common;

use common::refused;
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use std::collections::BTreeMap;
use vault_step::econ::vector_fields;
use vault_step::econ_final::{Reading, vector_reading};
use vault_step::econ::{debit_step, vector_steps};
use vault_step::econ_final_program::{
    Owed, Slot, authority_fact, carry, hints, owed_facts, program, slot, statement, witness as witness_of,
};
use vault_step::econ_program::debit_statement;
use vault_step::reference::{D32, h};
use vault_step::program::Witness;

const STEPS: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");
const VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_root_cell_final.bin");

fn at(q: &str, pair: [usize; 2]) -> Reading {
    let fields: BTreeMap<&str, &[u8]> = vector_fields(VECTOR).expect("the vector's fields");
    vector_reading(&fields, q, pair).expect("the vector's reading")
}

fn with(witness: &Witness, stream: &str, entry: usize, change: impl Fn(&mut Vec<F128>)) -> Witness {
    let mut w = witness.clone();
    let s = w.iter_mut().find(|(name, _)| name == stream).expect("the stream");
    change(&mut s.1[entry]);
    w
}

/// The step slot a node states for Core's transfer at `q` (2 or 3): the step program's fields. The parent carry's
/// four (claim and proof before, anchors, parent) are stand-in digests: the merge copies them and checks none.
fn step_at(q: &str) -> (Slot, Owed) {
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let steps = vector_steps(&fields).expect("the vector's two steps");
    let i = steps.iter().position(|s| format!("q{}", s.position_prev + 1) == q).expect("a step at q");
    let step = debit_step(&steps[i]).expect("Core's step");
    let (prev, root_prev) = (steps[i].position_prev, steps[i].root_prev);
    let parent = |what: &str| h(b"test/parent-carry", &[what.as_bytes(), q.as_bytes()]);
    let digests: [D32; 16] = [
        step.claim.storage_set_id,
        step.claim.genesis,
        step.claim.device,
        root_prev,
        step.witness.root,
        parent("claim"),
        parent("proof"),
        step.successor.operation_digest,
        step.manifest.witness_addr,
        parent("anchors"),
        step.manifest.addr,
        step.manifest.authority_position,
        parent("digest"),
        [0; 32],
        [0; 32],
        debit_statement(&step, prev, &root_prev),
    ];
    (slot(2, prev + 1, &digests), Owed::of(&step))
}

/// A stand-in for the statement digest the node rebuilt for the step child.
fn step_digest(q: &str) -> D32 {
    h(b"test/step-digest", &[q.as_bytes()])
}

fn merged(q: &str, pair: [usize; 2]) -> (Reading, Slot, Owed, Witness, [F128; 2]) {
    let r = at(q, pair);
    let (step, owed) = step_at(q);
    let (w, public) = hints(&r, &step, &step_digest(q), &owed);
    (r, step, owed, w, public)
}

#[test]
fn the_carry_names_the_step_the_claim_and_its_finality() {
    let (r, step, owed, _, _) = merged("q2", [1, 2]);
    let fin = vault_step::econ_final::reading(&r).expect("Final");
    let c = carry(&step, &step_digest("q2"), &owed, &fin);
    // The signatures the carry owes are Core's four for the step, the facts a facts node proves of them.
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let core = debit_step(&vector_steps(&fields).expect("two steps")[0]).expect("Core's step at 2");
    let spx = |i: usize| vault_step::facts::spx(&core.owed[i].key, &core.owed[i].message);
    assert_eq!(owed_facts(&step, &owed, &fin)[1..5], [spx(1), spx(2), spx(3), spx(0)]);
    assert_eq!(c[0], F128::from(3u128));
    assert_eq!(c[1..20], step[1..20]);
    assert_eq!(c[22..24], step[22..24]);
    assert_eq!(c[24..26], vault_step::program::cells(&authority_fact(&step, &owed, &fin)), "the authority fact");
    assert_eq!(c[26..28], step[26..28]);
    assert_eq!(owed_facts(&step, &owed, &fin)[0], authority_fact(&step, &owed, &fin), "owed: the parent names another");
    assert_eq!(c[30..32], vault_step::program::cells(&fin.claim.entry_digest));
}

#[test]
fn the_merge_proves_a_carry_from_cores_final_reading() {
    let p = program();
    for (q, pair) in [("q2", [1, 2]), ("q3", [2, 4])] {
        let (_, _, _, witness, public) = merged(q, pair);
        let t = std::time::Instant::now();
        let (proof, stats) = match prove(&p, &witness, public, 1) {
            Ok(x) => x,
            Err(e) => panic!("proving failed: {e:?}"),
        };
        let prove_ms = t.elapsed().as_secs_f64() * 1e3;
        let t = std::time::Instant::now();
        verify(&p, &public, &proof).expect("verifies");
        eprintln!(
            "ECON-MERGE {q} cycles={} prove_ms={prove_ms:.0} verify_ms={:.1} rows={:?} code={} memory={}",
            stats.cycles,
            t.elapsed().as_secs_f64() * 1e3,
            stats.table_heights,
            p.prog.len(),
            stats.memory_used,
        );
    }
}

#[test]
fn the_merge_refuses_what_core_does_not_read_final_or_the_step_does_not_name() {
    let p = program();
    let (r, step, owed, witness, public) = merged("q2", [1, 2]);
    let fin = vault_step::econ_final::reading(&r).expect("Final");
    let digest = step_digest("q2");
    // The controlled fork: Core's Final evidence for position 2's claim, merged with a step from another parent
    // root (every other field the same), with every hint an honest prover gives. That root's route puts other
    // members at the seats, so the run cannot state the ByteCommits Core read: no carry naming them.
    let mut fork = step;
    let other = at("q3", [1, 2]).parent_root;
    fork[8..10].copy_from_slice(&vault_step::program::cells(&other));
    let mut forked_reading = r.clone();
    forked_reading.parent_root = other;
    refused(
        &p,
        "a step from another parent root",
        &witness_of(&forked_reading, &fork, &digest, &owed),
        statement(&carry(&fork, &digest, &owed, &fin)),
    );
    // A step offered as what the claim names: another root after, manifest, position, register, device, genesis.
    for (what, at) in [("root", 10), ("manifest", 22), ("position", 1), ("network", 2), ("device", 6), ("genesis", 4)] {
        let mut other = step;
        other[at] = other[at] + F128::new(1, 0);
        let w = with(&witness, "ef_step", 0, |e| e[at] = other[at]);
        refused(&p, &format!("a step naming another {what} than the claim"), &w, statement(&carry(&other, &digest, &owed, &fin)));
    }
    // The step's owed statement opened with another C.
    let w = with(&witness, "ef_owed", 0, |e| e[0] = e[0] + F128::new(1, 0));
    refused(&p, "an owed statement opened with another C", &w, public);
    // Another root key than the authority evidence's, stating the carry the real key makes.
    let w = with(&witness, "ef_authority", 0, |e| e[0] = e[0] + F128::new(1, 0));
    refused(&p, "another root key", &w, public);
    // A carry offered as the step.
    let w = with(&witness, "ef_step", 0, |e| e[0] = F128::from(3u128));
    refused(&p, "a carry offered as the step", &w, public);
    // A claim byte the hashes read as a whole cell.
    let w = with(&witness, "ef_words", 0, |e| e[1000] = e[1000] + F128::new(1, 0));
    refused(&p, "a changed signature word", &w, public);
    // A claim field byte.
    let w = with(&witness, "ef_bytes", 3, |e| e[0] = e[0] + F128::new(1, 0));
    refused(&p, "a changed claim field", &w, public);
    // One seat twice.
    let w = with(&witness, "ef_gap", 1, |e| e[0] = vault_step::program::gp(0));
    let w = with(&w, "ef_positions", 0, |e| e[1] = e[0]);
    refused(&p, "one seat counted twice", &w, public);
    // A later seat's ByteCommit sibling.
    let w = with(&witness, "fo_sibling", 256 + 7, |e| e[1] = e[1] + F128::new(1, 0));
    refused(&p, "a later seat's opening that does not fold to its ByteCommit", &w, public);
    // A draw remainder.
    let w = with(&witness, "ef_draw", 0, |e| e[0] = e[0] * vault_step::program::gp(1));
    refused(&p, "a draw that is not the word's remainder", &w, public);
}

/// The authority is proven once per authority fact. A step whose parent carry names this step's authority fact
/// (Core's two steps share one authority evidence) owes only its own two signatures and its successor evidence, and
/// the merge proves it; the carry names the same fact for the next step. Told to inherit from a parent that names
/// another authority, the merge is refused.
#[test]
fn the_authority_is_proven_once_and_inherited_while_it_stays() {
    let p = program();
    let r = at("q3", [2, 4]);
    let fin = vault_step::econ_final::reading(&r).expect("Final");
    let (mut step, owed) = step_at("q3");
    let fact = authority_fact(&step, &owed, &fin);
    step[20..22].copy_from_slice(&vault_step::program::cells(&fact));
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let core = debit_step(&vector_steps(&fields).expect("two steps")[1]).expect("Core's step at 3");
    let spx = |i: usize| vault_step::facts::spx(&core.owed[i].key, &core.owed[i].message);
    let owes = owed_facts(&step, &owed, &fin);
    assert_eq!(owes.len(), 3);
    assert_eq!(owes[..2], [spx(3), spx(0)]);
    let c = carry(&step, &step_digest("q3"), &owed, &fin);
    assert_eq!(c[24..26], vault_step::program::cells(&fact), "the carry names the fact for the next step");
    let (witness, public) = hints(&r, &step, &step_digest("q3"), &owed);
    let (proof, stats) = match prove(&p, &witness, public, 1) {
        Ok(x) => x,
        Err(e) => panic!("proving failed: {e:?}"),
    };
    verify(&p, &public, &proof).expect("verifies");
    eprintln!("ECON-MERGE inherited cycles={}", stats.cycles);
    // Another parent authority, the merge told to inherit, stating the carry that owes three facts.
    let (other, _) = step_at("q3");
    let w = with(&witness_of(&r, &other, &step_digest("q3"), &owed), "ef_inherit", 0, |e| e[0] = F128::from(1u128));
    let mut stated = carry(&step, &step_digest("q3"), &owed, &fin);
    stated[20..22].copy_from_slice(&other[20..22]);
    refused(&p, "inheriting another parent's authority", &w, statement(&stated));
}

/// Core's authority evidence fits the template the facts node checks it against, byte for byte where the template
/// fixes it, and the fact the facts node states of it is the one the merge owes for Core's step.
#[test]
fn the_authority_leaf_states_the_fact_the_merge_owes() {
    use vault_step::econ_final_program::{authority_fact_of, authority_fact_unchecked, authority_template};
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let evidence = fields["authority"];
    let template = authority_template();
    let message = [vault_step::econ::TAG_AUTHORITY_EVIDENCE, &[0], evidence].concat();
    for (i, t) in template.iter().enumerate() {
        if let Some(b) = t {
            assert_eq!(message.get(i).copied().unwrap_or(0), *b, "message byte {i}");
        }
    }
    let fact = authority_fact_of(evidence).expect("Core accepts its evidence");
    assert_eq!(fact, authority_fact_unchecked(evidence));
    let r = at("q2", [1, 2]);
    let fin = vault_step::econ_final::reading(&r).expect("Final");
    let (step, owed) = step_at("q2");
    assert_eq!(fact, authority_fact(&step, &owed, &fin));
}


/// The fact the facts node states of Core's successor evidence is the one the merge owes for Core's step.
#[test]
fn the_successor_leaf_states_the_fact_the_merge_owes() {
    use vault_step::econ_final_program::{successor_fact_of, successor_fact_unchecked, successor_templates};
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let evidence = fields["successor"];
    let g: D32 = fields["genesis"].try_into().expect("G");
    let d: D32 = fields["device"].try_into().expect("DevID");
    let fact = successor_fact_of(evidence, &g, &d).expect("Core accepts its evidence");
    assert_eq!(fact, successor_fact_unchecked(evidence));
    let [_, _, addr] = successor_templates();
    let message = [vault_step::econ::TAG_SUCCESSOR_EVIDENCE, &[0], evidence].concat();
    for (i, t) in addr.iter().enumerate() {
        if let Some(b) = t {
            assert_eq!(message.get(i).copied().unwrap_or(0), *b, "message byte {i}");
        }
    }
    let r = at("q2", [1, 2]);
    let fin = vault_step::econ_final::reading(&r).expect("Final");
    let (step, owed) = step_at("q2");
    assert_eq!(Some(&fact), owed_facts(&step, &owed, &fin).last());
}
