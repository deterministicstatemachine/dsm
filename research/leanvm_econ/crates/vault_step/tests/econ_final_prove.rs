//! The merge program proves a carry from Core's step and the claim registered for it, and nothing else: it takes no
//! storage evidence (which claim DSM accepted is the receiving endpoint's reading of the head's cell).
mod common;

use common::refused;
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::econ::{Claim, debit_step, vector_steps};
use vault_step::econ_final_program::{
    Owed, Slot, authority_fact, carry, hints, owed_facts, program, slot, statement, witness as witness_of,
};
use vault_step::econ_program::debit_statement;
use vault_step::history::{Entry, Fixed};
use vault_step::reference::{D32, h};
use vault_step::program::Witness;

const STEPS: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");
/// The claim Core registered for its transfer at `q` (2 or 3), as bytes and decoded.
fn claim_at(q: &str) -> (Vec<u8>, Claim) {
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let steps = vector_steps(&fields).expect("the vector's two steps");
    let i = steps.iter().position(|s| format!("q{}", s.position_prev + 1) == q).expect("a step at q");
    let bytes = steps[i].claim.to_vec();
    let (claim, _) = vault_step::econ::claim(&bytes).expect("a single-root claim");
    (bytes, claim)
}

fn with(witness: &Witness, stream: &str, entry: usize, change: impl Fn(&mut Vec<F128>)) -> Witness {
    let mut w = witness.clone();
    let s = w.iter_mut().find(|(name, _)| name == stream).expect("the stream");
    change(&mut s.1[entry]);
    w
}

/// The register's history before the step at `q` (2 or 3): positions 1 .. q - 1 of Core's register, with stand-in
/// claims and roots (the merge writes position q's leaf and reads none of the others).
fn history_at(q: &str) -> Fixed {
    let (_, fin) = claim_at(q);
    let mut t = Fixed::default();
    for p in 1..fin.position {
        let d = |what: &str| h(b"test/history", &[what.as_bytes(), &p.to_le_bytes()]);
        t.append(&Entry {
            network: fin.storage_set_id,
            genesis: fin.genesis,
            device: fin.device,
            position: p,
            claim: d("claim"),
            root: d("root"),
        });
    }
    t
}

/// The siblings of position q's leaf in that history: the merge's history witness.
fn sib(q: &str) -> Vec<D32> {
    let (_, fin) = claim_at(q);
    history_at(q).siblings(fin.position)
}

/// The step slot a node states for Core's transfer at `q` (2 or 3): the step program's fields. The claim before is
/// the claim's own field 10 (Core's parent claim reference), which the merge checks against it; the parent carry's
/// other three (proof before, authority fact, parent) are stand-in digests: the merge copies them and checks none.
/// Its history root is [`history_at`]'s.
fn step_at(q: &str) -> (Slot, Owed) {
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let steps = vector_steps(&fields).expect("the vector's two steps");
    let i = steps.iter().position(|s| format!("q{}", s.position_prev + 1) == q).expect("a step at q");
    let step = debit_step(&steps[i]).expect("Core's step");
    let (prev, root_prev) = (steps[i].position_prev, steps[i].root_prev);
    let parent = |what: &str| h(b"test/parent-carry", &[what.as_bytes(), q.as_bytes()]);
    let digests: [D32; 18] = [
        step.claim.storage_set_id,
        step.claim.genesis,
        step.claim.device,
        root_prev,
        step.witness.root,
        claim_at(q).1.parent_claim_ref,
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
        history_at(q).root(),
        parent("keys"),
    ];
    (slot(2, prev + 1, &digests), Owed::of(&step))
}

/// A stand-in for the statement digest the node rebuilt for the step child.
fn step_digest(q: &str) -> D32 {
    h(b"test/step-digest", &[q.as_bytes()])
}

fn merged(q: &str) -> (Vec<u8>, Slot, Owed, Witness, [F128; 2]) {
    let (claim, _) = claim_at(q);
    let (step, owed) = step_at(q);
    let (w, public) = hints(&claim, &step, &step_digest(q), &owed, &sib(q));
    (claim, step, owed, w, public)
}

#[test]
fn the_carry_names_the_step_and_the_claim() {
    let (_, step, owed, _, _) = merged("q2");
    let (_, fin) = claim_at("q2");
    let c = carry(&step, &step_digest("q2"), &owed, &fin, &sib("q2"));
    // The carry owes no signature: the merge verifies S1 in the claim, the authority leaf the delegation and the
    // transition, the successor leaf S2. It owes the authority's fact, then the successor's, the very fact the
    // successor leaf states of Core's evidence for the step's key and substrate signing digest.
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let steps = vector_steps(&fields).expect("two steps");
    let core = debit_step(&steps[0]).expect("Core's step at 2");
    let g: D32 = fields["genesis"].try_into().expect("G");
    let d: D32 = fields["device"].try_into().expect("DevID");
    let owes = owed_facts(&step, &owed, &fin);
    let leaf = vault_step::econ_final_program::successor_fact_of(steps[0].successor, &g, &d, &core.owed[3].key).expect("Core's evidence");
    assert_eq!((owes.len(), owes[1]), (2, leaf));
    assert_eq!(c[0], F128::from(3u128));
    assert_eq!(c[1..20], step[1..20]);
    assert_eq!(c[22..24], step[22..24]);
    assert_eq!(c[24..26], vault_step::program::cells(&authority_fact(&step, &owed, &fin)), "the authority fact");
    assert_eq!(c[26..28], step[26..28]);
    assert_eq!(owed_facts(&step, &owed, &fin)[0], authority_fact(&step, &owed, &fin), "owed: the parent names another");
    assert_eq!(c[20..22], step[32..34], "the step's terms, for a payee to open");
    assert_eq!(c[30..32], vault_step::program::cells(&fin.entry_digest));
    // The history: the history before with position 2's entry (Core's register, the claim, the root after) written.
    let mut after = history_at("q2");
    after.append(&vault_step::econ_final_program::history_entry(&step, &fin));
    assert_eq!(c[34..36], vault_step::program::cells(&after.root()), "the history root after");
}

/// The merge writes position q's leaf into the step's history root only by the siblings of that root, only where it
/// was empty, and only with what the claim names; without a witness it fails.
#[test]
fn the_history_is_written_once_and_only_from_the_steps_root() {
    let p = program();
    let (claim, fin) = claim_at("q3");
    let (step, owed) = step_at("q3");
    let digest = step_digest("q3");
    let honest = sib("q3");
    let (witness, public) = hints(&claim, &step, &digest, &owed, &honest);
    // A changed sibling, stating the carry those siblings make.
    let mut other = honest.clone();
    other[0][3] ^= 1;
    refused(&p, "a changed history sibling", &witness_of(&claim, &step, &digest, &owed, &other), statement(&carry(&step, &digest, &owed, &fin, &other)));
    // A step naming another history root: the leaf is not empty under it.
    let mut moved = step;
    moved[34] = moved[34] + F128::new(1, 0);
    let w = with(&witness, "ef_step", 0, |e| e[34] = moved[34]);
    refused(&p, "a step naming another history root", &w, statement(&carry(&moved, &digest, &owed, &fin, &honest)));
    // Position 3's leaf already written: the history to 3 offered as the history before.
    let mut written = history_at("q3");
    written.append(&vault_step::econ_final_program::history_entry(&step, &fin));
    let mut again = step;
    again[34..36].copy_from_slice(&vault_step::program::cells(&written.root()));
    let s3 = written.siblings(3);
    let w = with(&witness_of(&claim, &again, &digest, &owed, &s3), "ef_step", 0, |e| e[34..36].copy_from_slice(&again[34..36]));
    refused(&p, "a leaf already written", &w, statement(&carry(&again, &digest, &owed, &fin, &s3)));
    // The carry stating another history root than the one the merge makes.
    let mut stated = carry(&step, &digest, &owed, &fin, &honest);
    stated[35] = stated[35] + F128::new(1, 0);
    refused(&p, "a carry stating another history root", &witness, statement(&stated));
    // The carry stating other terms than the step's owed statement the merge opened.
    let mut stated = carry(&step, &digest, &owed, &fin, &honest);
    stated[20] = stated[20] + F128::new(1, 0);
    refused(&p, "a carry stating other terms", &witness, statement(&stated));
    // No witness: the history stream empty.
    let w: Witness = witness.iter().filter(|(n, _)| n != "hx_sib").cloned().collect();
    assert!(prove(&p, &w, public, 1).is_err(), "a merge without its history witness proved");
}

#[test]
fn the_merge_proves_a_carry_from_cores_claim() {
    let p = program();
    for q in ["q2", "q3"] {
        let (_, _, _, witness, public) = merged(q);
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
fn the_merge_refuses_a_claim_that_does_not_name_the_step() {
    let p = program();
    let (_, step, owed, witness, public) = merged("q2");
    let (_, fin) = claim_at("q2");
    let digest = step_digest("q2");
    // Core's claim at 3 offered for the step at 2.
    let (other_claim, other) = claim_at("q3");
    refused(
        &p,
        "the claim of another position",
        &witness_of(&other_claim, &step, &digest, &owed, &sib("q2")),
        statement(&carry(&step, &digest, &owed, &other, &sib("q2"))),
    );
    // A step offered as what the claim names: another root after, manifest, position, register, device, genesis, or
    // claim before (the claim's field 10, Core's parent claim reference, either cell).
    for (what, at) in [
        ("root", 10),
        ("manifest", 22),
        ("position", 1),
        ("network", 2),
        ("device", 6),
        ("genesis", 4),
        ("claim before", 12),
        ("claim before", 13),
    ] {
        let mut other = step;
        other[at] = other[at] + F128::new(1, 0);
        let w = with(&witness, "ef_step", 0, |e| e[at] = other[at]);
        refused(&p, &format!("a step naming another {what} than the claim"), &w, statement(&carry(&other, &digest, &owed, &fin, &sib("q2"))));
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
    // A changed signature cell: the claim's own check refuses it. (That the id reads the checked cells, and no
    // others, is the_merge_verifies_the_claims_own_signature's and zz_review_facts_hash's.)
    let w = with(&witness, "sx_wots", 0, |e| e[0] = e[0] + F128::new(1, 0));
    refused(&p, "a changed signature cell", &w, public);
    // A claim field byte.
    let w = with(&witness, "ef_bytes", 3, |e| e[0] = e[0] + F128::new(1, 0));
    refused(&p, "a changed claim field", &w, public);
}

/// S1 is verified in the claim's own bytes, the ones its id hashes. A claim whose signature bytes are changed (its id
/// that of the changed bytes, as the carry states it), proven with the check's streams of Core's valid signature, is
/// refused: the signature the check verified is not the one the claim carries.
#[test]
fn the_merge_verifies_the_claims_own_signature() {
    let p = program();
    let (claim, step, owed, witness, _) = merged("q2");
    let digest = step_digest("q2");
    for at in [0, 20_000, vault_step::spx::SIG_BYTES - 1] {
        let mut other = claim.clone();
        other[vault_step::econ_final_program::CLAIM_SIG_AT + at] ^= 1;
        let (fin, _) = vault_step::econ::claim(&other).expect("Core decodes it (the signature is checked, not decoded)");
        let mut w = witness_of(&other, &step, &digest, &owed, &sib("q2"));
        for (name, entries) in w.iter_mut() {
            if name.starts_with("sx_") {
                let honest = witness.iter().find(|(n, _)| n == name).expect("the honest stream");
                entries.clone_from(&honest.1);
            }
        }
        refused(&p, "another signature's check for the claim's bytes", &w, statement(&carry(&step, &digest, &owed, &fin, &sib("q2"))));
    }
}

/// The authority is proven once per authority fact. A step whose parent carry names this step's authority fact
/// (Core's two steps share one authority evidence) owes only its successor evidence's fact, and
/// the merge proves it; the carry names the same fact for the next step. Told to inherit from a parent that names
/// another authority, the merge is refused.
#[test]
fn the_authority_is_proven_once_and_inherited_while_it_stays() {
    let p = program();
    let (r, fin) = claim_at("q3");
    let (mut step, owed) = step_at("q3");
    let fact = authority_fact(&step, &owed, &fin);
    step[20..22].copy_from_slice(&vault_step::program::cells(&fact));
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let steps = vector_steps(&fields).expect("two steps");
    let core = debit_step(&steps[1]).expect("Core's step at 3");
    let g: D32 = fields["genesis"].try_into().expect("G");
    let d: D32 = fields["device"].try_into().expect("DevID");
    let leaf = vault_step::econ_final_program::successor_fact_of(steps[1].successor, &g, &d, &core.owed[3].key).expect("Core's evidence");
    let owes = owed_facts(&step, &owed, &fin);
    assert_eq!(owes, [leaf], "the successor's fact alone");
    let c = carry(&step, &step_digest("q3"), &owed, &fin, &sib("q3"));
    assert_eq!(c[24..26], vault_step::program::cells(&fact), "the carry names the fact for the next step");
    let (witness, public) = hints(&r, &step, &step_digest("q3"), &owed, &sib("q3"));
    let (proof, stats) = match prove(&p, &witness, public, 1) {
        Ok(x) => x,
        Err(e) => panic!("proving failed: {e:?}"),
    };
    verify(&p, &public, &proof).expect("verifies");
    eprintln!("ECON-MERGE inherited cycles={}", stats.cycles);
    // Another parent authority, the merge told to inherit, stating the carry that owes three facts.
    let (other, _) = step_at("q3");
    let w = with(&witness_of(&r, &other, &step_digest("q3"), &owed, &sib("q3")), "ef_inherit", 0, |e| e[0] = F128::from(1u128));
    let mut stated = carry(&step, &step_digest("q3"), &owed, &fin, &sib("q3"));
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
    let (_, fin) = claim_at("q2");
    let (step, owed) = step_at("q2");
    assert_eq!(fact, authority_fact(&step, &owed, &fin));
}


/// The fact the facts node states of Core's successor evidence is the one the merge owes for Core's step.
#[test]
fn the_successor_leaf_states_the_fact_the_merge_owes() {
    use vault_step::econ_final_program::{successor_fact_of, successor_fact_unchecked};
    use vault_step::successor_seg_program::{Plan, Signer};
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let evidence = fields["successor"];
    let g: D32 = fields["genesis"].try_into().expect("G");
    let d: D32 = fields["device"].try_into().expect("DevID");
    let core = debit_step(&vector_steps(&fields).expect("two steps")[0]).expect("Core's step at 2");
    let s2 = &core.owed[3];
    let fact = successor_fact_of(evidence, &g, &d, &s2.key).expect("Core accepts its evidence");
    assert_eq!(fact, successor_fact_unchecked(evidence, &s2.key, &s2.message));
    // The facts node reads the evidence as Core does (it has no template of it any more): the stream reference
    // states this fact of it, and it is what the node's one segment over the whole evidence states.
    assert_eq!(Some(fact), vault_step::successor_stream::successor_fact(evidence, &g, &d, &s2.key));
    let plan = Plan::new(evidence, &[]);
    assert_eq!(plan.segments.len(), 1);
    let signer = Signer { key: &s2.key, signed: &s2.message, credit: false };
    assert_eq!(fact, plan.digests(evidence, 0, &signer).1);
    let (_, fin) = claim_at("q2");
    let (step, owed) = step_at("q2");
    // After the authority's fact, the transfer's.
    assert_eq!(Some(&fact), owed_facts(&step, &owed, &fin).get(1));
}
