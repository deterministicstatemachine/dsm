//! The merge program proves a carry from Core's step and the claim registered for it, and nothing else: it takes no
//! storage evidence (which claim DSM accepted is the receiving endpoint's reading of the head's cell).
//!
//! Its steps are Core's credits of `economic_credit_repeated.bin`: A's at 3 and at 5 (`common::credits`). A debit or a
//! burn is no step: it is merged only in its payment's one proof (`aggregation`'s `ec_payment`).
mod common;

use common::credits::{Credit, credit_at, credit_slot, fields, history_before, siblings};
use common::refused;
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use vault_step::econ_final_program::{Slot, authority_fact, carry, hints, owed_facts, program, statement, witness as witness_of};
use vault_step::econ_program::{Side, credit_sign_digest, credit_vector_object};
use vault_step::program::Witness;
use vault_step::reference::{D32, h};

const NS_SUCCESSOR: &str = "DSM/economic-dsm-successor-evidence/v1";
const NS_AUTHORITY: &str = "DSM/economic-authority-evidence/v1";

/// A's credit at `q` (3 or 5).
fn at(q: u64) -> Credit {
    credit_at(Side::A, q)
}

fn with(witness: &Witness, stream: &str, entry: usize, change: impl Fn(&mut Vec<F128>)) -> Witness {
    let mut w = witness.clone();
    let s = w.iter_mut().find(|(name, _)| name == stream).expect("the stream");
    change(&mut s.1[entry]);
    w
}

/// A stand-in for the statement digest the node rebuilt for the step child.
fn step_digest(q: u64) -> D32 {
    h(b"test/step-digest", &[&q.to_le_bytes()])
}

fn merged(c: &Credit) -> (Slot, vault_step::econ_final_program::Owed, Witness, [F128; 2]) {
    let (step, owed) = credit_slot(c);
    let (w, public) = hints(&c.claim, &step, &step_digest(c.fin.position), &owed, &siblings(c));
    (step, owed, w, public)
}

/// The credit's successor evidence, as Core read it.
fn successor_evidence(c: &Credit) -> &'static [u8] {
    credit_vector_object(&fields(), NS_SUCCESSOR, &c.inputs.manifest.successor_addr).expect("the successor evidence")
}

#[test]
fn the_carry_names_the_step_and_the_claim() {
    let c = at(3);
    let (step, owed, _, _) = merged(&c);
    let fin = &c.fin;
    let carried = carry(&step, &step_digest(3), &owed, fin, &siblings(&c));
    // The carry owes no signature: the merge verifies S1 in the claim, the authority leaf the delegation and the
    // transition, the successor leaf the device's. It owes the authority's fact, then the successor's (the very fact
    // the successor leaf states of Core's evidence for the claim's key and the substrate signing digest), then the
    // payer's carry.
    let owes = owed_facts(&step, &owed, fin);
    let leaf = vault_step::econ_final_program::credit_successor_fact_of(successor_evidence(&c), &c.inputs.genesis, &c.inputs.device, &fin.key)
        .expect("Core's evidence");
    let credit = owed.credit.as_ref().expect("a credit");
    assert_eq!(owes, [authority_fact(&step, &owed, fin), leaf, credit.source(&vault_step::econ_final_program::digest_at(&step, 2))]);
    assert_eq!(carried[0], F128::from(3u128));
    assert_eq!(carried[1..20], step[1..20]);
    assert_eq!(carried[22..24], step[22..24]);
    assert_eq!(carried[24..26], vault_step::program::cells(&authority_fact(&step, &owed, fin)), "the authority fact");
    assert_eq!(carried[26..28], step[26..28]);
    assert_eq!(carried[20..22], step[32..34], "the step's terms");
    assert_eq!(carried[30..32], vault_step::program::cells(&fin.entry_digest));
    // The history: the history before with position 3's entry (Core's register, the claim, the root after) written.
    let mut after = history_before(&c);
    after.append(&vault_step::econ_final_program::history_entry(&step, fin));
    assert_eq!(carried[34..36], vault_step::program::cells(&after.root()), "the history root after");
}

/// The merge writes position q's leaf into the step's history root only by the siblings of that root, only where it
/// was empty, and only with what the claim names; without a witness it fails.
#[test]
fn the_history_is_written_once_and_only_from_the_steps_root() {
    let p = program();
    let c = at(5);
    let (claim, fin) = (&c.claim, &c.fin);
    let (step, owed) = credit_slot(&c);
    let digest = step_digest(5);
    let honest = siblings(&c);
    let (witness, public) = hints(claim, &step, &digest, &owed, &honest);
    // A changed sibling, stating the carry those siblings make.
    let mut other = honest.clone();
    other[0][3] ^= 1;
    refused(&p, "a changed history sibling", &witness_of(claim, &step, &digest, &owed, &other), statement(&carry(&step, &digest, &owed, fin, &other)));
    // A step naming another history root: the leaf is not empty under it.
    let mut moved = step;
    moved[34] = moved[34] + F128::new(1, 0);
    let w = with(&witness, "ef_step", 0, |e| e[34] = moved[34]);
    refused(&p, "a step naming another history root", &w, statement(&carry(&moved, &digest, &owed, fin, &honest)));
    // Position 5's leaf already written: the history to 5 offered as the history before.
    let mut written = history_before(&c);
    written.append(&vault_step::econ_final_program::history_entry(&step, fin));
    let mut again = step;
    again[34..36].copy_from_slice(&vault_step::program::cells(&written.root()));
    let s5 = written.siblings(5);
    let w = with(&witness_of(claim, &again, &digest, &owed, &s5), "ef_step", 0, |e| e[34..36].copy_from_slice(&again[34..36]));
    refused(&p, "a leaf already written", &w, statement(&carry(&again, &digest, &owed, fin, &s5)));
    // The carry stating another history root than the one the merge makes.
    let mut stated = carry(&step, &digest, &owed, fin, &honest);
    stated[35] = stated[35] + F128::new(1, 0);
    refused(&p, "a carry stating another history root", &witness, statement(&stated));
    // The carry stating other terms than the step's owed statement the merge opened.
    let mut stated = carry(&step, &digest, &owed, fin, &honest);
    stated[20] = stated[20] + F128::new(1, 0);
    refused(&p, "a carry stating other terms", &witness, statement(&stated));
    // No witness: the history stream empty.
    let w: Witness = witness.iter().filter(|(n, _)| n != "hx_sib").cloned().collect();
    assert!(prove(&p, &w, public, 1).is_err(), "a merge without its history witness proved");
}

#[test]
fn the_merge_proves_a_carry_from_cores_claim() {
    let p = program();
    for q in [3, 5] {
        let (_, _, witness, public) = merged(&at(q));
        let t = std::time::Instant::now();
        let (proof, stats) = match prove(&p, &witness, public, 1) {
            Ok(x) => x,
            Err(e) => panic!("proving failed: {e:?}"),
        };
        let prove_ms = t.elapsed().as_secs_f64() * 1e3;
        let t = std::time::Instant::now();
        verify(&p, &public, &proof).expect("verifies");
        eprintln!(
            "ECON-MERGE credit at {q} cycles={} prove_ms={prove_ms:.0} verify_ms={:.1} rows={:?} code={} memory={}",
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
    let c = at(3);
    let (step, owed, witness, public) = merged(&c);
    let fin = &c.fin;
    let digest = step_digest(3);
    // Core's claim at 5 offered for the credit at 3.
    let other = at(5);
    refused(
        &p,
        "the claim of another position",
        &witness_of(&other.claim, &step, &digest, &owed, &siblings(&c)),
        statement(&carry(&step, &digest, &owed, &other.fin, &siblings(&c))),
    );
    // A step offered as what the claim names: another root after, manifest, position, register, device, genesis, or
    // claim before (the claim's field 10, Core's parent claim reference, either cell).
    for (what, cell) in [
        ("root", 10),
        ("manifest", 22),
        ("position", 1),
        ("network", 2),
        ("device", 6),
        ("genesis", 4),
        ("claim before", 12),
        ("claim before", 13),
    ] {
        let mut moved = step;
        moved[cell] = moved[cell] + F128::new(1, 0);
        let w = with(&witness, "ef_step", 0, |e| e[cell] = moved[cell]);
        refused(&p, &format!("a step naming another {what} than the claim"), &w, statement(&carry(&moved, &digest, &owed, fin, &siblings(&c))));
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
    let c = at(3);
    let (step, owed, witness, _) = merged(&c);
    let digest = step_digest(3);
    for offset in [0, 20_000, vault_step::spx::SIG_BYTES - 1] {
        let mut other = c.claim.clone();
        other[vault_step::econ_final_program::CLAIM_SIG_AT + offset] ^= 1;
        let (fin, _) = vault_step::econ::claim(&other).expect("Core decodes it (the signature is checked, not decoded)");
        let mut w = witness_of(&other, &step, &digest, &owed, &siblings(&c));
        for (name, entries) in w.iter_mut() {
            if name.starts_with("sx_") {
                let honest = witness.iter().find(|(n, _)| n == name).expect("the honest stream");
                entries.clone_from(&honest.1);
            }
        }
        refused(&p, "another signature's check for the claim's bytes", &w, statement(&carry(&step, &digest, &owed, &fin, &siblings(&c))));
    }
}

/// The authority is proven once per authority fact. A step whose parent carry names this step's authority fact owes
/// only its successor evidence's fact and the payer's carry, and the merge proves it; the carry names the same fact
/// for the next step. Told to inherit from a parent that names another authority, the merge is refused.
#[test]
fn the_authority_is_proven_once_and_inherited_while_it_stays() {
    let p = program();
    let c = at(5);
    let fin = &c.fin;
    let (mut step, owed) = credit_slot(&c);
    let fact = authority_fact(&step, &owed, fin);
    step[20..22].copy_from_slice(&vault_step::program::cells(&fact));
    let leaf = vault_step::econ_final_program::credit_successor_fact_of(successor_evidence(&c), &c.inputs.genesis, &c.inputs.device, &fin.key)
        .expect("Core's evidence");
    let credit = owed.credit.as_ref().expect("a credit");
    let owes = owed_facts(&step, &owed, fin);
    assert_eq!(owes, [leaf, credit.source(&vault_step::econ_final_program::digest_at(&step, 2))], "the successor's fact and the source alone");
    let carried = carry(&step, &step_digest(5), &owed, fin, &siblings(&c));
    assert_eq!(carried[24..26], vault_step::program::cells(&fact), "the carry names the fact for the next step");
    let (witness, public) = hints(&c.claim, &step, &step_digest(5), &owed, &siblings(&c));
    let (proof, stats) = match prove(&p, &witness, public, 1) {
        Ok(x) => x,
        Err(e) => panic!("proving failed: {e:?}"),
    };
    verify(&p, &public, &proof).expect("verifies");
    eprintln!("ECON-MERGE inherited cycles={}", stats.cycles);
    // Another parent authority, the merge told to inherit, stating the carry that owes only the two facts.
    let (other, _) = credit_slot(&c);
    let w = with(&witness_of(&c.claim, &other, &step_digest(5), &owed, &siblings(&c)), "ef_inherit", 0, |e| e[0] = F128::from(1u128));
    let mut stated = carry(&step, &step_digest(5), &owed, fin, &siblings(&c));
    stated[20..22].copy_from_slice(&other[20..22]);
    refused(&p, "inheriting another parent's authority", &w, statement(&stated));
}

/// Core's authority evidence fits the template the facts node checks it against, byte for byte where the template
/// fixes it, and the fact the facts node states of it is the one the merge owes for Core's credit.
#[test]
fn the_authority_leaf_states_the_fact_the_merge_owes() {
    use vault_step::econ_final_program::{authority_fact_of, authority_fact_unchecked, authority_template};
    let c = at(3);
    let evidence = credit_vector_object(&fields(), NS_AUTHORITY, &c.inputs.manifest.authority_addr).expect("the authority evidence");
    let template = authority_template();
    let message = [vault_step::econ::TAG_AUTHORITY_EVIDENCE, &[0], evidence].concat();
    for (i, t) in template.iter().enumerate() {
        if let Some(b) = t {
            assert_eq!(message.get(i).copied().unwrap_or(0), *b, "message byte {i}");
        }
    }
    let fact = authority_fact_of(evidence).expect("Core accepts its evidence");
    assert_eq!(fact, authority_fact_unchecked(evidence));
    let (step, owed) = credit_slot(&c);
    assert_eq!(fact, authority_fact(&step, &owed, &c.fin));
}

/// The fact the facts node states of Core's successor evidence is the one the merge owes for Core's credit.
#[test]
fn the_successor_leaf_states_the_fact_the_merge_owes() {
    use vault_step::econ_final_program::{credit_successor_fact_of, credit_successor_fact_unchecked};
    let c = at(3);
    let evidence = successor_evidence(&c);
    let (g, d, key) = (c.inputs.genesis, c.inputs.device, c.fin.key);
    let fact = credit_successor_fact_of(evidence, &g, &d, &key).expect("Core accepts its evidence");
    assert_eq!(fact, credit_successor_fact_unchecked(evidence, &key, &credit_sign_digest(&c.inputs)));
    // The facts node reads the evidence as Core does: the stream reference states this fact of it.
    assert_eq!(Some(fact), vault_step::successor_stream::credit_successor_fact(evidence, &g, &d, &key));
    let (step, owed) = credit_slot(&c);
    // After the authority's fact, the credit's.
    assert_eq!(Some(&fact), owed_facts(&step, &owed, &c.fin).get(1));
}
