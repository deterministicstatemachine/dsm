//! The merge of a peer credit's step (research build): it opens the credit's statement and lists the facts the
//! credit's one proof closes in its own trace: the credit's successor fact with B's embedded parent and what Core holds
//! of the payee's own operation (its recipient the register's device, its asset and amount the credit's), and the
//! payer's carry (the source fact: the payer's register, position and terms). No authority fact (stated at the first
//! step, inherited after) and no signature: Core checks the current claim's natively. The carry owes nothing.
mod common;

use common::refused;
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::econ_final_program::{
    Owed, Slot, carry, hints, native_policy_commit, owed_facts, program, slot, statement, witness as witness_of,
};
use vault_step::econ_program::{CreditInputs, credit_statement, credit_vector_inputs, credit_vector_payer};
use vault_step::program::Witness;
use vault_step::reference::{D32, h};

const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

fn with(witness: &Witness, stream: &str, entry: usize, change: impl Fn(&mut Vec<F128>)) -> Witness {
    let mut w = witness.clone();
    let s = w.iter_mut().find(|(name, _)| name == stream).expect("the stream");
    change(&mut s.1[entry]);
    w
}

/// The step slot a node states for B's credit at 1 (Core's claim `claim` registered for it), the parent's cells
/// stand-ins the merge copies.
fn credit_slot(c: &CreditInputs<'_>, claim: &[u8]) -> Slot {
    let parent = |what: &str| h(b"test/parent-carry", &[what.as_bytes()]);
    let digests: [D32; 18] = [
        c.storage_set_id,
        c.genesis,
        c.device,
        c.root_prev,
        c.witness.root,
        vault_step::econ::claim(claim).expect("the claim").0.parent_claim_ref,
        parent("proof"),
        c.witness.operation_digest,
        c.manifest.witness_addr,
        parent("anchors"),
        c.manifest.addr,
        c.manifest.authority_position,
        parent("digest"),
        [0; 32],
        [0; 32],
        credit_statement(c),
        vault_step::history::Fixed::default().root(),
        [0; 32],
    ];
    slot(2, c.position_prev + 1, &digests)
}

fn step_digest() -> D32 {
    h(b"test/step-digest", &[b"credit"])
}

fn siblings() -> Vec<D32> {
    vault_step::history::Fixed::default().siblings(1)
}

struct Merge {
    claim: Vec<u8>,
    step: Slot,
    owed: Owed,
    witness: Witness,
    public: [F128; 2],
}

fn merged() -> Merge {
    let f = vector_fields(CREDIT).expect("the vector");
    let a = credit_vector_payer(&f).expect("A's debit");
    let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit checks");
    let c = credit_vector_inputs(&f, &payer).expect("B's credit");
    let claim = f["b_claim_1"].to_vec();
    let step = credit_slot(&c, &claim);
    let owed = Owed::of_credit(&c).expect("the credit's owed values");
    let (witness, public) = hints(&claim, &step, &step_digest(), &owed, &siblings());
    Merge { claim, step, owed, witness, public }
}

#[test]
fn the_merge_proves_a_credits_carry_owing_its_facts() {
    let m = merged();
    let (fin, _) = vault_step::econ::claim(&m.claim).expect("B's claim");
    let c = m.owed.credit.as_ref().expect("a credit");
    let facts = owed_facts(&m.step, &m.owed, &fin);
    assert_eq!(facts.len(), 2, "the successor's, the source");
    assert_eq!(facts[1], c.source(&vault_step::econ_final_program::digest_at(&m.step, 2)), "the source fact last");
    assert_eq!(facts[0], successor_fact(&m, &register_device(&m), &native_policy_commit(), c.amount), "the successor's fact");
    // The asset the merge names is the one the step program credits.
    let es_commit = &vault_step::econ_program::econ_placeholders()["ES_COMMIT_PLACEHOLDER"];
    assert_eq!(es_commit, &format!("{:?}", native_policy_commit()));
    let carried = carry(&m.step, &step_digest(), &m.owed, &fin, &siblings());
    assert_eq!(carried[32..34], [F128::from(0u128); 2], "the carry owes nothing: its one proof closes the facts");
    assert_eq!(carried[36..38], [F128::from(0u128); 2], "no keys");
    let q = vault_step::credit_facts::position_value(c.payer.position);
    assert_eq!(
        vault_step::program::cells(&q),
        [vault_step::econ_final_program::position_cell(c.payer.position), F128::from(0u128)],
        "a fact names a position by the carry's cell"
    );
    let p = program();
    let t = std::time::Instant::now();
    let (proof, stats) = match prove(&p, &m.witness, m.public, 1) {
        Ok(x) => x,
        Err(e) => panic!("the credit's merge did not prove: {e:?}"),
    };
    eprintln!("ECON-MERGE credit cycles={} prove_ms={:.0}", stats.cycles, t.elapsed().as_secs_f64() * 1e3);
    verify(&p, &m.public, &proof).expect("verifies");
}

/// The register's device, as the step's slot names it.
fn register_device(m: &Merge) -> D32 {
    vault_step::econ_final_program::digest_at(&m.step, 6)
}

/// The credit's successor fact of the merged step for a payee operation to `device` of `amount` of `commit`.
fn successor_fact(m: &Merge, device: &D32, commit: &D32, amount: u64) -> D32 {
    let (fin, _) = vault_step::econ::claim(&m.claim).expect("B's claim");
    let c = m.owed.credit.as_ref().expect("a credit");
    vault_step::facts::credit_successor(
        &m.owed.successor_addr,
        &m.owed.c_dsm_plus,
        &vault_step::econ_final_program::digest_at(&m.step, 16),
        &c.b_parent,
        &fin.key,
        &m.owed.sign_digest,
        device,
        commit,
        amount,
    )
}

#[test]
fn the_merge_refuses_a_credit_whose_owed_values_lie() {
    let p = program();
    let m = merged();
    let lie = |what: &str, stream: &str, entry: usize, at: usize| {
        let w = with(&m.witness, stream, entry, |e| e[at] += F128::from(1u128));
        refused(&p, what, &w, m.public);
    };
    // Each value the credit's statement holds: a lie no longer opens the step's statement.
    lie("another payer's terms", "ef_credit_owed", 0, 0);
    lie("another payer genesis", "ef_credit_owed", 0, 2);
    lie("another payer device", "ef_credit_owed", 0, 4);
    lie("another payer position", "ef_payer_position", 0, 0);
    lie("another amount", "ef_amount", 0, 0);
    // The embedded parent is in no statement the step makes and the carry owes nothing: it changes only the owed
    // successor fact, which the credit's one proof compares with the fact its successor read states
    // (aggregation's a_credit_is_one_proof_and_refuses_each_attack, "the merge told another embedded parent").
    // A step that is not the credit's: another owed statement.
    let mut other = m.step;
    other[32] += F128::from(1u128);
    let (fin, _) = vault_step::econ::claim(&m.claim).expect("B's claim");
    let w = witness_of(&m.claim, &other, &step_digest(), &m.owed, &siblings());
    refused(&p, "a step owing another statement", &w, statement(&carry(&other, &step_digest(), &m.owed, &fin, &siblings())));
}
