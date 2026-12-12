//! The merge of a peer credit's step (research build): it opens the credit's statement, the acceptance part the step
//! states, and lists everything the credit still owes after the list the step started: the register's authority
//! facts (unless inherited), the credit's successor fact with B's embedded parent, the device's two signatures and
//! the payer's carry (the source fact, with the payer's authority fact and keys).
mod common;

use common::refused;
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::econ_final_program::{Owed, Slot, carry, hints, owed_facts, program, slot, statement, witness as witness_of};
use vault_step::econ_program::{CreditInputs, credit_part, credit_statement, credit_vector_inputs, credit_vector_payer};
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

/// The step slot a node states for B's credit at 1, the parent's cells stand-ins the merge copies.
fn credit_slot(c: &CreditInputs<'_>) -> Slot {
    let parent = |what: &str| h(b"test/parent-carry", &[what.as_bytes()]);
    let digests: [D32; 18] = [
        c.storage_set_id,
        c.genesis,
        c.device,
        c.root_prev,
        c.witness.root,
        parent("claim"),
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
        credit_part(c).expect("the acceptance part").keys_after,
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
    let step = credit_slot(&c);
    let owed = Owed::of_credit(&c).expect("the credit's owed values");
    let (witness, public) = hints(&claim, &step, &step_digest(), &owed, &siblings());
    Merge { claim, step, owed, witness, public }
}

#[test]
fn the_merge_proves_a_credits_carry_owing_its_whole_acceptance() {
    let m = merged();
    let (fin, _) = vault_step::econ::claim(&m.claim).expect("B's claim");
    let c = m.owed.credit.as_ref().expect("a credit");
    let facts = owed_facts(&m.step, &m.owed, &fin);
    // No signature is owed: the merge verifies S1 in the claim, the leaves the others in their evidence.
    assert_eq!(facts.len(), 3, "the authority's fact, the successor's, the source");
    assert_eq!(facts[2], c.source(&vault_step::econ_final_program::digest_at(&m.step, 2)), "the source fact last");
    let carried = carry(&m.step, &step_digest(), &m.owed, &fin, &siblings());
    let owes = facts.iter().fold(c.list, |l, f| vault_step::facts::append(&l, f));
    assert_eq!(carried[32..34], vault_step::program::cells(&owes), "the carry owes the step's list then the merge's");
    assert_eq!(carried[36..38], m.step[36..38], "the keys after, the step's");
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

#[test]
fn the_merge_refuses_a_credit_whose_owed_values_lie() {
    let p = program();
    let m = merged();
    let lie = |what: &str, stream: &str, entry: usize, at: usize| {
        let w = with(&m.witness, stream, entry, |e| e[at] += F128::from(1u128));
        refused(&p, what, &w, m.public);
    };
    lie("another payer's terms", "ef_credit_owed", 0, 0);
    lie("another cleared digest", "ef_credit_owed", 0, 2);
    lie("another payer C", "ef_credit_owed", 0, 4);
    lie("another acceptance address", "ef_credit_owed", 0, 6);
    lie("another acceptance part", "ef_credit_owed", 0, 8);
    lie("another owed list in the part", "ef_credit_part", 0, 0);
    lie("other payer keys in the part", "ef_credit_part", 0, 2);
    lie("another payer AK in the part", "ef_credit_part", 0, 4);
    lie("another register AK in the part", "ef_credit_part", 0, 8);
    lie("another embedded parent in the part", "ef_credit_part", 0, 12);
    lie("another payer genesis", "ef_credit_part", 0, 14);
    lie("another payer position", "ef_credit_part", 0, 18);
    lie("another amount", "ef_amount", 0, 0);
    // The payer's authority values change the source fact, so a carry stating the honest owed list is refused.
    lie("another payer authority address", "ef_payer_authority", 0, 0);
    lie("another payer root key", "ef_payer_authority", 0, 4);
    // A step that is not the credit's: another owed statement.
    let mut other = m.step;
    other[32] += F128::from(1u128);
    let (fin, _) = vault_step::econ::claim(&m.claim).expect("B's claim");
    let w = witness_of(&m.claim, &other, &step_digest(), &m.owed, &siblings());
    refused(&p, "a step owing another statement", &w, statement(&carry(&other, &step_digest(), &m.owed, &fin, &siblings())));
}
