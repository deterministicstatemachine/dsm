//! Core's credits of the repeated payments (`economic_credit_repeated.bin`: A pays B 10, B pays A 4, A pays B 3, B
//! pays A 2) as the merge takes them: the claim Core registered for the credit, the step slot a node states for it,
//! and the register's history before it.
use std::collections::BTreeMap;
use vault_step::econ::{Claim, DebitStep, debit_step, vector_fields};
use vault_step::econ_final_program::{Owed, Slot, slot};
use vault_step::econ_program::{CreditInputs, REPEATED_PAYMENTS, Side, credit_statement, vector_credit, vector_debit};
use vault_step::history::{Entry, Fixed};
use vault_step::reference::{D32, h};

pub const REPEATED: &[u8] = include_bytes!(
    "../../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit_repeated.bin"
);

pub fn fields() -> BTreeMap<&'static str, &'static [u8]> {
    vector_fields(REPEATED).expect("the vector's fields")
}

/// A payee's credit at its position: the claim Core registered for it, as bytes and decoded, and its program inputs.
pub struct Credit {
    pub claim: Vec<u8>,
    pub fin: Claim,
    pub inputs: CreditInputs<'static>,
}

/// `side`'s credit at `q` (B's at 1 and 3, A's at 3 and 5), its source the payer's debit (its signatures checked).
pub fn credit_at(side: Side, q: u64) -> Credit {
    let f = fields();
    let pay = REPEATED_PAYMENTS.iter().find(|p| p.payer.other() == side && p.credit_at == q).expect("a credit at q");
    let debit: &'static DebitStep<'static> = Box::leak(Box::new(
        debit_step(&vector_debit(&f, pay.payer, pay.debit_at).expect("the debit's inputs")).expect("Core's debit"),
    ));
    let inputs = vector_credit(&f, pay, debit).expect("the credit's inputs");
    let claim = inputs_claim(&f, side, q).to_vec();
    let (fin, _) = vault_step::econ::claim(&claim).expect("a single-root claim");
    assert_eq!(fin.position, q, "the claim at q");
    Credit { claim, fin, inputs }
}

fn inputs_claim(f: &BTreeMap<&'static str, &'static [u8]>, side: Side, q: u64) -> &'static [u8] {
    let name = match side {
        Side::A => format!("a_claim_{q}"),
        Side::B => format!("b_claim_{q}"),
    };
    f[name.as_str()]
}

/// The register's history before the credit: positions 1 .. q - 1, with stand-in claims and roots (the merge writes
/// position q's leaf and reads none of the others).
pub fn history_before(c: &Credit) -> Fixed {
    let mut t = Fixed::default();
    for p in 1..c.fin.position {
        let d = |what: &str| h(b"test/history", &[what.as_bytes(), &p.to_le_bytes()]);
        t.append(&Entry {
            network: c.fin.storage_set_id,
            genesis: c.fin.genesis,
            device: c.fin.device,
            position: p,
            claim: d("claim"),
            root: d("root"),
        });
    }
    t
}

/// The siblings of position q's leaf in that history: the merge's history witness.
pub fn siblings(c: &Credit) -> Vec<D32> {
    history_before(c).siblings(c.fin.position)
}

/// The step slot a node states for the credit: the step program's fields. The claim before is the claim's own field
/// 10 (Core's parent claim reference), which the merge checks against it; the parent carry's other fields (proof
/// before, authority fact, parent, keys) are stand-in digests: the merge copies them and checks none. Its history
/// root is [`history_before`]'s.
pub fn credit_slot(c: &Credit) -> (Slot, Owed) {
    let i = &c.inputs;
    let parent = |what: &str| h(b"test/parent-carry", &[what.as_bytes(), &c.fin.position.to_le_bytes()]);
    let digests: [D32; 18] = [
        i.storage_set_id,
        i.genesis,
        i.device,
        i.root_prev,
        i.witness.root,
        c.fin.parent_claim_ref,
        parent("proof"),
        i.witness.operation_digest,
        i.manifest.witness_addr,
        parent("anchors"),
        i.manifest.addr,
        i.manifest.authority_position,
        parent("digest"),
        [0; 32],
        [0; 32],
        credit_statement(i),
        history_before(c).root(),
        parent("keys"),
    ];
    (slot(2, i.position_prev + 1, &digests), Owed::of_credit(i).expect("the credit's owed values"))
}
