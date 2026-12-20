//! Research build, measurement: the BLAKE3 rows each V2 step program executes on the steps Core made, run alone
//! (no proof), with the shape bits that select its branches. `V2ROWS` lines.
//!
//! Every hash a step program takes is of a fixed length (`es_hash(m, n: Const)`), every fold is over Core's 256
//! siblings (`ECONOMIC_SMT_HEIGHT`, dsm/src/economic/tree.rs:45, checked at mutation.rs:61), and the witness stream
//! covers exactly the mutations Core's write set has for the kind (write_set.rs: a setup 1, 1533; a market vault 3,
//! 1559; an escrow vault 2, 1602; a creation 3, 1649; a debit 1, 1410; a credit 2, 1490). Policies, signer sets and
//! terms are read in the successor and policy proofs, never here. So a step's BLAKE3 rows are a function of its kind
//! and shape bits alone (a funded or fee balance kept or spent whole, a credited balance present or new), and the
//! economic node adds none (its recursion hashes with KECCAK): the node's BLAKE3 rows are these. The vectors here are
//! the largest shape of each kind: both legs kept (market vault), the stake kept (escrow), the fee balance kept
//! (creation; its credited balance is always new, provenance.rs:812-829 and the record inserted from zero,
//! write_set.rs:1162-1167), the balance kept (debit), present before (credit).

use vault_step::econ::{self, StepInputs};

type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;
const BLAKE3: usize = 6;

const SOFI: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_range.bin");
const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/token_range.bin");
const DEBIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");
const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

fn d32(b: &[u8]) -> [u8; 32] {
    b.try_into().expect("32 bytes")
}

fn inputs(f: &Fields, row: &str) -> StepInputs<'static> {
    let field = |name: &str| *f.get(format!("{row}{name}").as_str()).unwrap_or_else(|| panic!("no {row}{name}"));
    StepInputs {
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
    }
}

fn rows(p: &isa::Program, w: &vault_step::program::Witness, public: [primitives::field::F128; 2]) -> ([usize; 7], usize) {
    let r = lean_vm_core::cpu::execute(p, w, public).unwrap_or_else(|e| panic!("{e:?}"));
    assert!(r.unconstrained_reads.is_empty());
    (r.rows(), r.mem_used)
}

fn accepted(f: &Fields, kinds: &[&[u8]]) -> Vec<String> {
    std::str::from_utf8(f["rows"])
        .expect("names")
        .split(',')
        .filter(|r| kinds.contains(&f[format!("{r}_kind").as_str()]) && f[format!("{r}_verdict").as_str()] == b"accepted")
        .map(str::to_string)
        .collect()
}

#[test]
fn v2_step_programs_blake3_rows_on_cores_steps() {
    let f = econ::vector_fields(TOKENS).expect("tokens");
    let p = vault_step::econ_create_program::program();
    for row in accepted(&f, &[b"create"]) {
        let i = inputs(&f, &format!("{row}_"));
        let s = econ::create_step_unsigned(&i).expect("accepted");
        let (w, public) = vault_step::econ_create_program::create_hints(&s, i.position_prev, &i.root_prev, i.witness);
        let (r, m) = rows(&p, &w, public);
        assert!(s.witness.fee_after != 0 && s.witness.credit_before == 0, "{row}: the largest creation shape");
        assert_eq!(r[BLAKE3], 3538, "{row}");
        eprintln!(
            "V2ROWS create {row}: blake3={} mem={m} witness={} fee_gone={} credit_new={}",
            r[BLAKE3],
            i.witness.len(),
            s.witness.fee_after == 0,
            s.witness.credit_before == 0
        );
    }
    for v in [SOFI] {
        let f = econ::vector_fields(v).expect("sofi");
        let p = vault_step::econ_sofi_program::program();
        for row in accepted(&f, &[b"setup", b"vault", b"escrow"]) {
            let i = inputs(&f, &format!("{row}_"));
            let s = econ::sofi_step_unsigned(&i).expect("accepted");
            let (w, public) = vault_step::econ_sofi_program::sofi_hints(&s, i.position_prev, &i.root_prev, i.witness);
            let (r, m) = rows(&p, &w, public);
            let gone: Vec<bool> = s
                .witness
                .mutations
                .iter()
                .filter_map(|(l, _)| match l {
                    econ::SofiLeaf::Balance { after, .. } => Some(*after == 0),
                    _ => None,
                })
                .collect();
            assert!(gone.iter().all(|g| !g), "{row}: every funded balance kept, the largest shape");
            let want = match s.semantic.kind {
                econ::SofiKind::Setup => 1221,
                econ::SofiKind::Vault => 4062,
                econ::SofiKind::Escrow => 2901,
            };
            assert_eq!(r[BLAKE3], want, "{row}");
            eprintln!(
                "V2ROWS {:?} {row}: blake3={} mem={m} witness={} mutations={} gone={gone:?}",
                s.semantic.kind,
                r[BLAKE3],
                i.witness.len(),
                s.witness.mutations.len()
            );
        }
    }
    let f = econ::vector_fields(DEBIT).expect("debit");
    let i = StepInputs {
        network: f["network"],
        storage_set_id: d32(f["storage_set_id"]),
        genesis: d32(f["genesis"]),
        device: d32(f["device"]),
        position_prev: u64::from_be_bytes(f["position_prev"].try_into().expect("a position")),
        root_prev: d32(f["root_prev"]),
        claim: f["claim"],
        manifest: f["manifest"],
        witness: f["witness"],
        successor: f["successor"],
        authority: f["authority"],
    };
    let p = vault_step::econ_program::econ_program();
    let s = econ::debit_step(&i).expect("Core's step");
    let (w, public) = vault_step::econ_program::econ_hints(&s, i.position_prev, &i.root_prev);
    let (r, m) = rows(&p, &w, public);
    assert_eq!(r[BLAKE3], 1196);
    eprintln!("V2ROWS debit: blake3={} mem={m} witness={}", r[BLAKE3], i.witness.len());
    let f = econ::vector_fields(CREDIT).expect("credit");
    let a = vault_step::econ_program::credit_vector_payer(&f).expect("A's debit");
    let payer = econ::debit_step_unsigned(&a).expect("A's debit");
    let c = vault_step::econ_program::credit_vector_inputs(&f, &payer).expect("B's credit");
    let (w, public) = vault_step::econ_program::credit_hints(&c);
    let (r, m) = rows(&p, &w, public);
    assert_eq!(r[BLAKE3], 2377);
    eprintln!("V2ROWS credit: blake3={} mem={m} act={} present={}", r[BLAKE3], c.position_prev == 0, credit_present(&c));
    let f = econ::vector_fields(REPEATED).expect("repeated");
    use vault_step::econ_program::{REPEATED_PAYMENTS, vector_credit, vector_debit};
    let debits: Vec<_> = REPEATED_PAYMENTS
        .iter()
        .map(|q| econ::debit_step(&vector_debit(&f, q.payer, q.debit_at).expect("inputs")).expect("Core's debit"))
        .collect();
    for (q, d) in REPEATED_PAYMENTS.iter().zip(&debits) {
        let i = vector_debit(&f, q.payer, q.debit_at).expect("inputs");
        let (w, public) = vault_step::econ_program::econ_hints(d, i.position_prev, &i.root_prev);
        let (r, m) = rows(&p, &w, public);
        assert!(d.witness.after != 0, "the balance kept");
        assert_eq!(r[BLAKE3], 1196);
        eprintln!("V2ROWS debit {:?}@{}: blake3={} mem={m} gone={}", q.payer, q.debit_at, r[BLAKE3], d.witness.after == 0);
        let c = vector_credit(&f, q, d).expect("credit");
        let (w, public) = vault_step::econ_program::credit_hints(&c);
        let (r, m) = rows(&p, &w, public);
        assert_eq!(r[BLAKE3], if credit_present(&c) { 2378 } else { 2377 });
        eprintln!("V2ROWS credit ->{}: blake3={} mem={m} act={} present={}", q.credit_at, r[BLAKE3], c.position_prev == 0, credit_present(&c));
    }
    // Every kind at or under 4,096 rows: the BLAKE3 table's height 12 bin.
}

const REPEATED: &[u8] = include_bytes!(
    "../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit_repeated.bin"
);

fn credit_present(c: &vault_step::econ_program::CreditInputs<'_>) -> bool {
    c.witness.mutations.iter().any(|(l, _)| matches!(l, econ::CreditLeaf::Balance { before, .. } if *before != 0))
}
