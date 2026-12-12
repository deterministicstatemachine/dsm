//! A peer credit's write set, on the bytes of a credit Core's own step check accepted.
//!
//! `economic_credit.bin` is one run of the `dsm_sdk` test `a_credit_vector_is_what_cores_check_of_the_credit_reads`:
//! A pays B 10 ERA through the production route, and every object Core's check of B's credit at position 1 read is
//! in it, beside the claims. Its keys are fresh each run, so the pinned file is that run's; the test regenerates it
//! into `target/tmp`.

use vault_step::econ::{
    CreditLeaf, CreditWitness, ERA_POLICY, TAG_POLICY, credit_witness, credit_witness_bytes, credit_write_set,
    vector_fields,
};
use vault_step::reference::{D32, h};

const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

fn d32(fields: &std::collections::BTreeMap<&str, &[u8]>, name: &str) -> D32 {
    fields[name].try_into().expect("32 bytes")
}

/// B's witness, the one recorded witness that is a credit's, with its recorded address.
fn b_witness() -> (Vec<u8>, D32, CreditWitness) {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let n = u64::from_be_bytes(f["objects"].try_into().expect("a count"));
    let found: Vec<_> = (0..n)
        .filter(|i| f[format!("obj{i}_ns").as_str()] == b"DSM/economic-transition-witness/v1")
        .filter_map(|i| {
            let bytes = f[format!("obj{i}_bytes").as_str()];
            credit_witness(bytes).ok().map(|w| (bytes.to_vec(), d32(&f, &format!("obj{i}_addr")), w))
        })
        .collect();
    assert_eq!(found.len(), 1, "one credit witness: B's");
    found.into_iter().next().expect("B's witness")
}

fn era() -> D32 {
    h(TAG_POLICY, &[&ERA_POLICY])
}

#[test]
fn cores_credit_is_its_consumed_source_and_its_balance() {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let (bytes, addr, w) = b_witness();
    assert_eq!(credit_witness_bytes(&w), bytes, "the witness re-encodes to its bytes");
    assert_eq!(w.addr, addr, "the witness is at the address Core read it from");
    assert_eq!(w.root, d32(&f, "b_root_1"), "the root B admitted");
    let (g, d) = (d32(&f, "b_genesis"), d32(&f, "b_device"));
    let ws = credit_write_set(&w, &g, &d, &era(), 10).expect("Core's credit");
    assert_eq!(
        (ws.source.peer_genesis, ws.source.peer_devid, ws.source.peer_position, ws.source.peer_debit_index),
        (d32(&f, "a_genesis"), d32(&f, "a_device"), 2, 0),
        "the source: A's debit, mutation 0 of its position 2"
    );
}

#[test]
fn a_credit_is_refused_as_core_refuses_it() {
    let (_, _, w) = b_witness();
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let (g, d) = (d32(&f, "b_genesis"), d32(&f, "b_device"));
    let refused = |w: &CreditWitness, g: &D32, d: &D32, pc: &D32, amount: u64, what: &str| {
        let r = credit_write_set(w, g, d, pc, amount);
        assert!(r.is_err(), "{what} was accepted");
        eprintln!("{what}: {:?}", r.err());
    };
    refused(&w, &g, &d, &era(), 9, "another amount");
    refused(&w, &g, &d, &[7; 32], 10, "another asset");
    let mut other_g = g;
    other_g[0] ^= 1;
    refused(&w, &other_g, &d, &era(), 10, "another register");
    let consumed = w.mutations.iter().position(|(l, _)| matches!(l, CreditLeaf::Consumed { .. })).expect("a consumed leaf");
    let with = |change: &dyn Fn(&mut CreditWitness)| {
        let mut x = w.clone();
        change(&mut x);
        x
    };
    refused(&with(&|x| x.mutations.swap(0, 1)), &g, &d, &era(), 10, "the mutations out of key order");
    refused(
        &with(&|x| if let CreditLeaf::Consumed { consumer, .. } = &mut x.mutations[consumed].0 { consumer[0] ^= 1 }),
        &g, &d, &era(), 10, "consumed by another operation",
    );
    refused(&with(&|x| x.source.peer_position = 3), &g, &d, &era(), 10, "another source than the leaf records");
    refused(&with(&|x| x.source.credit_mutation_index = consumed as u32), &g, &d, &era(), 10, "the source funding the leaf");
    refused(&with(&|x| x.mutations[1 - consumed].1[0][0] ^= 1), &g, &d, &era(), 10, "a changed sibling");
    refused(&with(&|x| x.root[0] ^= 1), &g, &d, &era(), 10, "another root after");
    // A consumed leaf that was present before is no shape a credit decodes. Its pre-state byte follows its envelope:
    // in the first mutation after the witness's header (envelope, four roots, the count), in the second ahead of
    // its own 8,266 bytes and the 120-byte source list.
    let (bytes, _, _) = b_witness();
    let at = if consumed == 0 { 4 + 4 * 32 + 4 + 4 } else { bytes.len() - 120 - 8_266 + 4 };
    assert_eq!(bytes[at], 0, "the consumed leaf is absent before");
    let mut b = bytes.clone();
    b[at] = 1;
    assert!(credit_witness(&b).is_err(), "a consumed leaf with a pre-state decoded");
}
