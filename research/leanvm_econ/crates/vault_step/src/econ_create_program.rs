//! Research build: the creation step program (`guests/econ_create.py`, `es_create`): its source, its constants, a
//! creation's hint streams and the statement that is its public input.
//!
//! The statement is what the program proves of a creator's `CreateToken` step, from the step's facts as the reference
//! (`econ::create_step_unsigned`) derives them:
//! `H("DSM/economic-create-statement/v1", genesis ‖ device ‖ u64_be(position) ‖ root_prev ‖ root ‖ manifest_addr ‖
//! operation_digest ‖ policy_commit ‖ C_dsm+ ‖ substrate_sign_digest ‖ successor_addr ‖ authority_position ‖
//! authority_addr ‖ witness_addr ‖ u64_be(supply))`: the token created and its supply, which the creation's successor
//! fact names. The anchored policy is Core's to check (`verify_genesis_release`).
use crate::econ::{CreateRole, CreateStep, TAG_TOKEN_CREATION_KEY};
use crate::program::{Witness, byte_list, cells, digits_u128};
use crate::reference::{D32, h};
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/econ_create.py");
pub const TAG_CREATE_STATEMENT: &[u8] = b"DSM/economic-create-statement/v1";
/// The witness message cells the program holds (`CR_WCELLS`).
pub const WCELLS: usize = 1600;

/// The program's constants (without its placeholders) and its functions, for the node program.
pub fn parts() -> (String, String) {
    let (head, defs) = SOURCE.split_once("# ---- body ----").expect("the creation program's body");
    (head.to_string(), defs.to_string())
}

pub fn placeholders() -> BTreeMap<String, String> {
    assert_eq!(TAG_CREATE_STATEMENT.len(), 32, "the statement's offsets are fixed by its tag's length");
    assert_eq!(TAG_TOKEN_CREATION_KEY.len(), 34, "the record key's offsets are fixed by its tag's length");
    BTreeMap::from([
        ("CR_TAG_STATEMENT_PLACEHOLDER".to_string(), byte_list(TAG_CREATE_STATEMENT)),
        ("CR_TAG_CREATE_KEY_PLACEHOLDER".to_string(), byte_list(TAG_TOKEN_CREATION_KEY)),
    ])
}

/// What the program states of a creation, at the position after the state it advances.
pub fn create_statement(step: &CreateStep<'_>, root_prev: &D32) -> D32 {
    let (s, m) = (&step.successor, &step.manifest);
    h(
        TAG_CREATE_STATEMENT,
        &[
            &step.claim.genesis,
            &step.claim.device,
            &step.claim.position.to_be_bytes(),
            root_prev,
            &step.witness.root,
            &m.addr,
            &s.operation_digest,
            &step.witness.policy_commit,
            &s.c_dsm_plus,
            &step.sign_digest,
            &m.successor_addr,
            &m.authority_position,
            &m.authority_addr,
            &m.witness_addr,
            &step.supply.to_be_bytes(),
        ],
    )
}

/// The cells of the witness message (its tag, a zero byte, its bytes) as the program holds them: a zero cell, then
/// the bytes sixteen to a cell, zero to [`WCELLS`].
pub fn witness_cells(witness: &[u8]) -> Vec<F128> {
    let message = [crate::econ::TAG_TRANSITION_WITNESS, &[0], witness].concat();
    assert!(message.len() <= 16 * (WCELLS - 2), "a creation witness's longest shape");
    let mut out = vec![F128::new(0, 0)];
    out.extend(message.chunks(16).map(|c| {
        let mut b = [0u8; 16];
        b[..c.len()].copy_from_slice(c);
        crate::program::cell(&b)
    }));
    out.resize(WCELLS, F128::new(0, 0));
    out
}

/// A creation's hint streams, in the order the program pops them, and its public input.
pub fn create_hints(step: &CreateStep<'_>, position_prev: u64, root_prev: &D32, witness: &[u8]) -> (Witness, [F128; 2]) {
    let (s, m, w) = (&step.successor, &step.manifest, &step.witness);
    let mut streams: BTreeMap<&str, Vec<Vec<F128>>> = BTreeMap::new();
    let mut put = |name: &'static str, v: Vec<F128>| streams.entry(name).or_default().push(v);
    for value in [
        &step.claim.genesis,
        &step.claim.device,
        root_prev,
        &s.c_dsm_plus,
        &w.policy_commit,
        &m.authority_position,
        &m.authority_addr,
        &m.successor_addr,
        &m.witness_addr,
        &step.claim.storage_set_id,
        &s.operation_digest,
    ] {
        put("es_value", cells(value).to_vec());
    }
    for v in [position_prev, step.supply, w.fee_after, w.credit_before] {
        put("es_digits", digits_u128(u128::from(v), 16));
    }
    let bit = |b: bool| F128::from(u128::from(b));
    put("cr_fgone", vec![bit(w.fee_after == 0)]);
    put("cr_cnew", vec![bit(w.credit_before == 0)]);
    put(
        "cr_order",
        (0..3).flat_map(|k| (0..3).map(move |r| (k, r))).map(|(k, r)| bit(w.order[k] as usize == r)).collect(),
    );
    put("cr_wit", witness_cells(witness));
    let (g, d) = (&step.claim.genesis, &step.claim.device);
    let era = h(crate::econ::TAG_POLICY, &[&crate::econ::ERA_POLICY]);
    let key = |role: CreateRole| match role {
        CreateRole::Fee => crate::econ::balance_key(g, d, &era),
        CreateRole::Record => crate::econ::token_creation_key(g, d, &w.policy_commit),
        CreateRole::Credit => crate::econ::balance_key(g, d, &w.policy_commit),
    };
    put("es_meet", crate::econ_program::meet(&key(w.order[0]), &key(w.order[1])));
    put("es_meet", crate::econ_program::meet(&key(w.order[1]), &key(w.order[2])));
    let witness = streams.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    (witness, cells(&create_statement(step, root_prev)))
}

/// The standalone creation program: the step program's routines, the merge's (with the stream functions it reads),
/// this program's, and a main that fills the window tables, runs the step and publishes its statement's digest.
pub fn source() -> String {
    let econ = crate::econ_program::source();
    let (merge_consts, merge_defs) = crate::econ_final_program::parts();
    let (create_consts, create_defs) = parts();
    let (head, main) = econ.split_once("\ndef main():").expect("the step program's main");
    let _ = main;
    let head = head.replacen(
        "TWO_32 = 4294967296\n",
        &format!("TWO_32 = 4294967296\n{merge_consts}\n{create_consts}\n"),
        1,
    );
    format!(
        "{head}\n{merge_defs}\n{create_defs}\n\ndef main():\n    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB\n    \
         sx_tab_fill0(tabs)\n    sx_tab_fill123(tabs)\n    out = HeapBuf(29)\n    es_create(out)\n    pub = GEN ** 0\n    \
         pub[1] = out[GEN ** 10]\n    pub[GEN] = out[GEN ** 11]\n    return\n"
    )
}

pub fn all_placeholders() -> BTreeMap<String, String> {
    let mut p = crate::econ_program::econ_placeholders();
    p.extend(crate::econ_final_program::placeholders());
    p.extend(placeholders());
    p
}

pub fn program() -> Program {
    let ast = zkdsl_compiler::parse_with_replacements(&source(), &all_placeholders()).expect("the creation program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}
