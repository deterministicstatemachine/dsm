//! The economic step program (`guests/econ_step.py`), compiled with the vault program's value, integer and hashing
//! routines: its source, its constants, a step's hint streams and the statement that is its public input.
//!
//! The statement is what the program proves of a payer's transfer step, from the step's facts as the reference
//! (`econ::debit_step_unsigned`) derives them:
//! `H("DSM/economic-debit-statement/v1", genesis ‖ device ‖ u64_be(position) ‖ root_prev ‖ root ‖ manifest_addr ‖
//! operation_digest ‖ cleared_operation_digest ‖ C_dsm+ ‖ substrate_sign_digest ‖ successor_addr ‖
//! authority_position ‖ authority_addr ‖ witness_addr ‖ to_device ‖ to_genesis ‖ u64_be(amount))`.

use crate::econ::{FaucetStep, 
    CLASS_MUTATION, CLASS_WITNESS, DebitStep, ERA_POLICY, TAG_ACTIVATION, TAG_ADMISSION_MANIFEST, TAG_BALANCE_KEY,
    TAG_LEAF_STATE, TAG_OPERATION_DIGEST, TAG_OPERATION_ID, TAG_SUBSTRATE_SIGN, TAG_TRANSITION_WITNESS,
};
use crate::program::{byte_list, cells, digits_u128, gp, literal, placeholders};
use crate::reference::{D32, h};
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const ECON_SOURCE: &str = include_str!("../../../guests/econ_step.py");
pub const TAG_DEBIT_STATEMENT: &[u8] = b"DSM/economic-debit-statement/v1";
/// Research build: what the program states of a faucet claim at position 1.
pub const TAG_FAUCET_STATEMENT: &[u8] = b"DSM/economic-faucet-statement/v1";

/// The program's source: the vault program's constants, the step's, the vault program's routines up to its
/// variable-length hashing, then the step.
pub fn source() -> String {
    let vault = crate::program::SOURCE;
    let tables = "# ======================================================================== tables";
    let (vault_head, vault_rest) = vault.split_once(tables).expect("the vault program's tables");
    let vault_defs = &vault_rest[..vault_rest
        .find("def length_split(")
        .expect("the vault program's lengths")];
    let (econ_head, econ_defs, econ_main) = econ_parts();
    format!("{vault_head}{econ_head}\n{tables}{vault_defs}\n{econ_defs}{econ_main}")
}

/// The step program's three parts: its constants (without the import), its functions, its standalone `main`.
pub fn econ_parts() -> (String, &'static str, &'static str) {
    let (head, rest) = ECON_SOURCE.split_once("# ---- body ----").expect("the step's body");
    let (defs, main) = rest.split_once("# ---- main ----").expect("the step's main");
    (head.replace("from snark_lib import *\n", ""), defs, main)
}

/// The step program's own constants, without the vault program's: what the node program adds for it.
pub fn es_placeholders() -> BTreeMap<String, String> {
    let all = econ_placeholders();
    let vault = placeholders();
    all.into_iter().filter(|(k, _)| !vault.contains_key(k)).collect()
}

/// The byte offsets the program writes at are fixed by the tags' lengths.
fn layout_holds() {
    for (tag, len) in [
        (TAG_OPERATION_DIGEST, 36),
        (TAG_BALANCE_KEY, 27),
        (TAG_LEAF_STATE, 26),
        (TAG_ADMISSION_MANIFEST, 34),
        (TAG_SUBSTRATE_SIGN, 30),
        (TAG_DEBIT_STATEMENT, 31),
        (TAG_FAUCET_STATEMENT, 32),
        (TAG_ACTIVATION, 32),
        (TAG_OPERATION_ID, 32),
        (TAG_TRANSITION_WITNESS, 34),
    ] {
        assert_eq!(tag.len(), len, "{}", String::from_utf8_lossy(tag));
    }
    for t in 0..8 {
        assert_eq!(gp(8 * t).inv() * gp(8 * t), F128::from(1u128), "x^(-8t) is x^(8t)'s inverse");
    }
}

pub fn econ_placeholders() -> BTreeMap<String, String> {
    layout_holds();
    let mut p = placeholders();
    for (k, v) in [
        ("ES_TAG_OP_DIGEST_PLACEHOLDER", byte_list(TAG_OPERATION_DIGEST)),
        ("ES_TAG_BALANCE_KEY_PLACEHOLDER", byte_list(TAG_BALANCE_KEY)),
        ("ES_TAG_LEAF_STATE_PLACEHOLDER", byte_list(TAG_LEAF_STATE)),
        ("ES_TAG_MANIFEST_PLACEHOLDER", byte_list(TAG_ADMISSION_MANIFEST)),
        ("ES_TAG_SUBSTRATE_PLACEHOLDER", byte_list(TAG_SUBSTRATE_SIGN)),
        ("ES_TAG_STATEMENT_PLACEHOLDER", byte_list(TAG_DEBIT_STATEMENT)),
        ("ES_TAG_ACTIVATION_PLACEHOLDER", byte_list(TAG_ACTIVATION)),
        ("ES_EMPTY_ROOT_PLACEHOLDER", byte_list(&crate::econ::empty_root())),
        ("ES_POLICY_PLACEHOLDER", byte_list(&ERA_POLICY)),
        ("ES_TAG_OPID_PLACEHOLDER", byte_list(TAG_OPERATION_ID)),
        (
            "ES_XINV_PLACEHOLDER",
            format!("[{}]", (0..8).map(|t| literal(gp(8 * t).inv())).collect::<Vec<_>>().join(", ")),
        ),
        ("ES_TAG_WITNESS_PLACEHOLDER", byte_list(TAG_TRANSITION_WITNESS)),
        ("ES_W_ENV_PLACEHOLDER", byte_list(&[CLASS_WITNESS.to_be_bytes(), 2u16.to_be_bytes()].concat())),
        (
            "ES_W_MID_PLACEHOLDER",
            byte_list(&[&1u32.to_be_bytes()[..], &CLASS_MUTATION.to_be_bytes(), &1u16.to_be_bytes(), &[1]].concat()),
        ),
        ("ES_TAG_FAUCET_PLACEHOLDER", byte_list(TAG_FAUCET_STATEMENT)),
        (
            "ES_W_MID_CREDIT_PLACEHOLDER",
            byte_list(&[&1u32.to_be_bytes()[..], &CLASS_MUTATION.to_be_bytes(), &1u16.to_be_bytes(), &[0, 1]].concat()),
        ),
        ("ES_RESERVE_ID_PLACEHOLDER", byte_list(&crate::econ::era_reserve_id(crate::facts::NETWORK))),
        ("ES_PAYOUT_PLACEHOLDER", byte_list(&crate::econ::ERA_FAUCET_PAYOUT.to_be_bytes())),
        (
            "ES_COMMIT_PLACEHOLDER",
            byte_list(&h(crate::econ::TAG_POLICY, &[&ERA_POLICY])),
        ),
    ] {
        p.insert(k.to_string(), v);
    }
    p
}

pub fn econ_program() -> Program {
    let src = source();
    let ast = zkdsl_compiler::parse_with_replacements(&src, &econ_placeholders()).expect("the step program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// What the program states of a step, from the state before it.
pub fn debit_statement(step: &DebitStep<'_>, position_prev: u64, root_prev: &D32) -> D32 {
    let s = &step.successor;
    let m = &step.manifest;
    let position = (position_prev + 1).to_be_bytes();
    let amount = s.amount.to_be_bytes();
    h(
        TAG_DEBIT_STATEMENT,
        &[
            &step.claim.genesis,
            &step.claim.device,
            &position,
            root_prev,
            &step.witness.root,
            &m.addr,
            &s.operation_digest,
            &s.cleared_operation_digest,
            &s.c_dsm_plus,
            &s.sign_digest,
            &m.successor_addr,
            &m.authority_position,
            &m.authority_addr,
            &m.witness_addr,
            &s.to_device,
            &s.to_genesis,
            &amount,
        ],
    )
}

pub type Witness = Vec<(String, Vec<Vec<F128>>)>;

/// A step's hint streams, in the order the program pops them, and its public input. The network A46 names is the
/// register's storage set, the one the claim names; a step from position 0 is the first, from the activation root.
pub fn econ_hints(step: &DebitStep<'_>, position_prev: u64, root_prev: &D32) -> (Witness, [F128; 2]) {
    let s = &step.successor;
    let m = &step.manifest;
    let w = &step.witness;
    let mut streams: BTreeMap<&str, Vec<Vec<F128>>> = BTreeMap::new();
    let mut put = |name: &'static str, v: Vec<F128>| streams.entry(name).or_default().push(v);
    put("es_kind", vec![F128::from(0u128)]);
    for value in [
        &step.claim.genesis,
        &step.claim.device,
        root_prev,
        &s.c_dsm_plus,
        &s.to_device,
        &s.to_genesis,
        &s.terms_commitment,
        &m.authority_position,
        &m.authority_addr,
        &m.successor_addr,
        &m.witness_addr,
        &step.claim.storage_set_id,
        &s.operation_digest,
    ] {
        put("es_value", cells(value).to_vec());
    }
    for v in [position_prev, s.amount, s.locked, w.after] {
        put("es_digits", digits_u128(u128::from(v), 16));
    }
    let bit = |b: bool| F128::from(u128::from(b));
    put("es_gone", vec![bit(w.after == 0)]);
    put("es_side", vec![bit(s.to_device[..16] != step.claim.device[..16])]);
    put("es_act", vec![bit(position_prev == 0)]);
    put("es_path", w.siblings.iter().flat_map(cells).collect());
    let witness = streams.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    (witness, cells(&debit_statement(step, position_prev, root_prev)))
}

/// Research build: what the program states of the faucet claim at position 1.
pub fn faucet_statement(step: &FaucetStep<'_>) -> D32 {
    let (s, m) = (&step.successor, &step.manifest);
    h(
        TAG_FAUCET_STATEMENT,
        &[
            &step.claim.genesis,
            &step.claim.device,
            &1u64.to_be_bytes(),
            &crate::econ::empty_root(),
            &step.witness.root,
            &m.addr,
            &s.operation_digest,
            &s.c_dsm_plus,
            &s.sign_digest,
            &m.successor_addr,
            &m.authority_position,
            &m.authority_addr,
            &m.witness_addr,
            &step.witness.source.generation.to_be_bytes(),
            &step.witness.source.release_addr,
        ],
    )
}

/// Research build: the faucet claim's hint streams and public input.
pub fn faucet_hints(step: &FaucetStep<'_>) -> (Witness, [F128; 2]) {
    let (s, m, w) = (&step.successor, &step.manifest, &step.witness);
    let mut streams: BTreeMap<&str, Vec<Vec<F128>>> = BTreeMap::new();
    let mut put = |name: &'static str, v: Vec<F128>| streams.entry(name).or_default().push(v);
    put("es_kind", vec![F128::from(1u128)]);
    for value in [
        &step.claim.genesis,
        &step.claim.device,
        &crate::econ::empty_root(),
        &s.c_dsm_plus,
        &m.authority_position,
        &m.authority_addr,
        &m.successor_addr,
        &m.witness_addr,
        &step.claim.storage_set_id,
        &s.operation_digest,
        &w.source.release_addr,
    ] {
        put("es_value", cells(value).to_vec());
    }
    for v in [0, w.source.generation] {
        put("es_digits", digits_u128(u128::from(v), 16));
    }
    put("es_path", w.siblings.iter().flat_map(cells).collect());
    let witness = streams.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    (witness, cells(&faucet_statement(step)))
}
