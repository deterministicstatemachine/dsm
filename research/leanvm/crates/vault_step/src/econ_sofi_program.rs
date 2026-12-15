//! Research build: the SoFi step program (`guests/econ_sofi.py`, `es_sofi`): its source, its constants, a SoFi
//! step's hint streams and the statement that is its public input.
//!
//! The statement is what the program proves of a SoFi setup, market vault creation or escrow vault creation, from
//! the step's facts as the reference (`econ::sofi_step_unsigned`) derives them:
//! `H("DSM/economic-sofi-statement/v1", genesis ‖ device ‖ u64_be(position) ‖ root_prev ‖ root ‖ manifest_addr ‖
//! operation_digest ‖ head ‖ C_dsm+ ‖ substrate_sign_digest ‖ successor_addr ‖ authority_position ‖ authority_addr ‖
//! witness_addr)`, `head` the digest of the operation's head (`econ::TAG_SOFI_HEAD`), which the step's successor fact
//! names (`facts::sofi_successor`).
use crate::econ::{SofiKind, SofiLeaf, SofiStep};
use crate::program::{Witness, cells, digits_u128};
use crate::reference::{D32, h};
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/econ_sofi.py");
pub const TAG_SOFI_STATEMENT: &[u8] = b"DSM/economic-sofi-statement/v1";

/// The program's constants (without its placeholders) and its functions, for the node program.
pub fn parts() -> (String, String) {
    let (head, defs) = SOURCE.split_once("# ---- body ----").expect("the SoFi program's body");
    (head.to_string(), defs.to_string())
}

pub fn placeholders() -> BTreeMap<String, String> {
    use crate::econ as e;
    assert_eq!(TAG_SOFI_STATEMENT.len(), 30, "the statement's offsets are fixed by its tag's length");
    assert_eq!(e::TAG_SOFI_HEAD.len(), 35, "the head's offset is fixed by its tag's length");
    for (tag, n) in [
        (e::TAG_SOFI_SETUP_ID, 20),
        (e::TAG_SOFI_REL_GENESIS, 23),
        (e::TAG_SOFI_VAULT_ID, 20),
        (e::TAG_SOFI_VAULT_STATE_KEY, 27),
        (e::TAG_SOFI_VAULT_LEAF_STATE, 28),
        (e::NS_MARKET_POLICY, 27),
        (e::TAG_STORAGE_OBJECT, 18),
    ] {
        assert_eq!(tag.len(), n, "the program's offsets are fixed by its tags' lengths");
    }
    let list = crate::program::byte_list;
    BTreeMap::from([
        ("SF_TAG_STATEMENT_PLACEHOLDER".to_string(), list(TAG_SOFI_STATEMENT)),
        ("SF_TAG_HEAD_PLACEHOLDER".to_string(), list(e::TAG_SOFI_HEAD)),
        ("SF_TAG_SETUP_ID_PLACEHOLDER".to_string(), list(e::TAG_SOFI_SETUP_ID)),
        ("SF_TAG_REL_GENESIS_PLACEHOLDER".to_string(), list(e::TAG_SOFI_REL_GENESIS)),
        ("SF_TAG_REL_KEY_PLACEHOLDER".to_string(), list(e::TAG_SOFI_REL_KEY)),
        ("SF_TAG_VAULT_ID_PLACEHOLDER".to_string(), list(e::TAG_SOFI_VAULT_ID)),
        ("SF_TAG_STATE_KEY_PLACEHOLDER".to_string(), list(e::TAG_SOFI_VAULT_STATE_KEY)),
        ("SF_TAG_STATE_LEAF_PLACEHOLDER".to_string(), list(e::TAG_SOFI_VAULT_LEAF_STATE)),
        ("SF_TAG_CREATION_KEY_PLACEHOLDER".to_string(), list(e::TAG_SOFI_VAULT_CREATION_KEY)),
        ("SF_NS_MARKET_PLACEHOLDER".to_string(), list(e::NS_MARKET_POLICY)),
        ("SF_TAG_OBJECT_PLACEHOLDER".to_string(), list(e::TAG_STORAGE_OBJECT)),
    ])
}

/// What the program states of a SoFi step, at the position after the state it advances.
pub fn sofi_statement(step: &SofiStep<'_>, root_prev: &D32) -> D32 {
    let (s, m) = (&step.successor, &step.manifest);
    h(
        TAG_SOFI_STATEMENT,
        &[
            &step.claim.genesis,
            &step.claim.device,
            &step.claim.position.to_be_bytes(),
            root_prev,
            &step.witness.root,
            &m.addr,
            &s.operation_digest,
            &step.head,
            &s.c_dsm_plus,
            &step.sign_digest,
            &m.successor_addr,
            &m.authority_position,
            &m.authority_addr,
            &m.witness_addr,
        ],
    )
}

fn d32(bytes: &[u8]) -> D32 {
    bytes.try_into().expect("32 bytes")
}

/// The digits of bytes as the operation carries them (two a byte, the low one first).
fn byte_digits(bytes: &[u8]) -> Vec<F128> {
    let v = bytes.iter().rev().fold(0u128, |a, b| (a << 8) | u128::from(*b));
    digits_u128(v, 2 * bytes.len())
}

/// A SoFi step's hint streams, in the order the program pops them, and its public input.
pub fn sofi_hints(step: &SofiStep<'_>, position_prev: u64, root_prev: &D32, witness: &[u8]) -> (Witness, [F128; 2]) {
    let (s, m, w, se) = (&step.successor, &step.manifest, &step.witness, &step.semantic);
    let hb = step.head_bytes;
    let (g, d) = (&step.claim.genesis, &step.claim.device);
    let mut streams: BTreeMap<&str, Vec<Vec<F128>>> = BTreeMap::new();
    let mut put = |name: &'static str, v: Vec<F128>| streams.entry(name).or_default().push(v);
    let bit = |b: bool| F128::from(u128::from(b));
    put("sf_kind", vec![bit(se.kind == SofiKind::Setup), bit(se.kind == SofiKind::Vault), bit(se.kind == SofiKind::Escrow)]);
    let zero = [0u8; 32];
    let setup = se.kind == SofiKind::Setup;
    let escrow = se.kind == SofiKind::Escrow;
    let at = |from: usize, n: usize| -> &[u8] { &hb[from..from + n] };
    let (claim_ref, key0, key1) = if setup { (d32(at(113, 32)), d32(at(183, 32)), d32(at(215, 32))) } else { (zero, zero, zero) };
    let y = if escrow { d32(at(439, 32)) } else { zero };
    for value in [
        g,
        d,
        root_prev,
        &s.c_dsm_plus,
        &m.authority_position,
        &m.authority_addr,
        &m.successor_addr,
        &m.witness_addr,
        &step.claim.storage_set_id,
        &s.operation_digest,
        &se.token_a,
        &se.token_b,
        &se.vault_id,
        &claim_ref,
        &key0,
        &key1,
        &se.state.market_policy,
        &se.state.fee_policy,
        &se.state.release_policy,
        &se.state.storage_set_id,
        &y,
    ] {
        put("es_value", cells(value).to_vec());
    }
    // The funded balances after, by asset.
    let after = |asset: &D32| {
        w.mutations
            .iter()
            .find_map(|(leaf, _)| match leaf {
                SofiLeaf::Balance { asset: a, after, .. } if a == asset => Some(*after),
                _ => None,
            })
            .unwrap_or(0)
    };
    let (after_a, after_b) = if setup { (0, 0) } else { (after(&se.token_a), if escrow { 0 } else { after(&se.token_b) }) };
    for v in [position_prev, se.amount_a, se.amount_b, after_a, after_b, se.state.generation] {
        put("es_digits", digits_u128(u128::from(v), 16));
    }
    let four = |from: usize, on: bool| byte_digits(if on { at(from, 4) } else { &[0u8; 4] });
    put("es_digits", four(399, escrow));
    put("es_digits", four(547, se.kind == SofiKind::Vault));
    put("es_digits", four(403, escrow));
    // A balance after of zero is a leaf removed (for a leg a kind does not have, both are zero and never read).
    put("sf_gone", vec![bit(after_a == 0), bit(after_b == 0)]);
    put("sf_status", vec![bit(se.state.status == crate::econ::VAULT_STATUS_RETIRED)]);
    // The role of each place: 0 the debit of a, 1 the debit of b, 2 the record.
    let role = |leaf: &SofiLeaf| match leaf {
        SofiLeaf::Balance { asset, .. } if *asset == se.token_a && !setup => 0usize,
        SofiLeaf::Balance { .. } => 1,
        _ => 2,
    };
    let roles: Vec<usize> = w.mutations.iter().map(|(leaf, _)| role(leaf)).collect();
    put(
        "sf_order",
        (0..3).flat_map(|k| (0..3).map(move |r| (k, r))).map(|(k, r)| bit(roles.get(k) == Some(&r))).collect(),
    );
    put("sf_wit", crate::econ_create_program::witness_cells(witness));
    let record_key = if setup {
        crate::econ::sofi_rel_key(g, d, &se.vault_id)
    } else {
        crate::econ::sofi_vault_creation_key(g, d, &se.vault_id)
    };
    let key = |r: usize| match r {
        0 => crate::econ::balance_key(g, d, &se.token_a),
        1 => crate::econ::balance_key(g, d, &se.token_b),
        _ => record_key,
    };
    if se.kind == SofiKind::Vault {
        put("es_meet", crate::econ_program::meet(&se.token_a, &se.token_b));
    }
    for k in 1..roles.len() {
        put("es_meet", crate::econ_program::meet(&key(roles[k - 1]), &key(roles[k])));
    }
    let witness = streams.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    (witness, cells(&sofi_statement(step, root_prev)))
}

/// The standalone SoFi program: the step program's routines, the merge's (with the stream functions it reads), the
/// creation program's, this program's, and a main that fills the window tables, runs the step and publishes its
/// statement's digest.
pub fn source() -> String {
    let econ = crate::econ_program::source();
    let (merge_consts, merge_defs) = crate::econ_final_program::parts();
    let (create_consts, create_defs) = crate::econ_create_program::parts();
    let (sofi_consts, sofi_defs) = parts();
    let (head, _) = econ.split_once("\ndef main():").expect("the step program's main");
    let head = head.replacen(
        "TWO_32 = 4294967296\n",
        &format!("TWO_32 = 4294967296\n{merge_consts}\n{create_consts}\n{sofi_consts}\n"),
        1,
    );
    format!(
        "{head}\n{merge_defs}\n{create_defs}\n{sofi_defs}\n\ndef main():\n    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB\n    \
         sx_tab_fill0(tabs)\n    sx_tab_fill123(tabs)\n    out = HeapBuf(29)\n    es_sofi(out)\n    pub = GEN ** 0\n    \
         pub[1] = out[GEN ** 10]\n    pub[GEN] = out[GEN ** 11]\n    return\n"
    )
}

pub fn all_placeholders() -> BTreeMap<String, String> {
    let mut p = crate::econ_create_program::all_placeholders();
    p.extend(placeholders());
    p
}

pub fn program() -> Program {
    let ast = zkdsl_compiler::parse_with_replacements(&source(), &all_placeholders()).expect("the SoFi program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}
