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
/// Research build: what the program states of a credit of a peer's debit.
pub const TAG_CREDIT_STATEMENT: &[u8] = b"DSM/economic-credit-statement/v1";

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
        ("EK_EMPTY0_PLACEHOLDER", literal(cells(&crate::ek::KeyTree::default().commitment())[0])),
        ("EK_EMPTY1_PLACEHOLDER", literal(cells(&crate::ek::KeyTree::default().commitment())[1])),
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
        ("ES_TAG_CREDIT_PLACEHOLDER", byte_list(TAG_CREDIT_STATEMENT)),
        ("ES_TAG_SOURCE_PLACEHOLDER", byte_list(crate::econ::TAG_SOURCE_PEER_DEBIT)),
        ("ES_TAG_CONSUMED_KEY_PLACEHOLDER", byte_list(crate::econ::TAG_CONSUMED_SOURCE_KEY)),
        ("ES_DEF_PLACEHOLDER", list(default_cells().iter().map(|b| crate::program::cell(b)))),
        ("EK_TAG_LEAF_PLACEHOLDER", literal(crate::program::cell(&[&crate::ek::TAG_KEY_LEAF[..], &[0]].concat()))),
        ("EK_TAG_SMT_PLACEHOLDER", byte_list(crate::ek::TAG_SMT_KEY)),
        ("EK_TAG_CERT_PLACEHOLDER", byte_list(crate::ek::TAG_EK_CERT)),
        ("EK_TAG_BIND_PLACEHOLDER", byte_list(crate::acceptance::TAG_RECEIPT_BIND_SESSION)),
        ("EK_TAG_BCAN_PLACEHOLDER", byte_list(crate::acceptance::TAG_RECEIPT_B_CANONICAL)),
        ("EK_KSYNC0_PLACEHOLDER", literal(cells(&h(crate::credit_facts::TAG_EK_SYNC_FACT, &[]))[0])),
        ("EK_KSYNC1_PLACEHOLDER", literal(cells(&h(crate::credit_facts::TAG_EK_SYNC_FACT, &[]))[1])),
        ("EK_KACC0_PLACEHOLDER", literal(cells(&h(crate::credit_facts::TAG_ACCEPTANCE_FACT, &[]))[0])),
        ("EK_KACC1_PLACEHOLDER", literal(cells(&h(crate::credit_facts::TAG_ACCEPTANCE_FACT, &[]))[1])),
        ("EK_L0_0_PLACEHOLDER", literal(cells(&crate::facts::empty())[0])),
        ("EK_L0_1_PLACEHOLDER", literal(cells(&crate::facts::empty())[1])),
        (
            "ES_COMMIT_PLACEHOLDER",
            byte_list(&h(crate::econ::TAG_POLICY, &[&ERA_POLICY])),
        ),
    ] {
        p.insert(k.to_string(), v);
    }
    // A credit's default siblings, cut as each witness shape places them (`es_cut`): the first c bytes ending a cell,
    // the rest beginning the next.
    for c in CREDIT_CUTS {
        let cut = |f: bool| {
            list(default_cells().iter().map(|b| {
                let mut out = [0u8; 16];
                if f { out[16 - c..].copy_from_slice(&b[..c]) } else { out[..16 - c].copy_from_slice(&b[c..]) }
                crate::program::cell(&out)
            }))
        };
        p.insert(format!("ES_DF{c}_PLACEHOLDER"), cut(true));
        p.insert(format!("ES_DR{c}_PLACEHOLDER"), cut(false));
    }
    p
}

/// Where the credit witness's four shapes cut their sibling cells: 16 less each list's byte offset within a cell.
pub const CREDIT_CUTS: [usize; 5] = [3, 7, 9, 11, 13];

/// The 512 cells of the default node at each height, deepest first, as a witness lists siblings.
fn default_cells() -> Vec<[u8; 16]> {
    (0..crate::reference::HEIGHT)
        .flat_map(|i| {
            let d = crate::reference::default_node(i);
            [d[..16].try_into().expect("16 bytes"), d[16..].try_into().expect("16 bytes")]
        })
        .collect()
}

fn list(cells: impl Iterator<Item = F128>) -> String {
    format!("[{}]", cells.map(literal).collect::<Vec<_>>().join(", "))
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

/// The `es_keys` hint of a register with no EK keys taken in (the first step's). The node replaces it with its
/// parent carry's keys.
pub fn no_keys() -> Vec<F128> {
    cells(&crate::ek::KeyTree::default().commitment()).to_vec()
}

/// A step's hint streams, in the order the program pops them, and its public input. The network A46 names is the
/// register's storage set, the one the claim names; a step from position 0 is the first, from the activation root.
pub fn econ_hints(step: &DebitStep<'_>, position_prev: u64, root_prev: &D32) -> (Witness, [F128; 2]) {
    let s = &step.successor;
    let m = &step.manifest;
    let w = &step.witness;
    let mut streams: BTreeMap<&str, Vec<Vec<F128>>> = BTreeMap::new();
    let mut put = |name: &'static str, v: Vec<F128>| streams.entry(name).or_default().push(v);
    put("es_credit", vec![F128::from(0u128)]);
    put("es_kind", vec![F128::from(0u128)]);
    put("es_keys", no_keys());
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
    put("es_pol", vec![bit(s.authority_policy.is_some())]);
    if let Some((id, anchors)) = &s.authority_policy {
        put("es_value", cells(id).to_vec());
        put("es_value", cells(anchors).to_vec());
    }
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
    put("es_credit", vec![F128::from(0u128)]);
    put("es_kind", vec![F128::from(1u128)]);
    put("es_keys", no_keys());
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

// ── A peer credit (research build) ───────────────────────────────────────────

/// What a credit's step is made of: the device's register before, its successor's C, its manifest (the acceptance
/// evidence its one provenance entry), its witness, and the payer's debit step whose carry holds the payer's terms.
#[derive(Clone)]
pub struct CreditInputs<'a> {
    pub genesis: D32,
    pub device: D32,
    pub storage_set_id: D32,
    pub position_prev: u64,
    pub root_prev: D32,
    pub c_dsm_plus: D32,
    pub manifest: crate::econ::Manifest,
    pub acceptance_addr: D32,
    pub witness: crate::econ::CreditWitness,
    pub amount: u64,
    pub payer: &'a DebitStep<'a>,
    pub payer_position_prev: u64,
    pub payer_root_prev: D32,
    /// The acceptance's part: the steps taken in first, the EK openings and appends (`credit_facts`).
    pub keys: crate::credit_facts::CreditKeys,
    /// The register's authority, as its authority evidence proves it (what the merge's authority fact names).
    pub authority: crate::econ::Authority,
}

/// The credit's acceptance part, as the step proves it.
pub fn credit_part(c: &CreditInputs<'_>) -> Result<crate::credit_facts::CreditPart, crate::econ::Refused> {
    let s = &c.payer.successor;
    c.keys.part(&payer_carry(c), &c.device, &s.cleared_operation_digest, &s.c_dsm_plus, &c.c_dsm_plus)
}

/// The payer's register at its debit, as the credit's source names it.
pub fn payer_carry(c: &CreditInputs<'_>) -> crate::credit_facts::PayerCarry {
    let src = &c.witness.source;
    crate::credit_facts::PayerCarry { genesis: src.peer_genesis, device: src.peer_devid, position: src.peer_position }
}

/// The device's signing digest for its successor (`substrate_sign_digest`).
pub fn credit_sign_digest(c: &CreditInputs<'_>) -> D32 {
    h(crate::econ::TAG_SUBSTRATE_SIGN, &[&c.genesis, &c.device, &c.c_dsm_plus, &c.witness.operation_digest])
}

/// Research build: what the program states of a credit.
pub fn credit_statement(c: &CreditInputs<'_>) -> D32 {
    let (m, w, s) = (&c.manifest, &c.witness, &c.payer.successor);
    h(
        TAG_CREDIT_STATEMENT,
        &[
            &c.genesis,
            &c.device,
            &(c.position_prev + 1).to_be_bytes(),
            &c.root_prev,
            &w.root,
            &m.addr,
            &w.operation_digest,
            &c.c_dsm_plus,
            &credit_sign_digest(c),
            &m.successor_addr,
            &m.authority_position,
            &m.authority_addr,
            &m.witness_addr,
            &debit_statement(c.payer, c.payer_position_prev, &c.payer_root_prev),
            &s.cleared_operation_digest,
            &s.c_dsm_plus,
            &c.acceptance_addr,
            &c.amount.to_be_bytes(),
            &c.keys.stated(&payer_carry(c), &c.device),
        ],
    )
}

/// The one-hot over fold order (entry i is level 255 - i) at the first level where `first` and `second` differ.
fn meet(first: &D32, second: &D32) -> Vec<F128> {
    use crate::reference::{HEIGHT, get_bit};
    let level = (0..HEIGHT).find(|&l| get_bit(first, l) != get_bit(second, l)).expect("two distinct keys");
    (0..HEIGHT).map(|i| F128::from(u128::from(i == HEIGHT - 1 - level))).collect()
}

/// A credit's hint streams, in the order the program pops them, and its public input.
pub fn credit_hints(c: &CreditInputs<'_>) -> (Witness, [F128; 2]) {
    use crate::econ::CreditLeaf;
    let (m, w, p) = (&c.manifest, &c.witness, c.payer);
    let mut streams: BTreeMap<&str, Vec<Vec<F128>>> = BTreeMap::new();
    let mut put = |name: &'static str, v: Vec<F128>| streams.entry(name).or_default().push(v);
    put("es_credit", vec![F128::from(1u128)]);
    put("es_keys", cells(&c.keys.own).to_vec());
    let src = &w.source;
    for value in [
        &c.genesis,
        &c.device,
        &c.root_prev,
        &c.c_dsm_plus,
        &m.authority_position,
        &m.authority_addr,
        &m.successor_addr,
        &m.witness_addr,
        &c.storage_set_id,
        &w.operation_digest,
        &c.acceptance_addr,
        &src.peer_genesis,
        &src.peer_devid,
        &c.payer_root_prev,
        &p.witness.root,
        &p.manifest.addr,
        &p.successor.operation_digest,
        &p.successor.cleared_operation_digest,
        &p.successor.c_dsm_plus,
        &p.successor.sign_digest,
        &p.manifest.successor_addr,
        &p.manifest.authority_position,
        &p.manifest.authority_addr,
        &p.manifest.witness_addr,
    ] {
        put("es_value", cells(value).to_vec());
    }
    let consumed = w.mutations.iter().position(|(l, _)| matches!(l, CreditLeaf::Consumed { .. })).expect("a consumed leaf");
    let (balance_leaf, balance_siblings) = &w.mutations[1 - consumed];
    let before = match balance_leaf {
        CreditLeaf::Balance { before, .. } => *before,
        CreditLeaf::Consumed { .. } => panic!("two consumed leaves"),
    };
    for v in [c.position_prev, src.peer_position, c.amount, before] {
        put("es_digits", digits_u128(u128::from(v), 16));
    }
    let bit = |b: bool| F128::from(u128::from(b));
    put("es_act", vec![bit(c.position_prev == 0)]);
    put("es_cfirst", vec![bit(consumed == 0)]);
    put("es_present", vec![bit(before != 0)]);
    put("es_path_c", w.mutations[consumed].1.iter().flat_map(cells).collect());
    put("es_path_b", balance_siblings.iter().flat_map(cells).collect());
    let defaults = default_cells();
    let flags = |siblings: &[D32]| -> Vec<F128> {
        siblings
            .iter()
            .flat_map(|s| [&s[..16], &s[16..]])
            .zip(&defaults)
            .map(|(c, d)| F128::from(u128::from(c == &d[..])))
            .collect()
    };
    put("es_def_c", flags(&w.mutations[consumed].1));
    put("es_def_b", flags(balance_siblings));
    let source_id = crate::econ::peer_debit_source_id(src);
    let kc = crate::econ::consumed_source_key(&c.genesis, &c.device, &source_id);
    let kb = crate::econ::balance_key(&c.genesis, &c.device, &h(crate::econ::TAG_POLICY, &[&crate::econ::ERA_POLICY]));
    let (first, second) = if consumed == 0 { (kc, kb) } else { (kb, kc) };
    put("es_meet", meet(&first, &second));
    credit_key_hints(c, &mut put);
    let witness = streams.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    (witness, cells(&credit_statement(c)))
}

fn bits32(v: u64) -> Vec<F128> {
    (0..32).map(|l| F128::from(u128::from((v >> l) & 1 == 1))).collect()
}

/// The credit's key streams, in the order `es_credit_keys` pops them.
fn credit_key_hints(c: &CreditInputs<'_>, put: &mut impl FnMut(&'static str, Vec<F128>)) {
    let k = &c.keys;
    let f = &k.fact;
    let bit = |b: bool| vec![F128::from(u128::from(b))];
    let values: Vec<F128> = [
        &k.ak_a[..32],
        &k.ak_a[32..],
        &k.ak_b[..32],
        &k.ak_b[32..],
        &k.payer[..],
        &f.b_parent[..],
        &f.parent_tip[..],
        &f.commitment[..],
        &f.ek_pk_a[..32],
        &f.ek_pk_a[32..],
        &f.ek_pk_b[..32],
        &f.ek_pk_b[32..],
        &f.a_prior.unwrap_or_default()[..],
        &f.b_prior.unwrap_or_default()[..],
        &f.a_step[..],
        &f.b_step[..],
    ]
    .iter()
    .flat_map(|v| cells(&<D32>::try_from(*v).expect("32 bytes")))
    .collect();
    put("ek_vals", values);
    put("ek_a_has", bit(f.a_prior.is_some()));
    put("ek_b_has", bit(f.b_prior.is_some()));
    let (pd, dv) = (&c.witness.source.peer_devid, &c.device);
    put("ek_lo", bit(pd < dv));
    let (lo, hi) = if pd < dv { (pd, dv) } else { (dv, pd) };
    put("ek_meet", meet(lo, hi));
    put("ek_syncs", vec![gp(k.syncs.len() as u64)]);
    for s in &k.syncs {
        put("ek_side", bit(s.payer));
        put("ek_sync", [cells(&s.addr), cells(&s.after)].concat());
    }
    put("ek_bits", bits32(k.count));
    for o in [&k.open_a, &k.open_b].into_iter().flatten() {
        put("ek_where", bit(o.keys == crate::credit_facts::Keys::Payer));
        put("ek_key", [cells(&<D32>::try_from(&o.key[..32]).expect("32")), cells(&<D32>::try_from(&o.key[32..]).expect("32"))].concat());
        put("ek_bits", bits32(o.index));
        put("ek_bits", bits32(o.count));
        put("ek_sib", o.siblings.iter().flat_map(cells).collect());
    }
    put("ek_sib", k.appends.a.iter().flat_map(cells).collect());
    put("ek_sib", k.appends.b.iter().flat_map(cells).collect());
}

/// The credit vector's keys: B's register before the credit holds none (it is at its first step); its two ESTABLISH
/// steps (A's, then B's, each its relationship's first, under its AK) are taken in, then each predecessor is opened
/// in those keys and both new steps appended. The payer's keys are its register's, which took in none.
pub fn credit_vector_keys(
    f: &BTreeMap<&str, &[u8]>,
    acceptance_addr: &D32,
    payer_device: &D32,
    payer_ak: &[u8; crate::spx::PK_BYTES],
    device: &D32,
    ak: &[u8; crate::spx::PK_BYTES],
) -> Result<crate::credit_facts::CreditKeys, crate::econ::Refused> {
    use crate::credit_facts::{AcceptanceFact, Appends, CreditKeys, Keys, Opened, Signers, Sync};
    const WHAT: &str = "the vector's EK steps do not stand on its AKs";
    let bundle = credit_vector_object(f, "DSM/peer-transfer-acceptance/v1", acceptance_addr)?;
    let acc = crate::acceptance::acceptance(bundle)?;
    let rel = crate::ek::relationship(payer_device, device);
    let n = f.get("objects").and_then(|b| <[u8; 8]>::try_from(*b).ok()).map(u64::from_be_bytes).ok_or(crate::econ::Refused(WHAT))?;
    let mut steps = Vec::new();
    for i in 0..n {
        if f.get(format!("obj{i}_ns").as_str()) == Some(&&b"DSM/ek-cert-step/v1"[..]) {
            let bytes = f.get(format!("obj{i}_bytes").as_str()).copied().ok_or(crate::econ::Refused(WHAT))?;
            let s = crate::ek::step(bytes)?;
            let payer = crate::spx::verifies(payer_ak, &crate::ek::cert_hash(&s.ek_pk, &s.h_n), s.cert);
            if !payer && !crate::spx::verifies(ak, &crate::ek::cert_hash(&s.ek_pk, &s.h_n), s.cert) {
                return Err(crate::econ::Refused(WHAT));
            }
            steps.push((payer, s));
        }
    }
    steps.sort_by_key(|(payer, _)| !*payer);
    let mut tree = crate::ek::KeyTree::default();
    let own = tree.commitment();
    let mut syncs = Vec::new();
    for (payer, s) in &steps {
        let signer = if *payer { payer_device } else { device };
        tree.append(signer, &rel, &s.addr, &s.ek_pk);
        syncs.push(Sync { payer: *payer, addr: s.addr, after: tree.commitment() });
    }
    let count = tree.count();
    let open = |signer: &D32, prior: Option<D32>| -> Result<Option<Opened>, crate::econ::Refused> {
        prior
            .map(|p| {
                let (index, key) = tree.find(signer, &rel, &p).ok_or(crate::econ::Refused(WHAT))?;
                Ok(Opened { keys: Keys::Own, count, index, key, siblings: tree.siblings(index) })
            })
            .transpose()
    };
    let open_a = open(payer_device, acc.a_prior)?;
    let open_b = open(device, acc.b_prior)?;
    let key = |o: &Option<Opened>, ak: &[u8; crate::spx::PK_BYTES]| o.as_ref().map_or(*ak, |o| o.key);
    let signers = Signers { sender_ak: *payer_ak, prev_a: key(&open_a, payer_ak), prev_b: key(&open_b, ak) };
    let fact = AcceptanceFact::of(&acc, &signers);
    let a = tree.siblings(count);
    let mut grown = tree.clone();
    grown.append(payer_device, &rel, &fact.a_step, &fact.ek_pk_a);
    let b = grown.siblings(count + 1);
    Ok(CreditKeys {
        fact,
        ak_a: *payer_ak,
        ak_b: *ak,
        own,
        payer: crate::ek::KeyTree::default().commitment(),
        syncs,
        count,
        open_a,
        open_b,
        appends: Appends { a, b },
    })
}

// ── The credit vector (`economic_credit.bin`) as program inputs ──────────────

fn vector_d32(f: &BTreeMap<&str, &[u8]>, name: &'static str) -> Result<D32, crate::econ::Refused> {
    f.get(name).and_then(|b| <D32>::try_from(*b).ok()).ok_or(crate::econ::Refused(name))
}

/// The object of namespace `ns` at `addr` among those Core's check of the credit read.
pub fn credit_vector_object<'a>(f: &BTreeMap<&str, &'a [u8]>, ns: &str, addr: &D32) -> Result<&'a [u8], crate::econ::Refused> {
    const WHAT: &str = "the vector holds no such object";
    let n = f.get("objects").and_then(|b| <[u8; 8]>::try_from(*b).ok()).map(u64::from_be_bytes).ok_or(crate::econ::Refused(WHAT))?;
    (0..n)
        .find(|i| {
            f.get(format!("obj{i}_ns").as_str()) == Some(&ns.as_bytes())
                && f.get(format!("obj{i}_addr").as_str()) == Some(&&addr[..])
        })
        .and_then(|i| f.get(format!("obj{i}_bytes").as_str()).copied())
        .ok_or(crate::econ::Refused(WHAT))
}

const NS_MANIFEST: &str = "DSM/economic-admission-manifest/v1";
const NS_WITNESS: &str = "DSM/economic-transition-witness/v1";
const NS_SUCCESSOR: &str = "DSM/economic-dsm-successor-evidence/v1";
const NS_AUTHORITY: &str = "DSM/economic-authority-evidence/v1";

/// The payer's debit at 2, as the debit reference reads it.
pub fn credit_vector_payer<'a>(f: &BTreeMap<&str, &'a [u8]>) -> Result<crate::econ::StepInputs<'a>, crate::econ::Refused> {
    let claim_bytes = f.get("a_claim_2").copied().ok_or(crate::econ::Refused("a_claim_2"))?;
    let (claim, _) = crate::econ::claim(claim_bytes)?;
    let manifest_bytes = credit_vector_object(f, NS_MANIFEST, &claim.manifest_addr)?;
    let m = crate::econ::manifest(manifest_bytes)?;
    Ok(crate::econ::StepInputs {
        network: f.get("network").copied().ok_or(crate::econ::Refused("network"))?,
        storage_set_id: claim.storage_set_id,
        genesis: vector_d32(f, "a_genesis")?,
        device: vector_d32(f, "a_device")?,
        position_prev: 1,
        root_prev: vector_d32(f, "a_root_1")?,
        claim: claim_bytes,
        manifest: manifest_bytes,
        witness: credit_vector_object(f, NS_WITNESS, &m.witness_addr)?,
        successor: credit_vector_object(f, NS_SUCCESSOR, &m.successor_addr)?,
        authority: credit_vector_object(f, NS_AUTHORITY, &m.authority_addr)?,
    })
}

/// The payee's credit at 1 and its program inputs, the payer's debit `payer`.
/// The credit vector's bundle signers: the payer's AK and each side's EK predecessor, as the credit names them.
pub fn credit_vector_signers(f: &BTreeMap<&str, &[u8]>) -> Result<crate::credit_facts::Signers, crate::econ::Refused> {
    let a = credit_vector_payer(f)?;
    let payer = crate::econ::debit_step_unsigned(&a)?;
    let c = credit_vector_inputs(f, &payer)?;
    Ok(c.keys.fact.signers())
}

pub fn credit_vector_inputs<'a>(f: &BTreeMap<&str, &'a [u8]>, payer: &'a DebitStep<'a>) -> Result<CreditInputs<'a>, crate::econ::Refused> {
    let claim_bytes = f.get("b_claim_1").copied().ok_or(crate::econ::Refused("b_claim_1"))?;
    let (claim, _) = crate::econ::claim(claim_bytes)?;
    let (manifest, acceptance_addr) = crate::econ::faucet_manifest(credit_vector_object(f, NS_MANIFEST, &claim.manifest_addr)?)?;
    let witness = crate::econ::credit_witness(credit_vector_object(f, NS_WITNESS, &manifest.witness_addr)?)?;
    let c_dsm_plus = crate::econ::successor_commitment(credit_vector_object(f, NS_SUCCESSOR, &manifest.successor_addr)?)?;
    let (genesis, device) = (vector_d32(f, "b_genesis")?, vector_d32(f, "b_device")?);
    let (b_authority, _) = crate::econ::authority(
        credit_vector_object(f, NS_AUTHORITY, &manifest.authority_addr)?,
        &genesis,
        &device,
        &manifest.authority_position,
    )?;
    let keys = credit_vector_keys(f, &acceptance_addr, &payer.claim.device, &payer.authority.key, &device, &b_authority.key)?;
    Ok(CreditInputs {
        genesis,
        device,
        storage_set_id: claim.storage_set_id,
        position_prev: 0,
        root_prev: crate::econ::empty_root(),
        c_dsm_plus,
        manifest,
        acceptance_addr,
        witness,
        amount: 10,
        payer,
        payer_position_prev: 1,
        payer_root_prev: vector_d32(f, "a_root_1")?,
        keys,
        authority: b_authority,
    })
}

// ── The repeated payments vector (`economic_credit_repeated.bin`) ───────────

/// A side of a two-device vector: its fields are named `a_…` or `b_…`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

impl Side {
    fn name(self) -> &'static str {
        match self {
            Side::A => "a",
            Side::B => "b",
        }
    }

    pub fn other(self) -> Side {
        match self {
            Side::A => Side::B,
            Side::B => Side::A,
        }
    }
}

/// One payment of a two-device vector: the payer's side, the position of its debit, and the position of the
/// payee's credit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payment {
    pub payer: Side,
    pub debit_at: u64,
    pub credit_at: u64,
}

/// The repeated vector's payments, in order: A pays B 10, B pays A 4, A pays B 3, B pays A 2.
pub const REPEATED_PAYMENTS: [Payment; 4] = [
    Payment { payer: Side::A, debit_at: 2, credit_at: 1 },
    Payment { payer: Side::B, debit_at: 2, credit_at: 3 },
    Payment { payer: Side::A, debit_at: 4, credit_at: 3 },
    Payment { payer: Side::B, debit_at: 4, credit_at: 5 },
];

fn side_d32(f: &BTreeMap<&str, &[u8]>, side: Side, what: &str) -> Result<D32, crate::econ::Refused> {
    f.get(format!("{}_{what}", side.name()).as_str())
        .and_then(|b| <D32>::try_from(*b).ok())
        .ok_or(crate::econ::Refused("the vector has no such value"))
}

/// The root of `side`'s register after position `q`: the activation root at 0.
pub fn vector_root(f: &BTreeMap<&str, &[u8]>, side: Side, q: u64) -> Result<D32, crate::econ::Refused> {
    if q == 0 { Ok(crate::econ::empty_root()) } else { side_d32(f, side, &format!("root_{q}")) }
}

fn side_claim<'a>(f: &BTreeMap<&str, &'a [u8]>, side: Side, q: u64) -> Result<&'a [u8], crate::econ::Refused> {
    f.get(format!("{}_claim_{q}", side.name()).as_str()).copied().ok_or(crate::econ::Refused("the vector has no such claim"))
}

/// `side`'s debit at `q`, as the debit reference reads it, from its register after `q - 1`.
pub fn vector_debit<'a>(f: &BTreeMap<&str, &'a [u8]>, side: Side, q: u64) -> Result<crate::econ::StepInputs<'a>, crate::econ::Refused> {
    let claim_bytes = side_claim(f, side, q)?;
    let (claim, _) = crate::econ::claim(claim_bytes)?;
    let manifest_bytes = credit_vector_object(f, NS_MANIFEST, &claim.manifest_addr)?;
    let m = crate::econ::manifest(manifest_bytes)?;
    Ok(crate::econ::StepInputs {
        network: f.get("network").copied().ok_or(crate::econ::Refused("network"))?,
        storage_set_id: claim.storage_set_id,
        genesis: side_d32(f, side, "genesis")?,
        device: side_d32(f, side, "device")?,
        position_prev: q - 1,
        root_prev: vector_root(f, side, q - 1)?,
        claim: claim_bytes,
        manifest: manifest_bytes,
        witness: credit_vector_object(f, NS_WITNESS, &m.witness_addr)?,
        successor: credit_vector_object(f, NS_SUCCESSOR, &m.successor_addr)?,
        authority: credit_vector_object(f, NS_AUTHORITY, &m.authority_addr)?,
    })
}

/// Each register's EK keys as its credits leave them (a debit keeps its parent's). Every key is taken in once: a
/// relationship's ESTABLISH steps by the first credit whose bundle stands on them, each credit's two new steps by
/// that credit; a later credit opens its predecessors in the keys that already hold them, its own or its payer's.
#[derive(Clone, Debug, Default)]
pub struct KeyBook {
    pub a: crate::ek::KeyTree,
    pub b: crate::ek::KeyTree,
}

impl KeyBook {
    pub fn of(&self, side: Side) -> &crate::ek::KeyTree {
        match side {
            Side::A => &self.a,
            Side::B => &self.b,
        }
    }

    fn set(&mut self, side: Side, tree: crate::ek::KeyTree) {
        match side {
            Side::A => self.a = tree,
            Side::B => self.b = tree,
        }
    }
}

/// The EK step at `addr` among the vector's objects, if it is there.
fn vector_ek_step<'a>(f: &BTreeMap<&str, &'a [u8]>, addr: &D32) -> Option<&'a [u8]> {
    credit_vector_object(f, "DSM/ek-cert-step/v1", addr).ok()
}

/// A credit's keys from the keys its register holds (`own`) and its payer's carry holds (`payer_keys`): each
/// predecessor the bundle names is opened where it already is, own keys first; one held by neither is a
/// relationship's first step, taken in from its bytes (its certificate under its signer's AK) before the openings.
#[allow(clippy::too_many_arguments)]
pub fn credit_keys_from(
    f: &BTreeMap<&str, &[u8]>,
    acceptance_addr: &D32,
    own: &crate::ek::KeyTree,
    payer_keys: &crate::ek::KeyTree,
    payer_device: &D32,
    payer_ak: &[u8; crate::spx::PK_BYTES],
    device: &D32,
    ak: &[u8; crate::spx::PK_BYTES],
) -> Result<(crate::credit_facts::CreditKeys, crate::ek::KeyTree), crate::econ::Refused> {
    use crate::credit_facts::{AcceptanceFact, Appends, CreditKeys, Keys, Opened, Signers, Sync};
    const WHAT: &str = "a predecessor the bundle names is no key the registers hold or take in";
    let bundle = credit_vector_object(f, "DSM/peer-transfer-acceptance/v1", acceptance_addr)?;
    let acc = crate::acceptance::acceptance(bundle)?;
    let rel = crate::ek::relationship(payer_device, device);
    let mut tree = own.clone();
    let own_before = tree.commitment();
    let mut syncs = Vec::new();
    for (payer, prior) in [(true, acc.a_prior), (false, acc.b_prior)] {
        let Some(addr) = prior else { continue };
        let signer = if payer { payer_device } else { device };
        if tree.find(signer, &rel, &addr).is_some() || payer_keys.find(signer, &rel, &addr).is_some() {
            continue;
        }
        let bytes = vector_ek_step(f, &addr).ok_or(crate::econ::Refused(WHAT))?;
        let s = crate::ek::step(bytes)?;
        let signer_ak = if payer { payer_ak } else { ak };
        if s.prior.is_some() || !crate::spx::verifies(signer_ak, &crate::ek::cert_hash(&s.ek_pk, &s.h_n), s.cert) {
            return Err(crate::econ::Refused(WHAT));
        }
        tree.append(signer, &rel, &s.addr, &s.ek_pk);
        syncs.push(Sync { payer, addr: s.addr, after: tree.commitment() });
    }
    let count = tree.count();
    let open = |signer: &D32, prior: Option<D32>| -> Result<Option<Opened>, crate::econ::Refused> {
        let Some(p) = prior else { return Ok(None) };
        if let Some((index, key)) = tree.find(signer, &rel, &p) {
            return Ok(Some(Opened { keys: Keys::Own, count, index, key, siblings: tree.siblings(index) }));
        }
        let (index, key) = payer_keys.find(signer, &rel, &p).ok_or(crate::econ::Refused(WHAT))?;
        Ok(Some(Opened { keys: Keys::Payer, count: payer_keys.count(), index, key, siblings: payer_keys.siblings(index) }))
    };
    let open_a = open(payer_device, acc.a_prior)?;
    let open_b = open(device, acc.b_prior)?;
    let key = |o: &Option<Opened>, ak: &[u8; crate::spx::PK_BYTES]| o.as_ref().map_or(*ak, |o| o.key);
    let signers = Signers { sender_ak: *payer_ak, prev_a: key(&open_a, payer_ak), prev_b: key(&open_b, ak) };
    let fact = AcceptanceFact::of(&acc, &signers);
    let a = tree.siblings(count);
    let mut grown = tree.clone();
    grown.append(payer_device, &rel, &fact.a_step, &fact.ek_pk_a);
    let b = grown.siblings(count + 1);
    grown.append(device, &rel, &fact.b_step, &fact.ek_pk_b);
    let keys = CreditKeys {
        fact,
        ak_a: *payer_ak,
        ak_b: *ak,
        own: own_before,
        payer: payer_keys.commitment(),
        syncs,
        count,
        open_a,
        open_b,
        appends: Appends { a, b },
    };
    Ok((keys, grown))
}

/// The payee's credit of payment `pay` and its program inputs, from the payer's debit `payer`, with the keys
/// `book` holds; `book` then holds the payee's keys after the credit.
pub fn vector_credit<'a>(
    f: &BTreeMap<&str, &'a [u8]>,
    pay: &Payment,
    payer: &'a DebitStep<'a>,
    book: &mut KeyBook,
) -> Result<CreditInputs<'a>, crate::econ::Refused> {
    let side = pay.payer.other();
    let claim_bytes = side_claim(f, side, pay.credit_at)?;
    let (claim, _) = crate::econ::claim(claim_bytes)?;
    let (manifest, acceptance_addr) = crate::econ::faucet_manifest(credit_vector_object(f, NS_MANIFEST, &claim.manifest_addr)?)?;
    let witness = crate::econ::credit_witness(credit_vector_object(f, NS_WITNESS, &manifest.witness_addr)?)?;
    let c_dsm_plus = crate::econ::successor_commitment(credit_vector_object(f, NS_SUCCESSOR, &manifest.successor_addr)?)?;
    let (genesis, device) = (side_d32(f, side, "genesis")?, side_d32(f, side, "device")?);
    let (authority, _) = crate::econ::authority(
        credit_vector_object(f, NS_AUTHORITY, &manifest.authority_addr)?,
        &genesis,
        &device,
        &manifest.authority_position,
    )?;
    let (keys, after) = credit_keys_from(
        f,
        &acceptance_addr,
        book.of(side),
        book.of(pay.payer),
        &payer.claim.device,
        &payer.authority.key,
        &device,
        &authority.key,
    )?;
    book.set(side, after);
    Ok(CreditInputs {
        genesis,
        device,
        storage_set_id: claim.storage_set_id,
        position_prev: pay.credit_at - 1,
        root_prev: vector_root(f, side, pay.credit_at - 1)?,
        c_dsm_plus,
        manifest,
        acceptance_addr,
        witness,
        amount: payer.successor.amount,
        payer,
        payer_position_prev: pay.debit_at - 1,
        payer_root_prev: vector_root(f, pay.payer, pay.debit_at - 1)?,
        keys,
        authority,
    })
}

/// `side`'s faucet claim at position 1 and its reserve release, as the faucet reference reads them.
pub fn vector_faucet<'a>(f: &BTreeMap<&str, &'a [u8]>, side: Side) -> Result<(crate::econ::StepInputs<'a>, &'a [u8]), crate::econ::Refused> {
    let claim_bytes = side_claim(f, side, 1)?;
    let (claim, _) = crate::econ::claim(claim_bytes)?;
    let manifest_bytes = credit_vector_object(f, NS_MANIFEST, &claim.manifest_addr)?;
    let (m, release_addr) = crate::econ::faucet_manifest(manifest_bytes)?;
    let inputs = crate::econ::StepInputs {
        network: f.get("network").copied().ok_or(crate::econ::Refused("network"))?,
        storage_set_id: claim.storage_set_id,
        genesis: side_d32(f, side, "genesis")?,
        device: side_d32(f, side, "device")?,
        position_prev: 0,
        root_prev: crate::econ::empty_root(),
        claim: claim_bytes,
        manifest: manifest_bytes,
        witness: credit_vector_object(f, NS_WITNESS, &m.witness_addr)?,
        successor: credit_vector_object(f, NS_SUCCESSOR, &m.successor_addr)?,
        authority: credit_vector_object(f, NS_AUTHORITY, &m.authority_addr)?,
    };
    Ok((inputs, credit_vector_object(f, "DSM/native-reserve-release/v1", &release_addr)?))
}

/// The key-sync nodes' inputs for the steps credit `c` takes in before its openings (a relationship's ESTABLISH
/// steps, each from the keys the one before left), the register's keys before the credit being `own`.
pub fn credit_syncs(f: &BTreeMap<&str, &[u8]>, c: &CreditInputs<'_>, own: &crate::ek::KeyTree) -> Result<Vec<SyncInputs>, crate::econ::Refused> {
    const WHAT: &str = "a step the credit takes in is not in the vector";
    let payer_device = c.witness.source.peer_devid;
    let rel = crate::ek::relationship(&payer_device, &c.device);
    let mut tree = own.clone();
    let mut out = Vec::new();
    for s in &c.keys.syncs {
        let bytes = vector_ek_step(f, &s.addr).ok_or(crate::econ::Refused(WHAT))?;
        let st = crate::ek::step(bytes)?;
        let (signer, ak, counterparty) =
            if s.payer { (payer_device, c.keys.ak_a, c.device) } else { (c.device, c.keys.ak_b, payer_device) };
        out.push(SyncInputs {
            bytes: bytes.to_vec(),
            signer,
            ak,
            counterparty,
            e: tree.commitment(),
            count: tree.count(),
            opened: None,
            append: tree.siblings(tree.count()),
        });
        tree.append(&signer, &rel, &st.addr, &st.ek_pk);
        if tree.commitment() != s.after {
            return Err(crate::econ::Refused("the keys after a step are not the credit's"));
        }
    }
    Ok(out)
}

// ── A key-sync node's inputs (`guests/ek_sync.py`) ──────────────────────────

/// One EK step taken into a register's keys outside a credit (a relationship's ESTABLISH step): its bytes, its
/// signer, the signer's AK, the other device of the relationship, the keys before and their count, the predecessor's
/// opening when the step names a prior (its index, key and siblings), and the siblings of the empty leaf at the count.
#[derive(Clone, Debug)]
pub struct SyncInputs {
    pub bytes: Vec<u8>,
    pub signer: D32,
    pub ak: [u8; crate::spx::PK_BYTES],
    pub counterparty: D32,
    pub e: D32,
    pub count: u64,
    pub opened: Option<(u64, [u8; crate::spx::PK_BYTES], Vec<D32>)>,
    pub append: Vec<D32>,
}

impl SyncInputs {
    /// The sync fact the node states, when the reference takes the step in (`credit_facts::ek_sync_step`).
    pub fn fact(&self) -> Result<D32, crate::econ::Refused> {
        use crate::credit_facts::{Keys, Opened, SyncStep, ek_sync_fact, ek_sync_step};
        let opened = self.opened.as_ref().map(|(index, key, siblings)| Opened {
            keys: Keys::Own,
            count: self.count,
            index: *index,
            key: *key,
            siblings: siblings.clone(),
        });
        let step = SyncStep { bytes: &self.bytes, signer: self.signer, ak: self.ak, opened, append: self.append.clone() };
        let after = ek_sync_step(&self.e, self.count, &self.counterparty, &step)?;
        let addr = crate::ek::step_addr(&self.bytes);
        Ok(ek_sync_fact(&self.signer, &self.ak, &self.counterparty, &addr, &self.e, &after))
    }

    /// The node's hint streams, in the order `ek_take` pops them. The step must decode (its key, h_n and prior are
    /// read from it); the certificate is hinted as it is, so one that does not verify fails the run.
    pub fn hints(&self) -> Result<Witness, crate::econ::Refused> {
        let st = crate::ek::step(&self.bytes)?;
        let key_cells = |k: &[u8; crate::spx::PK_BYTES]| -> Vec<F128> {
            [cells(&<D32>::try_from(&k[..32]).expect("32")), cells(&<D32>::try_from(&k[32..]).expect("32"))].concat()
        };
        let mut streams: BTreeMap<String, Vec<Vec<F128>>> = BTreeMap::new();
        let mut put = |name: &str, v: Vec<F128>| streams.entry(name.to_string()).or_default().push(v);
        let bit = |b: bool| vec![F128::from(u128::from(b))];
        let mut vals = Vec::new();
        vals.extend(cells(&self.signer));
        vals.extend(cells(&self.counterparty));
        vals.extend(key_cells(&self.ak));
        vals.extend(cells(&self.e));
        vals.extend(key_cells(&st.ek_pk));
        vals.extend(cells(&st.h_n));
        vals.extend(cells(&st.prior.unwrap_or_default()));
        put("ekt_vals", vals);
        put("ekt_has", bit(st.prior.is_some()));
        let lower = self.signer < self.counterparty;
        put("ekt_lo", bit(lower));
        let (lo, hi) = if lower { (&self.signer, &self.counterparty) } else { (&self.counterparty, &self.signer) };
        put("ek_meet", meet(lo, hi));
        let prev = match &self.opened {
            Some((index, key, siblings)) => {
                put("ek_where", bit(false));
                put("ek_key", key_cells(key));
                put("ek_bits", bits32(*index));
                put("ek_bits", bits32(self.count));
                put("ek_sib", siblings.iter().flat_map(cells).collect());
                *key
            }
            None => self.ak,
        };
        let m = crate::ek::cert_hash(&st.ek_pk, &st.h_n);
        let (sx, _) = crate::spx::hints(&prev, &m, st.cert);
        for (name, entries) in sx {
            if name == "sx_pk" || name == "sx_msg" {
                continue;
            }
            for e in entries {
                put(&name, e);
            }
        }
        put("ek_bits", bits32(self.count));
        put("ekt_sib", self.append.iter().flat_map(cells).collect());
        Ok(streams.into_iter().collect())
    }
}

/// The credit vector's ESTABLISH steps as key-sync inputs, in the order its credit takes them in (the payer's, then
/// the payee's), each from the keys the one before left.
pub fn credit_vector_syncs(
    f: &BTreeMap<&str, &[u8]>,
    payer_device: &D32,
    payer_ak: &[u8; crate::spx::PK_BYTES],
    device: &D32,
    ak: &[u8; crate::spx::PK_BYTES],
) -> Result<Vec<SyncInputs>, crate::econ::Refused> {
    const WHAT: &str = "the vector's EK steps do not stand on its AKs";
    let rel = crate::ek::relationship(payer_device, device);
    let n = f.get("objects").and_then(|b| <[u8; 8]>::try_from(*b).ok()).map(u64::from_be_bytes).ok_or(crate::econ::Refused(WHAT))?;
    let mut steps = Vec::new();
    for i in 0..n {
        if f.get(format!("obj{i}_ns").as_str()) == Some(&&b"DSM/ek-cert-step/v1"[..]) {
            let bytes = f.get(format!("obj{i}_bytes").as_str()).copied().ok_or(crate::econ::Refused(WHAT))?;
            let s = crate::ek::step(bytes)?;
            let payer = crate::spx::verifies(payer_ak, &crate::ek::cert_hash(&s.ek_pk, &s.h_n), s.cert);
            if !payer && !crate::spx::verifies(ak, &crate::ek::cert_hash(&s.ek_pk, &s.h_n), s.cert) {
                return Err(crate::econ::Refused(WHAT));
            }
            steps.push((payer, bytes));
        }
    }
    steps.sort_by_key(|(payer, _)| !*payer);
    let mut tree = crate::ek::KeyTree::default();
    let mut out = Vec::new();
    for (payer, bytes) in steps {
        let s = crate::ek::step(bytes)?;
        let (signer, signer_ak, counterparty) = if payer { (payer_device, payer_ak, device) } else { (device, ak, payer_device) };
        let opened = match s.prior {
            None => None,
            Some(p) => {
                let (index, key) = tree.find(signer, &rel, &p).ok_or(crate::econ::Refused(WHAT))?;
                Some((index, key, tree.siblings(index)))
            }
        };
        out.push(SyncInputs {
            bytes: bytes.to_vec(),
            signer: *signer,
            ak: *signer_ak,
            counterparty: *counterparty,
            e: tree.commitment(),
            count: tree.count(),
            opened,
            append: tree.siblings(tree.count()),
        });
        tree.append(signer, &rel, &s.addr, &s.ek_pk);
    }
    Ok(out)
}
