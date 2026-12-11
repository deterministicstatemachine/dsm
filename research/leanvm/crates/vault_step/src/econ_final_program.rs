//! The finality program (`guests/econ_final.py`, after `guests/fact_open.py`'s functions) and its hints, from a
//! [`Reading`].
use crate::econ_final::{self, NAMESPACE, ROUTE_LEN, Reading, TAG_ANCHORS, TAG_FY_PRF, TAG_POSITION_SEED, TAG_ROOT_KEY, TAG_STORAGE_SET};
use crate::fact::{self, Commit};
use crate::program::{Witness, cell, cells, gp};
use crate::reference::D32;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/econ_final.py");
const TAG_DEVID: &[u8] = b"DSM/devid";
/// The cells of an economic statement (the node's slot): the mark, the position, sixteen digests of two cells.
pub const SLOT_CELLS: usize = 34;
pub type Slot = [F128; SLOT_CELLS];
const TAG_RUN_INIT: &[u8] = b"DSM/storage/cell-run-init/v1";
/// The claim's length the program is written for: a single-root claim with a SPHINCS+-256f signature.
pub const CLAIM_BYTES: usize = 50_137;
/// The member id length the program is written for (the tail's lengths are fixed for it).
pub const MEMBER_LEN: usize = 10;
const PREFIX: usize = 294;

fn list<T: ToString>(v: impl IntoIterator<Item = T>) -> String {
    let v: Vec<String> = v.into_iter().map(|x| x.to_string()).collect();
    format!("[{}]", v.join(", "))
}

fn tagged(tag: &[u8]) -> Vec<u8> {
    [tag, &[0]].concat()
}

fn part(bytes: &[u8]) -> F128 {
    let mut padded = [0u8; 16];
    padded[..bytes.len()].copy_from_slice(bytes);
    cell(&padded)
}

/// The draws of the route code `c` (`c = 24 j4 + 6 j3 + 2 j2 + j1`), and the route they make.
fn route_of_code(c: usize) -> [usize; ROUTE_LEN] {
    let draws = [c / 24, (c % 24) / 6, (c % 6) / 2, c % 2];
    let mut perm = [0, 1, 2, 3, 4];
    for (k, i) in (1..ROUTE_LEN).rev().enumerate() {
        perm.swap(i, draws[k]);
    }
    perm
}

pub fn source() -> String {
    let functions = "# ======================================================================== fact opening: functions";
    let main = "# ======================================================================== fact opening: main";
    let (fact_consts, rest) = fact::SOURCE.split_once(functions).expect("the fact-opening program's functions");
    let (fact_defs, _) = rest.split_once(main).expect("the fact-opening program's main");
    let own = "# ======================================================================== finality: functions";
    let (consts, defs) = SOURCE.split_once(own).expect("the finality program's functions");
    let sx_functions = "# ======================================================================== spx256f: functions";
    let sx_main = "# ======================================================================== spx256f: main";
    let (sx_consts, sx_rest) = crate::spx::SOURCE.split_once(sx_functions).expect("the SPX256f program's functions");
    let (sx_defs, _) = sx_rest.split_once(sx_main).expect("the SPX256f program's main");
    let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 ="];
    let sx_consts: String =
        sx_consts.lines().filter(|l| !shared.iter().any(|x| l.starts_with(x))).map(|l| format!("{l}\n")).collect();
    format!("{fact_consts}\n{consts}\n{sx_consts}\n{functions}{fact_defs}\n{sx_functions}{sx_defs}\n{own}{defs}")
}

/// The merge's constants and functions for the node program: the fact-opening program's and this one's, without the
/// constants the node already defines and without the standalone main.
pub fn parts() -> (String, String) {
    let all = source();
    let functions = "# ======================================================================== fact opening: functions";
    let (consts, defs) = all.split_once(functions).expect("the functions");
    let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 ="];
    let consts: String =
        consts.lines().filter(|l| !shared.iter().any(|x| l.starts_with(x))).map(|l| format!("{l}\n")).collect();
    let (defs, _) = defs.split_once("\ndef main():").expect("the standalone main");
    (consts, format!("{functions}{defs}"))
}

/// A statement's slot from its mark, position and sixteen digests (the node's `EconomicStatement`).
pub fn slot_of(mark: u8, position: u64, digests: [&D32; 16]) -> Slot {
    slot(mark, position, &digests.map(|d| *d))
}

/// What a step's owed statement holds besides the step's own cells (Core's `debit_statement` fields), and the
/// authority values its authority fact names: what the merge is hinted to open the statement and list the facts.
#[derive(Clone, Debug)]
pub struct Owed {
    pub c_dsm_plus: D32,
    pub sign_digest: D32,
    pub successor_addr: D32,
    pub authority_addr: D32,
    pub witness_addr: D32,
    pub cleared: D32,
    pub to_device: D32,
    pub to_genesis: D32,
    pub amount: u64,
    pub root_key: [u8; crate::spx::PK_BYTES],
    pub delegated_key: [u8; crate::spx::PK_BYTES],
    pub delegation_sign_digest: D32,
    pub transition_sign_digest: D32,
}

impl Owed {
    pub fn of(step: &crate::econ::DebitStep<'_>) -> Self {
        let s = &step.successor;
        let a = &step.authority;
        Self {
            c_dsm_plus: s.c_dsm_plus,
            sign_digest: s.sign_digest,
            successor_addr: s.addr,
            authority_addr: step.manifest.authority_addr,
            witness_addr: step.manifest.witness_addr,
            cleared: s.cleared_operation_digest,
            to_device: s.to_device,
            to_genesis: s.to_genesis,
            amount: s.amount,
            root_key: a.root_key,
            delegated_key: a.delegated_key,
            delegation_sign_digest: a.delegation_sign_digest,
            transition_sign_digest: a.transition_sign_digest,
        }
    }
}

/// The authority fact of the step's authority evidence for the claim's key: what the carry names as its authority.
pub fn authority_fact(step: &Slot, owed: &Owed, fin: &econ_final::Finality) -> D32 {
    use crate::facts as fx;
    fx::authority(
        &owed.authority_addr,
        &digest_at(step, 4),
        &digest_at(step, 6),
        &digest_at(step, 24),
        &fx::network(fx::NETWORK),
        &fin.claim.key,
        &owed.root_key,
        &owed.delegated_key,
        &owed.delegation_sign_digest,
        &owed.transition_sign_digest,
    )
}

/// Whether the step inherits its authority: its parent carry's authority fact (the step's cells 20-21) is this one.
pub fn inherits(step: &Slot, owed: &Owed, fin: &econ_final::Finality) -> bool {
    digest_at(step, 20) == authority_fact(step, owed, fin)
}

/// The facts a carry owes, in the merge's order: the authority fact and the delegation and transition signatures
/// unless the step inherits them, then the device's successor signature, the claim's signature, the successor
/// evidence. `key` is the claim's.
pub fn owed_facts(step: &Slot, owed: &Owed, fin: &econ_final::Finality) -> Vec<D32> {
    use crate::facts as fx;
    let (g, d) = (digest_at(step, 4), digest_at(step, 6));
    let key = &fin.claim.key;
    let mut facts = Vec::with_capacity(6);
    if !inherits(step, owed, fin) {
        facts.extend([
            authority_fact(step, owed, fin),
            fx::spx(&owed.root_key, &owed.delegation_sign_digest),
            fx::spx(&owed.delegated_key, &owed.transition_sign_digest),
        ]);
    }
    facts.extend([
        fx::spx(key, &owed.sign_digest),
        fx::spx(key, &fin.claim.sign_digest),
        fx::successor(&owed.successor_addr, &g, &d, &owed.c_dsm_plus, &digest_at(step, 16)),
    ]);
    facts
}

/// What a carry owes: the digest of [`owed_facts`].
pub fn carry_owed(step: &Slot, owed: &Owed, fin: &econ_final::Finality) -> D32 {
    crate::facts::list(&owed_facts(step, owed, fin))
}

pub fn placeholders() -> BTreeMap<String, String> {
    let mut p = fact::placeholders(NAMESPACE, MEMBER_LEN);
    let route: Vec<usize> = (0..120).flat_map(route_of_code).collect();
    for (k, v) in [
        ("EF_TAG_ENTRY_PLACEHOLDER", list(tagged(crate::econ::TAG_CELL_ENTRY))),
        ("EF_TAG_ROOT_KEY_PLACEHOLDER", list(tagged(TAG_ROOT_KEY))),
        ("EF_TAG_SEED_PLACEHOLDER", list(tagged(TAG_POSITION_SEED))),
        ("EF_TAG_FY_PLACEHOLDER", list(tagged(TAG_FY_PRF))),
        ("EF_TAG_SET_PLACEHOLDER", list(tagged(TAG_STORAGE_SET))),
        ("EF_TAG_DEVID_PLACEHOLDER", list(tagged(TAG_DEVID))),
        ("EF_TAG_RUN_INIT_PLACEHOLDER", list(tagged(TAG_RUN_INIT))),
        ("EF_TAG_ANCHORS_PLACEHOLDER", list(tagged(TAG_ANCHORS))),
        ("EF_TAG_SIGN_PLACEHOLDER", list(tagged(crate::econ::TAG_ROOT_CLAIM_SIGN))),
        ("EF_ROUTE_PLACEHOLDER", list(route)),
    ] {
        p.insert(k.to_string(), v);
    }
    let [l0, l1] = cells(&crate::facts::empty());
    let [k0, k1] = cells(&crate::reference::h(crate::facts::TAG_SPX, &[]));
    let [a0, a1] = cells(&crate::reference::h(crate::facts::TAG_AUTHORITY, &[]));
    let [u0, u1] = cells(&crate::reference::h(crate::facts::TAG_SUCCESSOR, &[]));
    let [n0, n1] = cells(&crate::facts::network(crate::facts::NETWORK));
    p.insert("EF_TAG_DEBIT_PLACEHOLDER".to_string(), list(tagged(crate::econ_program::TAG_DEBIT_STATEMENT)));
    for (k, v) in [
        ("FX_L0_0", l0),
        ("FX_L0_1", l1),
        ("FX_KSPX0", k0),
        ("FX_KSPX1", k1),
        ("FX_KAUTH0", a0),
        ("FX_KAUTH1", a1),
        ("FX_KSUCC0", u0),
        ("FX_KSUCC1", u1),
        ("FX_NET0", n0),
        ("FX_NET1", n1),
    ] {
        p.insert(format!("{k}_PLACEHOLDER"), crate::program::literal(v));
    }
    for (k, v) in crate::spx::placeholders() {
        p.entry(k).or_insert(v);
    }
    p
}

pub fn program() -> Program {
    let ast = zkdsl_compiler::parse_with_replacements(&source(), &placeholders()).expect("the finality program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// The position as the node's statement holds it: its sixteen hex digits, the k-th times g^(4k).
pub fn position_cell(position: u64) -> F128 {
    (0..16).fold(F128::new(0, 0), |acc, k| {
        acc + F128::from(u128::from((position >> (4 * k)) & 15)) * gp(4 * k)
    })
}

/// A slot's cells: the mark, the position, then the sixteen digests in the node's order (network, genesis, device,
/// root before, root, claim before, proof before, operation, witness, anchors, manifest, authority, parent, proof,
/// claim, owed).
pub fn slot(mark: u8, position: u64, digests: &[D32; 16]) -> Slot {
    let mut out = [F128::new(0, 0); SLOT_CELLS];
    out[0] = F128::from(u128::from(mark));
    out[1] = position_cell(position);
    for (i, d) in digests.iter().enumerate() {
        out[2 + 2 * i..4 + 2 * i].copy_from_slice(&cells(d));
    }
    out
}

fn cell_bytes(c: F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

fn digest_at(s: &Slot, at: usize) -> D32 {
    [cell_bytes(s[at]), cell_bytes(s[at + 1])].concat().try_into().expect("32 bytes")
}

/// The carry the merge makes of a step slot whose statement digest is `step_digest`, with the claim Final at its
/// cell: kind 3, the step's fields, the anchors, the step's digest as its proof, the claim id, and what stays owed.
pub fn carry(step: &Slot, step_digest: &D32, owed: &Owed, fin: &econ_final::Finality) -> Slot {
    let owes = carry_owed(step, owed, fin);
    let mut out = *step;
    out[0] = F128::from(3u128);
    out[20..22].copy_from_slice(&cells(&fin.anchors));
    out[24..26].copy_from_slice(&cells(&authority_fact(step, owed, fin)));
    out[28..30].copy_from_slice(&cells(step_digest));
    out[30..32].copy_from_slice(&cells(&fin.claim_id));
    out[32..34].copy_from_slice(&cells(&owes));
    out
}

/// The standalone program's statement: BLAKE3 of the carry's 34 cells.
pub fn statement(carry: &Slot) -> [F128; 2] {
    let bytes: Vec<u8> = carry.iter().flat_map(|c| cell_bytes(*c)).collect();
    cells(blake3::hash(&bytes).as_bytes())
}

/// The streams the program pops, each in the order it pops them.
#[derive(Default)]
struct Streams(BTreeMap<&'static str, Vec<Vec<F128>>>);

impl Streams {
    fn push(&mut self, name: &'static str, entry: Vec<F128>) {
        self.0.entry(name).or_default().push(entry);
    }
    fn one(&mut self, name: &'static str, v: F128) {
        self.push(name, vec![v]);
    }
    fn inv(&mut self, x: F128) {
        self.one("ef_inv", x.inv());
    }
    fn witness(self) -> Witness {
        self.0.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
    }
}

fn g_be(n: u64) -> F128 {
    gp(n)
}

/// What `ef_digest` pops for one ByteCommit, and its digest.
fn digest(s: &mut Streams, commit: &Commit, parent: Option<&Commit>) -> D32 {
    s.one("ef_cycle", part(&commit.cycle_index.to_be_bytes()));
    s.one("ef_used", part(&commit.bytes_used.to_be_bytes()));
    s.push("ef_parent", cells(&commit.parent_digest).to_vec());
    match parent {
        None => s.one("ef_first", gp(0)),
        Some(p) => {
            s.one("ef_first", F128::new(0, 0));
            s.one("ef_cycle", part(&p.cycle_index.to_be_bytes()));
            s.inv(g_be(p.cycle_index) + gp(0));
            s.inv(g_be(commit.cycle_index) + gp(0));
            s.push("ef_parent", cells(&p.smt_root).to_vec());
            s.one("ef_used", part(&p.bytes_used.to_be_bytes()));
            s.push("ef_parent", cells(&p.parent_digest).to_vec());
        }
    }
    commit.digest()
}

fn siblings(s: &mut Streams, siblings: &[D32]) {
    for x in siblings {
        s.push("fo_sibling", vec![part(&x[..3]), part(&x[3..19]), part(&x[19..27]), part(&x[27..])]);
    }
}

/// The hints for merging `step` (statement digest `step_digest`) with a reading Core reads Final, and the carry's
/// statement (the reference decides both). The step's root before is the reading's parent root.
pub fn hints(r: &Reading, step: &Slot, step_digest: &D32, owed: &Owed) -> (Witness, [F128; 2]) {
    let fin = econ_final::reading(r).expect("a reading Core reads Final");
    assert_eq!(digest_at(step, 8), r.parent_root, "the step's root before is the reading's parent root");
    (witness(r, step, step_digest, owed), statement(&carry(step, step_digest, owed, &fin)))
}

/// The hint streams an honest prover gives for a reading, whether or not Core reads it Final.
pub fn witness(r: &Reading, step: &Slot, step_digest: &D32, owed: &Owed) -> Witness {
    assert_eq!(r.claim.len(), CLAIM_BYTES, "the claim length the program is written for");
    assert!(r.members.iter().all(|(id, _)| id.len() == MEMBER_LEN), "the member length the program is written for");
    let mut s = Streams::default();
    s.push("ef_step", step.to_vec());
    s.push("ef_step_digest", cells(step_digest).to_vec());
    s.push(
        "ef_owed",
        [
            &owed.c_dsm_plus,
            &owed.sign_digest,
            &owed.successor_addr,
            &owed.authority_addr,
            &owed.witness_addr,
            &owed.cleared,
            &owed.to_device,
            &owed.to_genesis,
        ]
        .into_iter()
        .flat_map(cells)
        .collect(),
    );
    s.one("ef_amount", part(&owed.amount.to_be_bytes()));
    let key_cells = |k: &[u8; crate::spx::PK_BYTES]| -> Vec<F128> { k.chunks(16).map(part).collect() };
    s.push(
        "ef_authority",
        [
            key_cells(&owed.root_key),
            key_cells(&owed.delegated_key),
            cells(&owed.delegation_sign_digest).to_vec(),
            cells(&owed.transition_sign_digest).to_vec(),
        ]
        .concat(),
    );
    let inherit = match econ_final::reading(r) {
        Ok(fin) => inherits(step, owed, &fin),
        Err(_) => false,
    };
    s.one("ef_inherit", F128::from(u128::from(inherit)));
    let parent_root = digest_at(step, 8);
    for (id, inc) in &r.members {
        s.one("ef_member", part(id));
        s.push("ef_incarnation", cells(inc).to_vec());
    }
    for c in r.claim[..PREFIX].chunks(16) {
        s.one("ef_bytes", part(c));
    }
    // The draws: each is g^j and g^t with the sum (bounds 5, 3) or last byte (4, 2) = t (i + 1) + j.
    let seed = econ_final::position_seed(&r.genesis, &r.device, r.position, &parent_root);
    for i in (1..ROUTE_LEN as u64).rev() {
        let out = crate::reference::h(TAG_FY_PRF, &[&seed, &(i as u32).to_be_bytes(), &0u32.to_be_bytes()]);
        let sum: u64 = out[..8].iter().map(|&b| u64::from(b)).sum();
        let last = u64::from(out[7]);
        let range = i + 1;
        let n = if range % 2 == 1 { sum } else { last };
        if range % 2 == 1 {
            s.inv(gp(sum) + gp(0));
        }
        s.push("ef_draw", vec![gp(n % range), gp(n / range)]);
    }
    let pa = r.later[0].position as u64;
    let pb = r.later[1].position as u64;
    s.push("ef_positions", vec![gp(pa), gp(pb)]);
    s.one("ef_gap", gp(pa - 1));
    s.one("ef_gap", gp(pb - pa - 1));
    let words: Vec<F128> = r.claim[PREFIX..CLAIM_BYTES - 3].chunks(16).map(part).collect();
    assert_eq!(words.len(), 3115);
    s.push("ef_words", words);
    s.one("ef_bytes", part(&r.claim[CLAIM_BYTES - 3..]));
    // The leader's opening.
    siblings(&mut s, &r.leader.siblings);
    digest(&mut s, &r.leader.commit, r.leader.parent.as_ref());
    for l in &r.later {
        s.one("ef_index", part(&l.index.to_be_bytes()));
        s.push("ef_before", cells(&l.before).to_vec());
        if l.index == 1 {
            s.one("ef_first", gp(0));
        } else {
            s.one("ef_first", F128::new(0, 0));
            let ix = part(&l.index.to_be_bytes());
            s.inv(ix + part(&1u64.to_be_bytes()));
            s.inv(ix);
        }
        siblings(&mut s, &l.committed.siblings);
        digest(&mut s, &l.committed.commit, l.committed.parent.as_ref());
        let own = l.leader_seen.commit.digest() == r.leader.commit.digest()
            && l.leader_seen.siblings == r.leader.siblings;
        if own {
            s.one("ef_first", gp(0));
        } else {
            s.one("ef_first", F128::new(0, 0));
            siblings(&mut s, &l.leader_seen.siblings);
            digest(&mut s, &l.leader_seen.commit, l.leader_seen.parent.as_ref());
        }
    }
    s.witness()
}
