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
    format!("{fact_consts}\n{consts}\n{functions}{fact_defs}\n{own}{defs}")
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
        ("EF_ROUTE_PLACEHOLDER", list(route)),
    ] {
        p.insert(k.to_string(), v);
    }
    p
}

pub fn program() -> Program {
    let ast = zkdsl_compiler::parse_with_replacements(&source(), &placeholders()).expect("the finality program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// The statement: BLAKE3(set id || parent root || claim id || anchors).
pub fn statement(set_id: &D32, parent_root: &D32, claim_id: &D32, anchors: &D32) -> [F128; 2] {
    let mut h = blake3::Hasher::new();
    for v in [set_id, parent_root, claim_id, anchors] {
        h.update(v);
    }
    cells(h.finalize().as_bytes())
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

/// The hints for a reading Core reads Final, and the statement it proves (the reference decides both).
pub fn hints(r: &Reading) -> (Witness, [F128; 2]) {
    let fin = econ_final::reading(r).expect("a reading Core reads Final");
    (witness(r), statement(&fin.set_id, &r.parent_root, &fin.claim_id, &fin.anchors))
}

/// The hint streams an honest prover gives for a reading, whether or not Core reads it Final.
pub fn witness(r: &Reading) -> Witness {
    assert_eq!(r.claim.len(), CLAIM_BYTES, "the claim length the program is written for");
    assert!(r.members.iter().all(|(id, _)| id.len() == MEMBER_LEN), "the member length the program is written for");
    let mut s = Streams::default();
    for (id, inc) in &r.members {
        s.one("ef_member", part(id));
        s.push("ef_incarnation", cells(inc).to_vec());
    }
    for c in r.claim[..PREFIX].chunks(16) {
        s.one("ef_bytes", part(c));
    }
    s.push("ef_parent_root", cells(&r.parent_root).to_vec());
    // The draws: each is g^j and g^t with the sum (bounds 5, 3) or last byte (4, 2) = t (i + 1) + j.
    let seed = econ_final::position_seed(&r.genesis, &r.device, r.position, &r.parent_root);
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
