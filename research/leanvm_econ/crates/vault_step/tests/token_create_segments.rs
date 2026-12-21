//! Research build: the successor evidence of a token creation (`CreateToken`, tag 20) in the successor read
//! (`guests/succ_seg.py`, `ss_read`), run by the interpreter on the creations DSM Core made and judged
//! (`research/reserve_vectors/vectors/token_range.bin`, the `create` rows): the reference (`successor_stream`) reads
//! every accepted creation's and states `facts::create_successor`; the read states the same fact. A creation whose
//! fee is not the protocol's is refused by both.
//!
//! The created token's policy is Core's to check (owner, 2026-12-21: "drop them"); until that day this file also ran
//! the anchored policy's read (the policy mode), which no proof takes any more.
mod common;

use std::collections::BTreeMap;

use common::read::run;
use vault_step::econ;
use vault_step::reference::D32;
use vault_step::spx::PK_BYTES;
use vault_step::successor_seg_program::{Plan, Signer, compressed, hashed};
use vault_step::successor_stream as stream;

const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/token_range.bin");

type Fields = BTreeMap<&'static str, &'static [u8]>;

fn fields() -> Fields {
    econ::vector_fields(TOKENS).expect("the token vector")
}

struct Row {
    name: String,
    verdict: String,
    evidence: &'static [u8],
    commit: D32,
    genesis: D32,
    device: D32,
    key: [u8; PK_BYTES],
}

fn creations(f: &Fields) -> Vec<Row> {
    std::str::from_utf8(f["rows"])
        .expect("row names")
        .split(',')
        .filter(|r| f[format!("{r}_kind").as_str()] == b"create")
        .map(|r| {
            let field = |n: &str| *f.get(format!("{r}_{n}").as_str()).unwrap_or_else(|| panic!("no {r}_{n}"));
            Row {
                name: r.to_string(),
                verdict: String::from_utf8(field("verdict").to_vec()).expect("text"),
                evidence: field("successor"),
                commit: field("policy_commit").try_into().expect("32 bytes"),
                genesis: field("genesis").try_into().expect("32 bytes"),
                device: field("device").try_into().expect("32 bytes"),
                key: field("ak").try_into().expect("a key"),
            }
        })
        .collect()
}

fn signed_of(r: &Row) -> D32 {
    let s = stream::read(r.evidence).expect("the reference reads it");
    stream::signed(&s, &r.genesis, &r.device)
}

/// Every accepted creation's successor evidence: the reference's fact, and the read's.
#[test]
fn every_accepted_creations_successor_evidence_states_the_reference_fact() {
    let f = fields();
    let mut read = Vec::new();
    for r in creations(&f) {
        if r.verdict != "accepted" {
            continue;
        }
        let summary = stream::read(r.evidence).unwrap_or_else(|e| panic!("{}: the reference refuses: {}", r.name, e.0));
        let stream::Operation::CreateToken { policy_commit, supply } = summary.operation else {
            panic!("{}: a creation", r.name)
        };
        assert_eq!(policy_commit, r.commit, "{}: the token created", r.name);
        let fact = stream::create_successor_fact(r.evidence, &r.genesis, &r.device, &r.key)
            .unwrap_or_else(|| panic!("{}: the reference's fact", r.name));
        let signed = signed_of(&r);
        let signer = Signer { key: &r.key, signed: &signed, credit: false };
        let cost = run(r.evidence, &signer, Some(&fact)).unwrap_or_else(|e| panic!("{}: {}", r.name, &e[..e.len().min(300)]));
        let plan = Plan::transition(r.evidence);
        eprintln!(
            "CREATE-SUCC {}: {} bytes, supply {supply}, {} steps, hashed {}, compressed {}, cycles {}",
            r.name,
            r.evidence.len(),
            plan.steps.len(),
            hashed(r.evidence, &plan),
            compressed(r.evidence, &plan),
            cost.cycles
        );
        read.push(r.name);
    }
    assert_eq!(read, ["a2", "c2", "d2", "d3", "e2", "e3", "g2", "g4"]);
}

/// A creation whose fee is not the protocol's: the reference refuses it, and the read of it fails.
#[test]
fn a_creation_paying_another_fee_is_refused() {
    let f = fields();
    let r = creations(&f).into_iter().find(|r| r.name == "r_fee").expect("r_fee");
    assert!(r.verdict.contains("creation fee"), "{}", r.verdict);
    let e = stream::read(r.evidence).expect_err("the reference refuses another fee");
    assert_eq!(e.0, "CreationFeeNotTheProtocols");
    // The read refuses where the fee is read, whatever fact it states.
    let signed = [0u8; 32];
    let signer = Signer { key: &r.key, signed: &signed, credit: false };
    let why = run(r.evidence, &signer, None).expect_err("the read takes another fee");
    eprintln!("CREATE-SUCC r_fee refused: {}", &why[..why.len().min(160)]);
}
