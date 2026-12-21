//! Research build: the successor evidence of SoFi setups, market vault creations and escrow vault creations in the
//! successor read (`guests/succ_seg.py`, `ss_read`), run by the interpreter on the steps DSM Core made and judged
//! (`research/reserve_vectors/vectors/sofi_range.bin`, its `setup`, `vault` and `escrow` rows).
//!
//! The reference (`successor_stream`) reads every accepted row's evidence and states `facts::sofi_successor`: the
//! values digest X of the operation's head (`econ::sofi_values`); the read states the same fact. The read is the one
//! proof that hashes the head's bytes, so it checks every rule whose bytes the head holds (`econ::sofi_head_checks`:
//! the envelopes, the state's owner and position, the status, the reserves, the vault id, a market vault's policy and
//! pair, an escrow's slots), the funding policies' count, and escrow terms' structure and address. The funding
//! policies themselves are runs the read hashes and does not parse: each is Core's to check (owner, 2026-12-21: "drop
//! them"). What ties the head to the step (its owner, position and a setup's root) the step's proof checks through X
//! (`econ_sofi`), so a row refused there is read here and its fact is one no step proves. Rows refused by what the
//! read checks fail in the read too.
mod common;

use std::collections::BTreeMap;

use common::read::run;
use vault_step::econ;
use vault_step::reference::D32;
use vault_step::spx::PK_BYTES;
use vault_step::successor_seg_program::{Plan, Signer, compressed, hashed};
use vault_step::successor_stream as stream;

const SOFI: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_range.bin");
/// One owner's two tokens, their policies naming one signer key, funding one market vault
/// (`reserve_vectors/tests/sofi_range_vectors.rs`, `sofi_shared_signer_with_cores_verdicts`).
const SHARED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_shared_signer.bin");

type Fields = BTreeMap<&'static str, &'static [u8]>;

struct Row {
    name: String,
    verdict: String,
    evidence: &'static [u8],
    genesis: D32,
    device: D32,
    key: [u8; PK_BYTES],
}

fn rows(f: &Fields) -> Vec<Row> {
    std::str::from_utf8(f["rows"])
        .expect("row names")
        .split(',')
        .filter(|r| matches!(f[format!("{r}_kind").as_str()], b"setup" | b"vault" | b"escrow"))
        .map(|r| {
            let field = |n: &str| *f.get(format!("{r}_{n}").as_str()).unwrap_or_else(|| panic!("no {r}_{n}"));
            Row {
                name: r.to_string(),
                verdict: String::from_utf8(field("verdict").to_vec()).expect("text"),
                evidence: field("successor"),
                genesis: field("genesis").try_into().expect("32 bytes"),
                device: field("device").try_into().expect("32 bytes"),
                key: field("ak").try_into().expect("a key"),
            }
        })
        .collect()
}

/// The signing digest of what the read reads of `e` (the commitment and the operation digest at its end), as the
/// rows' signatures are made.
fn signed_of_read(e: &[u8], genesis: &D32, device: &D32) -> D32 {
    let end = Plan::transition(e).to;
    econ::substrate_sign_digest(genesis, device, &end.c_dsm_plus, &end.operation_digest)
}

/// Every accepted SoFi row's evidence: the read states the reference's fact, in one segment under the read's cap of
/// 63 steps (`ss_read`, `assert log(n) < 64`). Of the rows Core refused, those whose fault is in bytes the read
/// checks (the funding policies' count, the reserves not the amounts, a market policy not the state's, its pair not
/// the funded commits or unordered, escrow terms not at the slots) fail in the read; the rest are faults of what Core
/// alone checks (a funding policy's own rules), and the read states a fact of them no step owes.
#[test]
fn every_accepted_sofi_successor_evidence_states_the_reference_fact() {
    let f = econ::vector_fields(SOFI).expect("the SoFi vector");
    let (mut read, mut refused, mut cores) = (Vec::new(), Vec::new(), Vec::new());
    for r in rows(&f) {
        let plan = Plan::transition(r.evidence);
        if r.verdict == "accepted" {
            let summary = stream::read(r.evidence).unwrap_or_else(|e| panic!("{}: the reference refuses: {}", r.name, e.0));
            let signed = stream::signed(&summary, &r.genesis, &r.device);
            let signer = Signer { key: &r.key, signed: &signed, credit: false };
            let fact = stream::sofi_successor_fact(r.evidence, &r.genesis, &r.device, &r.key)
                .unwrap_or_else(|| panic!("{}: the reference's fact", r.name));
            let cost = run(r.evidence, &signer, Some(&fact)).unwrap_or_else(|e| panic!("{}: {}", r.name, &e[..e.len().min(300)]));
            let steps = plan.steps.len();
            assert!(steps < 64, "{}: {steps} steps", r.name);
            eprintln!(
                "SOFI-SUCC {}: {} bytes, {steps} steps, hashed {}, compressed {}, cycles {}",
                r.name,
                r.evidence.len(),
                hashed(r.evidence, &plan),
                compressed(r.evidence, &plan),
                cost.cycles
            );
            read.push(r.name);
        } else if stream::read(r.evidence).is_err() {
            let signed = signed_of_read(r.evidence, &r.genesis, &r.device);
            let signer = Signer { key: &r.key, signed: &signed, credit: false };
            match run(r.evidence, &signer, None) {
                Err(why) => {
                    eprintln!("SOFI-SUCC {} refused by the read: {}", r.name, &why[..why.len().min(160)]);
                    refused.push(r.name);
                }
                Ok(_) => {
                    eprintln!("SOFI-SUCC {} read; Core refuses it: {}", r.name, r.verdict);
                    cores.push(r.name);
                }
            }
        }
    }
    assert_eq!(read, ["a3", "a4", "a5", "a6", "b2", "b3", "x_setup_sig", "x_vault_sig"]);
    eprintln!("refused by the read: {refused:?}; Core's own: {cores:?}");
    assert_eq!(
        refused,
        ["r_vault_amounts", "r_vault_policy", "r_vault_pair", "r_vault_funding", "r_vault_unordered", "r_escrow_terms"],
        "the rows the read refuses"
    );
    assert_eq!(cores, ["r_vault_nontransferable"], "the rows only Core refuses");
}

/// An escrow vault's creation whose genesis state's fee or release slot is not the object its market slot names
/// (Core: `escrow_creation_write_set`, all three slots the terms): the reference refuses it and the read refuses it
/// at the slots' equality. No vector row has it: an accepted escrow's evidence with one slot byte changed.
#[test]
fn an_escrow_whose_fee_or_release_slot_differs_is_refused_by_the_read() {
    let f = econ::vector_fields(SOFI).expect("the SoFi vector");
    let row = rows(&f).into_iter().find(|r| r.name == "a4").expect("a4");
    let summary = stream::read(row.evidence).expect("a4 reads");
    let stream::Operation::Sofi { span, .. } = summary.operation else { panic!("a4 is a SoFi step") };
    for (slot, at) in [("fee", 189), ("release", 221)] {
        let mut e = row.evidence.to_vec();
        e[span.0 + at + 7] ^= 1;
        assert!(stream::read(&e).is_err(), "the reference reads an escrow whose {slot} slot differs");
        let signed = signed_of_read(&e, &row.genesis, &row.device);
        let signer = Signer { key: &row.key, signed: &signed, credit: false };
        let why = run(&e, &signer, None).expect_err("the read takes an escrow whose slots differ");
        assert!(why.contains("ss_eq"), "{slot}: refused elsewhere than at the slots' equality: {why}");
        eprintln!("SOFI-SUCC a4, {slot} slot changed: refused by the read: {}", &why[..why.len().min(160)]);
    }
}

/// A market vault creation carrying two funding policies that name the same signer key (one owner's two tokens):
/// Core accepts it (`s4`), since it parses each carried policy on its own (`write_set.rs` `funded_tokens_permitted`;
/// `token_policy.rs` `creator_and_signers`, a key distinct within its own signer set), and the read states the
/// reference's fact. A creation whose second policy names one key twice (`r_shared_dup`, Core: "names a signer
/// twice") is refused by Core and by the reference; the read hashes the policy and does not parse it, so the refusal
/// is Core's own (`funded_tokens_permitted`).
#[test]
fn one_owners_two_funding_policies_are_read_and_a_key_twice_in_one_is_cores_refusal() {
    let f = econ::vector_fields(SHARED).expect("the shared-signer vector");
    let all = rows(&f);
    let names: Vec<&str> = all.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["r_shared_dup", "s4"]);
    for r in &all {
        if r.name == "s4" {
            assert_eq!(r.verdict, "accepted");
            let summary = stream::read(r.evidence).unwrap_or_else(|e| panic!("s4: the reference refuses: {}", e.0));
            let stream::Operation::Sofi { .. } = summary.operation else { panic!("s4 is a SoFi step") };
            let signed = stream::signed(&summary, &r.genesis, &r.device);
            let signer = Signer { key: &r.key, signed: &signed, credit: false };
            let fact = stream::sofi_successor_fact(r.evidence, &r.genesis, &r.device, &r.key).expect("s4: the reference's fact");
            let cost = run(r.evidence, &signer, Some(&fact)).unwrap_or_else(|e| panic!("s4: {e}"));
            eprintln!("SOFI-SUCC s4: {} cycles", cost.cycles);
        } else {
            assert!(r.verdict.starts_with("refused: ") && r.verdict.contains("names a signer twice"), "{}: {}", r.name, r.verdict);
            let why = stream::read(r.evidence).expect_err("the reference reads a policy naming a key twice");
            eprintln!("SOFI-SUCC {}: Core and the reference refuse: {}", r.name, why.0);
        }
    }
}
