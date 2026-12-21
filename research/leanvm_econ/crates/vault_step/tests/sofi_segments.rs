//! Research build: the successor evidence of SoFi setups, market vault creations and escrow vault creations in the
//! successor segment program (`guests/succ_seg.py`), run by the interpreter on the steps DSM Core made and judged
//! (`research/reserve_vectors/vectors/sofi_range.bin`, its `setup`, `vault` and `escrow` rows).
//!
//! The reference (`successor_stream`) reads every accepted row's evidence and states `facts::sofi_successor`: the
//! values digest X of the operation's head (`econ::sofi_values`); the program reads it where the planner cuts it and
//! states the same fact. The read is the one proof that hashes the head's bytes, so it checks every rule whose bytes
//! the head holds (`econ::sofi_head_checks`: the envelopes, the state's owner and position, the status, the
//! reserves, the vault id, a market vault's policy and pair, an escrow's slots), the funding policies' count and each
//! funding policy, and escrow terms' structure and address. What ties the head to the step (its owner, position and
//! a setup's root) the step's proof checks through X (`econ_sofi`), so a row refused there is read here and its fact
//! is one no step proves. Rows refused by what the read checks fail in the program too.
use std::collections::BTreeMap;
use std::sync::OnceLock;

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use vault_step::econ;
use vault_step::reference::D32;
use vault_step::spx::PK_BYTES;
use vault_step::successor_seg_program::{
    BUDGET, Image, Plan, Signer, Streams, arm, compressed, hashed, planned_cuts, program_with, segment_hints, statement,
};
use vault_step::successor_stream::{self as stream, SLOTS};

const SOFI: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_range.bin");
/// One owner's two tokens, their policies naming one signer key, funding one market vault
/// (`reserve_vectors/tests/sofi_range_vectors.rs`, `sofi_shared_signer_with_cores_verdicts`).
const SHARED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_shared_signer.bin");

const MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    ss_statement(o)
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        // A parse error names a line of the composed source: show it.
        let (source, map) = vault_step::successor_seg_program::source_with(MAIN, SLOTS);
        // `SOFI_DUMP=path`: the composed source, to read an execution fault's line against.
        if let Ok(path) = std::env::var("SOFI_DUMP") {
            std::fs::write(path, &source).expect("write SOFI_DUMP");
        }
        if let Err(e) = zkdsl_compiler::parse_with_replacements(&source, &map) {
            let text = format!("{e:?}");
            let line = text.split("line ").nth(1).and_then(|t| t.split(':').next()).and_then(|n| n.parse::<usize>().ok());
            if let Some(n) = line {
                for (i, l) in source.lines().enumerate().skip(n.saturating_sub(6)).take(10) {
                    eprintln!("{:6} {l}", i + 1);
                }
            }
            panic!("the successor segment program does not parse: {text}");
        }
        program_with(MAIN, SLOTS)
    })
}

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

fn run(e: &[u8], plan: &Plan, k: usize, signer: &Signer, from: &D32, to: &D32) -> Result<usize, String> {
    let (first, last) = (k == 0, k + 1 == plan.segments.len());
    let mut w = Streams::default();
    segment_hints(e, &plan.segments[k], first, last, signer, &mut w);
    let mut entries = w.into_entries();
    entries.insert("t_io".to_string(), vec![statement(first, last, from, to).to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = entries.into_iter().collect();
    let r = execute(program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !r.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", r.unconstrained_reads.len()));
    }
    Ok(r.cycles)
}

fn run_plan(e: &[u8], plan: &Plan, signer: &Signer) -> Result<Vec<usize>, String> {
    (0..plan.segments.len())
        .map(|k| {
            let (from, to) = plan.digests(e, k, signer);
            run(e, plan, k, signer, &from, &to).map_err(|why| format!("segment {k}: {}", &why[..why.len().min(300)]))
        })
        .collect()
}

/// Every accepted SoFi row's evidence: the program states the reference's fact; the rows the read itself refuses
/// (the funding policies' count, a funded token that is not transferable, the reserves not the amounts, a market
/// policy not the state's, its pair not the funded commits or unordered, escrow terms not at the slots) fail in the
/// program.
#[test]
fn every_accepted_sofi_successor_evidence_states_the_reference_fact() {
    let f = econ::vector_fields(SOFI).expect("the SoFi vector");
    let (mut read, mut refused) = (Vec::new(), Vec::new());
    for r in rows(&f) {
        let cuts = planned_cuts(r.evidence, &BUDGET);
        let plan = Plan::new(r.evidence, &cuts);
        if r.verdict == "accepted" {
            let summary = stream::read(r.evidence).unwrap_or_else(|e| panic!("{}: the reference refuses: {}", r.name, e.0));
            let signed = stream::signed(&summary, &r.genesis, &r.device);
            let signer = Signer { key: &r.key, signed: &signed, credit: false };
            let fact = stream::sofi_successor_fact(r.evidence, &r.genesis, &r.device, &r.key)
                .unwrap_or_else(|| panic!("{}: the reference's fact", r.name));
            let n = plan.segments.len();
            assert_eq!(plan.digests(r.evidence, n - 1, &signer).1, fact, "{}: the fact the plan states", r.name);
            let cycles = run_plan(r.evidence, &plan, &signer).unwrap_or_else(|e| panic!("{}: {e}", r.name));
            // In a transition's one proof (`Plan::transition`): one segment, its steps under the read's cap of 63
            // (`ss_segment_of`, `assert log(n) < 64`), what it compresses.
            let one = Plan::transition(r.evidence);
            assert_eq!(one.segments.len(), 1, "{}: one segment", r.name);
            let steps = one.segments[0].steps.len();
            assert!(steps < 64, "{}: {steps} steps in one segment", r.name);
            eprintln!(
                "SOFI-SUCC {}: {} bytes, cuts {cuts:?}, hashed {:?}, cycles {cycles:?}; one proof: {steps} steps, {} compressed",
                r.name,
                r.evidence.len(),
                hashed(r.evidence, &plan),
                compressed(r.evidence, &one)[0]
            );
            read.push(r.name);
        } else if stream::read(r.evidence).is_err() {
            let signed = [0u8; 32];
            let signer = Signer { key: &r.key, signed: &signed, credit: false };
            let why = run_plan(r.evidence, &plan, &signer).expect_err("the program reads what its read refuses");
            eprintln!("SOFI-SUCC {} refused by the read: {}", r.name, &why[..why.len().min(160)]);
            refused.push(r.name);
        }
    }
    assert_eq!(read, ["a3", "a4", "a5", "a6", "b2", "b3", "x_setup_sig", "x_vault_sig"]);
    assert_eq!(
        refused,
        [
            "r_vault_amounts",
            "r_vault_policy",
            "r_vault_pair",
            "r_vault_funding",
            "r_vault_unordered",
            "r_vault_nontransferable",
            "r_escrow_terms"
        ],
        "the rows the read refuses"
    );
}

/// An escrow vault's creation whose genesis state's fee or release slot is not the object its market slot names
/// (Core: `escrow_creation_write_set`, all three slots the terms): the reference refuses it and the program's read
/// refuses it at the slots' equality. No vector row has it: an accepted escrow's evidence with one slot byte changed.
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
        let plan = Plan::new(&e, &planned_cuts(&e, &BUDGET));
        let signed = [0u8; 32];
        let signer = Signer { key: &row.key, signed: &signed, credit: false };
        let why = run_plan(&e, &plan, &signer).expect_err("the program reads an escrow whose slots differ");
        assert!(why.contains("ss_eq"), "{slot}: refused elsewhere than at the slots' equality: {why}");
        eprintln!("SOFI-SUCC a4, {slot} slot changed: refused by the read: {}", &why[..why.len().min(160)]);
    }
}

/// The cuts after every step of the program's, and inside every run of at least two bytes (its middle), by the
/// planner's own stepping (`Image::step`).
fn every_cut(e: &[u8]) -> (Vec<u64>, Vec<u64>) {
    let mut s = Image::start();
    let (mut steps, mut inside) = (Vec::new(), Vec::new());
    loop {
        let from = s.p;
        let Some(step) = s.step(e, None) else {
            return (steps, inside);
        };
        if arm::is_piece(step.arm) && s.p - from >= 2 {
            inside.push((from + s.p) / 2);
        }
        if steps.last() != Some(&s.p) {
            steps.push(s.p);
        }
    }
}

/// A market vault creation carrying two funding policies that name the same signer key (one owner's two tokens):
/// Core accepts it (`s4`), since it parses each carried policy on its own (`write_set.rs` `funded_tokens_permitted`;
/// `token_policy.rs` `creator_and_signers`, a key distinct within its own signer set). The program states the
/// reference's fact, as the planner cuts it, cut after every step and cut inside every run (so states inside the
/// second policy, between its keys, are carried from segment to segment). A creation whose second policy names one key
/// twice (`r_shared_dup`, Core: "names a signer twice") is refused by the reference and, on the planner's hints (the
/// planner reads past the key), by the program at the key's end (`ss_key`), at every segmentation.
#[test]
fn one_owners_two_funding_policies_are_read_and_a_key_twice_in_one_is_refused() {
    let f = econ::vector_fields(SHARED).expect("the shared-signer vector");
    let all = rows(&f);
    let names: Vec<&str> = all.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["r_shared_dup", "s4"]);
    for r in &all {
        let (steps, inside) = every_cut(r.evidence);
        let plans = [
            ("planned", Plan::new(r.evidence, &planned_cuts(r.evidence, &BUDGET))),
            ("cut after every step", Plan::new(r.evidence, &steps)),
            ("cut inside every run", Plan::new(r.evidence, &inside)),
        ];
        if r.name == "s4" {
            assert_eq!(r.verdict, "accepted");
            let summary = stream::read(r.evidence).unwrap_or_else(|e| panic!("s4: the reference refuses: {}", e.0));
            let stream::Operation::Sofi { .. } = summary.operation else { panic!("s4 is a SoFi step") };
            let signed = stream::signed(&summary, &r.genesis, &r.device);
            let signer = Signer { key: &r.key, signed: &signed, credit: false };
            let fact = stream::sofi_successor_fact(r.evidence, &r.genesis, &r.device, &r.key).expect("s4: the reference's fact");
            for (what, plan) in &plans {
                let n = plan.segments.len();
                assert_eq!(plan.digests(r.evidence, n - 1, &signer).1, fact, "s4 {what}: the fact the plan states");
                let cycles = run_plan(r.evidence, plan, &signer).unwrap_or_else(|e| panic!("s4 {what}: {e}"));
                eprintln!("SOFI-SUCC s4 {what}: {} segments, {} cycles", n, cycles.iter().sum::<usize>());
            }
        } else {
            assert!(r.verdict.starts_with("refused: ") && r.verdict.contains("names a signer twice"), "{}: {}", r.name, r.verdict);
            let why = stream::read(r.evidence).expect_err("the reference reads a policy naming a key twice");
            eprintln!("SOFI-SUCC {}: the reference refuses: {}", r.name, why.0);
            for (what, plan) in &plans {
                // The digest the device signed, of what the planner reads (past the key named twice).
                let end = &plan.segments[plan.segments.len() - 1].to;
                let signed = econ::substrate_sign_digest(&r.genesis, &r.device, &end.c_dsm_plus, &end.operation_digest);
                let signer = Signer { key: &r.key, signed: &signed, credit: false };
                let why = run_plan(r.evidence, plan, &signer).expect_err("the program reads a policy naming a key twice");
                assert!(why.contains("ss_key"), "{} {what}: refused elsewhere than at the key's end: {why}", r.name);
                eprintln!("SOFI-SUCC {} {what}: refused: {}", r.name, &why[..why.len().min(160)]);
            }
        }
    }
}
