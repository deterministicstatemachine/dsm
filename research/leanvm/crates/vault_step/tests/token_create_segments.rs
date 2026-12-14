//! Research build: token creation's two reads in the successor segment program (`guests/succ_seg.py`), run by the
//! interpreter on the creations DSM Core made and judged (`research/reserve_vectors/vectors/token_range.bin`, the
//! `create` rows):
//!
//! - the successor evidence of a creation (`CreateToken`, tag 20): the reference (`successor_stream`) reads every
//!   accepted creation's and states `facts::create_successor`; the program reads it cut where the planner says and
//!   states the same fact, each segment from the digest of the reference's own state at its cut. A creation whose
//!   fee is not the protocol's is refused by both.
//! - the anchored policy a creation's genesis release reads (`verify_genesis_release`, the policy mode): the
//!   reference (`successor_stream::anchored_policy`) accepts every accepted creation's policy and refuses those Core
//!   refused for the policy (a faucet rule, an allowlist without the creator, a supply past a balance, bytes that do
//!   not re-hash to the commit); the program states `facts::anchored_policy` of every policy the reference accepts,
//!   cut where the planner says, and fails on every one it refuses. A policy naming another creator, or another
//!   supply than the credit's, is read (the fact names the creator and the supply), and the step owing the fact
//!   names its own register and credit: the two facts differ.
use std::collections::BTreeMap;
use std::sync::OnceLock;

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use vault_step::econ;
use vault_step::reference::D32;
use vault_step::spx::PK_BYTES;
use vault_step::successor_seg_program::{
    BUDGET, Image, Plan, Signer, Streams, hashed, planned_cuts, planned_policy_cuts, program_with, segment_hints,
    statement,
};
use vault_step::successor_stream::{self as stream, SLOTS, State};

const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/token_range.bin");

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
    P.get_or_init(|| program_with(MAIN, SLOTS))
}

type Fields = BTreeMap<&'static str, &'static [u8]>;

fn fields() -> Fields {
    econ::vector_fields(TOKENS).expect("the token vector")
}

struct Row {
    name: String,
    verdict: String,
    evidence: &'static [u8],
    policy: &'static [u8],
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
                policy: field("policy"),
                commit: field("policy_commit").try_into().expect("32 bytes"),
                genesis: field("genesis").try_into().expect("32 bytes"),
                device: field("device").try_into().expect("32 bytes"),
                key: field("ak").try_into().expect("a key"),
            }
        })
        .collect()
}

/// One segment run, asserting its statement cells: its cycles, or the program's refusal.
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

/// Every segment of `plan` run from the digests the plan names: the cycles of each, or the first refusal.
fn run_plan(e: &[u8], plan: &Plan, signer: &Signer) -> Result<Vec<usize>, String> {
    (0..plan.segments.len())
        .map(|k| {
            let (from, to) = plan.digests(e, k, signer);
            run(e, plan, k, signer, &from, &to).map_err(|why| format!("segment {k}: {}", &why[..why.len().min(300)]))
        })
        .collect()
}

fn signed_of(r: &Row) -> D32 {
    let s = stream::read(r.evidence).expect("the reference reads it");
    stream::signed(&s, &r.genesis, &r.device)
}

/// Every accepted creation's successor evidence: the reference's fact, and the program's, over the planner's cuts
/// and with the plan's state at each cut the reference's.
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
        let cuts = planned_cuts(r.evidence, &BUDGET);
        let plan = Plan::new(r.evidence, &cuts);
        for seg in &plan.segments[1..] {
            let mut s = State::start();
            s.run_to(r.evidence, Some(seg.from.p)).expect("the reference reads to the cut");
            assert_eq!(seg.from, Image::of(&s), "{}: the state at {}", r.name, seg.from.p);
        }
        let n = plan.segments.len();
        assert_eq!(plan.digests(r.evidence, n - 1, &signer).1, fact, "{}: the fact the plan states", r.name);
        let cycles = run_plan(r.evidence, &plan, &signer).unwrap_or_else(|e| panic!("{}: {e}", r.name));
        eprintln!(
            "CREATE-SUCC {}: {} bytes, supply {supply}, cuts {cuts:?}, hashed {:?}, cycles {cycles:?}",
            r.name,
            r.evidence.len(),
            hashed(r.evidence, &plan)
        );
        read.push(r.name);
    }
    assert_eq!(read, ["a2", "c2", "d2", "d3", "e2", "e3", "g2", "g4"]);
}

/// A creation whose fee is not the protocol's: the reference refuses it, and the program's read of it fails.
#[test]
fn a_creation_paying_another_fee_is_refused() {
    let f = fields();
    let r = creations(&f).into_iter().find(|r| r.name == "r_fee").expect("r_fee");
    assert!(r.verdict.contains("creation fee"), "{}", r.verdict);
    let e = stream::read(r.evidence).expect_err("the reference refuses another fee");
    assert_eq!(e.0, "CreationFeeNotTheProtocols");
    // The program refuses wherever the fee is read, whatever it is told it states.
    let signed = [0u8; 32];
    let signer = Signer { key: &r.key, signed: &signed, credit: false };
    let plan = Plan::planned(r.evidence);
    assert!(run_plan(r.evidence, &plan, &signer).is_err(), "the program reads another fee");
}

/// Every creation's anchored policy: the reference's verdict, Core's, and the program's: the fact of every policy the
/// reference accepts, a failure on every other.
#[test]
fn every_creations_anchored_policy_is_read_as_core_reads_it() {
    let f = fields();
    let mut stated = Vec::new();
    let mut refused = Vec::new();
    for r in creations(&f) {
        let verdict = stream::anchored_policy(r.policy, &r.commit);
        let signed = [0u8; 32];
        let signer = Signer { key: &r.key, signed: &signed, credit: false };
        let cuts = planned_policy_cuts(r.policy, &r.commit, &BUDGET);
        let plan = Plan::policy(r.policy, &r.commit, &cuts);
        match verdict {
            Ok(a) => {
                let fact = stream::anchored_policy_fact(r.policy, &r.commit).expect("the fact");
                assert_eq!(plan.digests(r.policy, plan.segments.len() - 1, &signer).1, fact, "{}", r.name);
                let cycles = run_plan(r.policy, &plan, &signer).unwrap_or_else(|e| panic!("{}: {e}", r.name));
                let mine = (a.creator_genesis, a.creator_device) == (r.genesis, r.device);
                eprintln!(
                    "CREATE-POLICY {}: {} bytes, supply {}, creator the register's: {mine}, cuts {cuts:?}, hashed {:?}, cycles {cycles:?}",
                    r.name,
                    r.policy.len(),
                    a.supply,
                    hashed(r.policy, &plan)
                );
                stated.push(r.name);
            }
            Err(e) => {
                assert!(r.verdict.starts_with("refused"), "{}: the reference refuses ({}) what Core accepted", r.name, e.0);
                assert!(run_plan(r.policy, &plan, &signer).is_err(), "{}: the program reads a policy refused ({})", r.name, e.0);
                eprintln!("CREATE-POLICY {} refused: {} (Core: {})", r.name, e.0, r.verdict);
                refused.push(r.name);
            }
        }
    }
    assert_eq!(refused, ["r_allowlist", "r_supply_u64", "r_faucet_rule", "r_policy_hash"]);
    assert!(stated.contains(&"r_creator".to_string()) && stated.contains(&"r_supply".to_string()));
    // The creator's and the supply's refusals: the fact names the policy's, the step owes its own.
    for name in ["r_creator", "r_supply"] {
        let r = creations(&f).into_iter().find(|r| r.name == name).expect("the row");
        let a = stream::anchored_policy(r.policy, &r.commit).expect("read");
        let s = stream::read(r.evidence).expect("the creation reads");
        let stream::Operation::CreateToken { supply, .. } = s.operation else { panic!("a creation") };
        assert!(
            (a.creator_genesis, a.creator_device, a.supply) != (r.genesis, r.device, supply),
            "{name}: the policy's fact is the one the creation owes"
        );
    }
}
