//! The SoFi verdict reader (`guests/sofi_verdict.py`, mark 43) against Core's `verdict_occupying` on every verdict of
//! `reserve_vectors/vectors/sofi_verdict.bin` and the signed releases of `sofi_release_trader.bin` (s_a_win, s_b_win,
//! s_wrong_signer at o8's verdict cell).
//!
//! The reference ([`resolve`]) gives Core's verdict on every row. Every accepted verdict runs, segment by segment, each
//! signature alone in its segment, the segments' digests chaining to F_verdict. Every refused verdict whose bytes the
//! prover reads as if they were authoritative is refused by a constraint of the program, named here.
use std::sync::OnceLock;

use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::sofi_verdict_program::{self as vp, Plan, Streams, resolve, statement_cells};

const VERDICTS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_verdict.bin");
const RELEASES: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_release_trader.bin");

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 43
    fi, la, i0, i1, o0, o1 = vd_segment()
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn seg_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        if let Ok(path) = std::env::var("VD_DUMP") {
            std::fs::write(path, vp::source_with(SEG_MAIN).0).expect("the dump");
        }
        vp::program_with(SEG_MAIN)
    })
}

#[derive(Debug)]
pub enum NoRun {
    Constraint(String),
    Other(String),
}

fn run_segment(e: &[u8], plan: &Plan, k: usize, io: [F128; 8]) -> Result<(usize, usize), NoRun> {
    let mut w = Streams::default();
    plan.hints(e, k, &mut w);
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = lean_vm_core::cpu::execute(seg_program(), &witness, [F128::new(0, 0); 2]).map_err(|e| match e.fault {
        lean_vm_core::cpu::Fault::Witness(_) => NoRun::Other(format!("{e}")),
        _ => NoRun::Constraint(format!("{e}")),
    })?;
    if !run.unconstrained_reads.is_empty() {
        return Err(NoRun::Other(format!("{} cells read before anything wrote them", run.unconstrained_reads.len())));
    }
    Ok((run.cycles, run.mem_used))
}

pub struct Row {
    pub name: String,
    pub bytes: Vec<u8>,
    pub cell: [u8; 32],
    pub core: String,
}

fn rows() -> Vec<Row> {
    let mut out = Vec::new();
    let f = vector_fields(VERDICTS).expect("the vector's fields");
    for n in std::str::from_utf8(f["rows"]).unwrap().split(',') {
        out.push(Row {
            name: n.to_string(),
            bytes: f[format!("{n}_bytes").as_str()].to_vec(),
            cell: f[format!("{n}_cell").as_str()].try_into().expect("32"),
            core: String::from_utf8_lossy(f[format!("{n}_core").as_str()]).to_string(),
        });
    }
    let r = vector_fields(RELEASES).expect("the releases' fields");
    let cell: [u8; 32] = r["o8_verdict_cell"].try_into().expect("32");
    for n in ["s_a_win", "s_b_win", "s_wrong_signer"] {
        out.push(Row {
            name: n.to_string(),
            bytes: r[format!("{n}_verdict_bytes").as_str()].to_vec(),
            cell,
            core: String::from_utf8_lossy(r[format!("{n}_verdict_occupying").as_str()]).to_string(),
        });
    }
    out
}

fn agrees(row: &Row, got: &Result<vp::Resolved, vp::Refused>) -> bool {
    match got {
        Ok(r) => row.core == format!("accepted: {}", String::from_utf8_lossy(&r.outcome)),
        Err(why) => row.core.starts_with(&format!("refused: {why}")),
    }
}

#[test]
fn sofi_verdict_reference_gives_cores_verdict_on_every_row() {
    let all = rows();
    assert_eq!(all.len(), 11);
    for row in &all {
        let got = resolve(&row.bytes, &row.cell);
        eprintln!("SV {:16} reader: {:?}  Core: {}", row.name, got.as_ref().map(|r| String::from_utf8_lossy(&r.outcome).to_string()), row.core);
        assert!(agrees(row, &got), "{}: the reader's verdict is Core's", row.name);
    }
}

/// Every segment of the plan, each with its statement: the first from the start, each next from where the last
/// ended, the last stating `fact`. The worst cycles and memory, and whether every segment ran.
fn run_plan(e: &[u8], plan: &Plan, fact: &[u8; 32]) -> Result<(usize, usize), (usize, NoRun)> {
    let (mut cy, mut mem) = (0, 0);
    for k in 0..plan.segments.len() {
        let (from, to) = plan.digests(k, fact);
        let io = statement_cells(k == 0, k + 1 == plan.segments.len(), &from, &to);
        let (c, m) = run_segment(e, plan, k, io).map_err(|n| (k, n))?;
        cy = cy.max(c);
        mem = mem.max(m);
    }
    Ok((cy, mem))
}

#[test]
fn sofi_verdict_every_authoritative_verdict_runs() {
    for row in rows() {
        let Ok(r) = resolve(&row.bytes, &row.cell) else { continue };
        let plan = Plan::planned(&row.bytes, &r.outcome);
        let signs = (0..plan.segments.len()).filter(|&k| plan.signs(k)).count();
        assert_eq!(signs, r.decoded.signatures.len(), "{}: each signature alone in its segment", row.name);
        for k in 0..plan.segments.len() {
            assert!(!plan.signs(k) || plan.segments[k].steps.len() == 1, "{}: a signature's segment holds it alone", row.name);
        }
        let (cy, mem) = run_plan(&row.bytes, &plan, &r.fact()).unwrap_or_else(|(k, e)| panic!("{}: segment {k}: {e:?}", row.name));
        eprintln!("SV {:16} {} segments, worst {cy} cycles, memory {mem}", row.name, plan.segments.len());
    }
}

/// The prover reads the bytes as an authoritative verdict with the outcome `claimed` (its hints all from the bytes
/// as they stand): the run stops at a constraint, in the segment `at`.
fn refused_at(row: &Row, claimed: &[u8], fact: [u8; 32]) -> (usize, String) {
    let plan = Plan::planned(&row.bytes, claimed);
    match run_plan(&row.bytes, &plan, &fact) {
        Ok(_) => panic!("{}: a refused verdict ran", row.name),
        Err((k, NoRun::Constraint(why))) => (k, why),
        Err((k, NoRun::Other(why))) => panic!("{}: segment {k} stopped short of a constraint: {why}", row.name),
    }
}

#[test]
fn sofi_verdict_refused_verdicts_are_refused_by_constraint() {
    let all = rows();
    let row = |n: &str| all.iter().find(|r| r.name == n).expect("a row");
    // The fact such a run would state: the one its bytes would give with the query claimed.
    let claimed_fact = |r: &Row, outcome: &[u8]| -> [u8; 32] {
        let d = vp::decode(&r.bytes).expect("it decodes");
        let fake = vp::Resolved { entry_id: vault_step::fact::entry_digest(&r.bytes), k_verdict: vp::cell_of(&d), outcome: outcome.to_vec(), entry: 0, decoded: d };
        fake.fact()
    };
    // A signer not the outcome's: signature 0's signer is not the outcome entry's signer 0 (vd_sig's key check).
    for n in ["s_wrong_signer", "v_wrong_signer"] {
        let r = row(n);
        let (k, why) = refused_at(r, b"a-win", claimed_fact(r, b"a-win"));
        eprintln!("SV {n}: refused in segment {k}: {why}");
        assert!(vp::Plan::planned(&r.bytes, b"a-win").signs(k), "{n}: refused in the signature's segment");
        assert!(why.contains("in vd_sig"), "{n}: vd_sig's key check (key == the entry's signer j)");
    }
    // A signature over other bytes: the SPX256f check over m(a-win) does not reach the signer's root (sx_verify).
    let r = row("v_other_bytes");
    let (k, why) = refused_at(r, b"a-win", claimed_fact(r, b"a-win"));
    eprintln!("SV v_other_bytes: refused in segment {k}: {why}");
    assert!(vp::Plan::planned(&r.bytes, b"a-win").signs(k));
    assert!(why.contains("in sx_verify_digest"), "the hypertree's root is the signer's (n0 == p0)");
    // An outcome not in the table, the prover naming a-win as the query (an entry matches it): the outcome's bytes are
    // not the query (vd_out's label check).
    let r = row("v_not_in_table");
    let (k, why) = refused_at(r, b"a-win", claimed_fact(r, b"a-win"));
    eprintln!("SV v_not_in_table (query a-win): refused in segment {k}: {why}");
    assert_eq!(k, 0);
    assert!(why.contains("in vd_out") && why.contains("had 0:6e69772d61, new 0:6e69772d63"), "vd_out: the outcome's label is the query");
    // The same, the prover naming the outcome c-win itself: no entry is it, so none is found (vd_out's found check).
    let (k, why) = refused_at(r, b"c-win", claimed_fact(r, b"c-win"));
    eprintln!("SV v_not_in_table (query c-win): refused in segment {k}: {why}");
    assert_eq!(k, 0);
    assert!(why.contains("in vd_out") && why.contains("had 0:1, new 0:0"), "vd_out: an entry was the query (found)");
    // Three of the outcome's four signers: the signature count is not the entry's signer count (vd_out).
    let r = row("v_four_short");
    let (k, why) = refused_at(r, b"a-win", claimed_fact(r, b"a-win"));
    eprintln!("SV v_four_short: refused in segment {k}: {why}");
    assert_eq!(k, 0);
    assert!(why.contains("in vd_out") && why.contains("had 0:10, new 0:8"), "vd_out: the signature count is the entry's signer count");
}
