//! Research build: the SoFi escrow-terms program (`guests/sofi_terms.py`, `vault_step::sofi_terms_program`).
//!
//! The rows are `reserve_vectors/vectors/sofi_terms.bin`'s (signed terms) and `sofi_computed_terms.bin`'s (computed
//! terms, 0x0067), each an escrow vault's slots, the bytes Core's evidence
//! holds under them, the operation and the outcome a release names, with Core's verdict. The reference states each
//! object's fact (`resolve`), and the reader's rule over it (`terms_rule`) gives Core's verdict on every row. Every
//! object is read in segments by the program to its fact, and a read claiming the bytes decode when they do not, or the
//! reverse, is refused.
use std::sync::OnceLock;

use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::sofi_terms_program::{self as tp, Plan, Streams, read_bytes, resolve, statement, terms_rule};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_terms.bin");
const COMPUTED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_computed_terms.bin");
const DUEL: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel.bin");

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 26
    fi, la, i0, i1, o0, o1 = te_segment()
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
        if let Ok(path) = std::env::var("TE_DUMP") {
            std::fs::write(path, tp::source_with(SEG_MAIN).0).expect("the dump");
        }
        tp::program_with(SEG_MAIN)
    })
}

/// Why a segment has no run: refused by a constraint (`Constraint`), or for want of a hint or another reason
/// (`Other`), which no refusal test counts.
#[derive(Debug)]
pub enum NoRun {
    Constraint(String),
    Other(String),
}

fn run_segment(m: &[u8], plan: &Plan, k: usize, io: [F128; 8]) -> Result<(usize, usize), NoRun> {
    let mut w = Streams::default();
    plan.hints(m, k, &mut w);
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
    pub slots: [[u8; 32]; 3],
    pub m: Option<Vec<u8>>,
    pub query: Vec<u8>,
    pub release: bool,
    pub core: String,
}

fn rows() -> Vec<Row> {
    rows_of(VECTOR)
}

fn rows_of(vector: &[u8]) -> Vec<Row> {
    let f = vector_fields(vector).expect("the vector's fields");
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    names
        .into_iter()
        .map(|n| {
            let slot = |k: usize| -> [u8; 32] { f[format!("{n}_slot{k}").as_str()].try_into().expect("32") };
            Row {
                slots: [slot(0), slot(1), slot(2)],
                m: f.get(format!("{n}_obj").as_str()).map(|o| read_bytes(o)),
                query: f[format!("{n}_query").as_str()].to_vec(),
                release: f[format!("{n}_op").as_str()] == b"release",
                core: String::from_utf8_lossy(f[format!("{n}_verdict").as_str()]).to_string(),
                name: n,
            }
        })
        .collect()
}

fn hex4(d: &[u8]) -> String {
    d[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether the reader's verdict over the fact is Core's.
pub fn agrees(row: &Row, fact: Option<&tp::Resolved>) -> bool {
    match terms_rule(row.slots, fact, row.release) {
        Ok(Ok((token, k, (g, _)))) => row.core == format!("escrow: {} {} {}", hex4(&token), hex4(&k), hex4(&g)),
        Ok(Err("OutcomeHasNoBranch")) => {
            let f = fact.expect("a fact");
            row.core == format!("escrow: {} {} none", hex4(&f.token), hex4(&f.k_verdict))
        }
        Ok(Err(why)) => row.core == format!("invalid: {why}"),
        Err(_) => row.core.starts_with("refused: "),
    }
}

#[test]
fn sofi_terms_reference_gives_cores_verdict_on_every_row() {
    let all = rows();
    assert_eq!(all.len(), 34);
    for row in &all {
        let fact = row.m.as_ref().map(|m| resolve(m, &row.query).expect("a fact"));
        eprintln!("ST {:18} reader: {:?}  Core: {}", row.name, terms_rule(row.slots, fact.as_ref(), row.release), row.core);
        assert!(agrees(row, fact.as_ref()), "{}: the reader's verdict is Core's", row.name);
    }
}

#[test]
fn sofi_computed_terms_reference_gives_cores_verdict_on_every_row() {
    let all = rows_of(COMPUTED);
    assert_eq!(all.len(), 23);
    for row in &all {
        let fact = row.m.as_ref().map(|m| resolve(m, &row.query).expect("a fact"));
        eprintln!("SC {:18} reader: {:?}  Core: {}", row.name, terms_rule(row.slots, fact.as_ref(), row.release), row.core);
        assert!(agrees(row, fact.as_ref()), "{}: the reader's verdict is Core's", row.name);
        if let Some(f) = &fact {
            assert_eq!(f.computed, f.decodes, "{}: a decoding row of computed terms is computed", row.name);
        }
    }
}

/// The computed terms' `K_match` is the match cell a duel fact names (mark 24): row `c_duel` carries the `Y` and the
/// table of `sofi_duel.bin`'s row `v00`, and the reference's `K_match` is that row's cell, Core's, and the duel
/// program's `match_cell` of the match's own bytes.
#[test]
fn sofi_computed_terms_k_match_is_the_duel_facts_match_cell() {
    let f = vector_fields(COMPUTED).expect("the vector's fields");
    let duel = vector_fields(DUEL).expect("the duel vector's fields");
    let row = rows_of(COMPUTED).into_iter().find(|r| r.name == "c_duel").expect("the row");
    let terms = resolve(row.m.as_ref().expect("bytes"), &row.query).expect("a fact");
    assert!(terms.decodes && terms.computed);
    let duel_row = std::str::from_utf8(f["c_duel_row"]).expect("a row name");
    let fact = vault_step::sofi_duel_program::resolve(duel[format!("{duel_row}_bytes").as_str()]).expect("a duel fact");
    assert_eq!(terms.k_verdict.as_slice(), f["c_duel_match"], "Core's K_match");
    assert_eq!(terms.k_verdict.as_slice(), duel[format!("{duel_row}_cell").as_str()], "the duel row's cell");
    assert_eq!(terms.k_verdict, fact.match_cell, "the duel fact's K_match");
    let others: Vec<_> = rows_of(COMPUTED).into_iter().filter(|r| r.name == "c_a").collect();
    let other = resolve(others[0].m.as_ref().expect("bytes"), &others[0].query).expect("a fact");
    assert_ne!(other.k_verdict, fact.match_cell, "another match's terms name another cell");
}

#[test]
fn sofi_terms_every_object_is_read_in_segments_and_a_forged_read_is_refused() {
    read_all(rows(), "ST");
}

#[test]
fn sofi_computed_terms_every_object_is_read_in_segments_and_a_forged_read_is_refused() {
    read_all(rows_of(COMPUTED), "SC");
}

fn read_all(all: Vec<Row>, tag: &str) {
    let only: Option<Vec<String>> = std::env::var("ST_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let (mut read, mut refused, mut worst_mem, mut worst_cycles) = (0, 0, 0, 0);
    for row in all.iter().filter(|r| only.as_ref().is_none_or(|o| o.contains(&r.name))) {
        let Some(m) = &row.m else { continue };
        let r = resolve(m, &row.query).expect("a fact");
        let plan = Plan::planned(m, &row.query);
        let fact = r.fact();
        for k in 0..plan.segments.len() {
            let (from, to) = plan.digests(k, &fact);
            let io = statement(k == 0, k + 1 == plan.segments.len(), &from, &to);
            let (cycles, mem) = run_segment(m, &plan, k, io).unwrap_or_else(|e| panic!("{} segment {k}: {e:?}", row.name));
            worst_mem = worst_mem.max(mem);
            worst_cycles = worst_cycles.max(cycles);
        }
        read += 1;
        // The read claiming the reverse of what the bytes say, with every hint its claimed path pops: a constraint
        // refuses it, and no segment stops for want of a hint.
        let mut forged = plan.clone();
        forged.forged = Some(!r.decodes);
        let mut by_constraint = 0;
        for k in 0..forged.segments.len() {
            let (from, to) = forged.digests(k, &fact);
            let io = statement(k == 0, k + 1 == forged.segments.len(), &from, &to);
            match run_segment(m, &forged, k, io) {
                Ok(_) => {}
                Err(NoRun::Constraint(e)) => {
                    eprintln!("{tag} {:18} forged decodes={} segment {k} refused: {e}", row.name, !r.decodes);
                    by_constraint += 1;
                }
                Err(NoRun::Other(e)) => panic!("{}: a forged read stops on something other than a constraint: {e}", row.name),
            }
        }
        assert!(by_constraint > 0, "{}: a read claiming decodes={} runs", row.name, !r.decodes);
        refused += 1;
        eprintln!("{tag} {:18} bytes={} segments={} decodes={} found={}", row.name, m.len() - 6, plan.segments.len(), r.decodes, r.recipient.is_some());
    }
    eprintln!("{tag} {read} objects read, {refused} forged reads refused; worst segment cycles={worst_cycles} memory={worst_mem}");
}
