//! Research build: the SoFi cell reader's program (`guests/sofi_cell.py`, mark 42) over every cell T's and U's
//! positions read (`reserve_vectors/vectors/sofi_cell_*.bin`), each segment run by the executor.
//!
//! Every honest reading proves, segment by segment, to F_cell over the reference's reading (set id, namespace, key,
//! seed, the value's entry id, no refusal owed). The busy readings hold entries before the leader's copy, which this
//! build does not read: they have no proof (named). Forged reads, their hints the forged reading's own, are refused by a
//! constraint of the program.
//!
//! `CE_CELLS=file:cell,..` runs only those cells.
use std::sync::OnceLock;

use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::sofi_cell_program::{self as sc, Plan, Reading, Streams, reading, statement, vector_reading};

const VECTORS: [(&str, &[u8]); 3] = [
    ("keyed_trader", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_keyed_trader.bin")),
    ("release_trader", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_release_trader.bin")),
    ("keyed_trader_u", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_keyed_trader_u.bin")),
];

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 42
    fi, la, i0, i1, o0, o1 = ce_segment()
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

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        if let Ok(path) = std::env::var("CE_DUMP") {
            std::fs::write(path, sc::source_with(SEG_MAIN).0).expect("the dump");
        }
        sc::program_with(SEG_MAIN)
    })
}

fn run_segment(plan: &Plan, k: usize, io: [F128; 8]) -> Result<(usize, usize), String> {
    let mut w = Streams::default();
    plan.hints(k, &mut w);
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = lean_vm_core::cpu::execute(program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok((run.cycles, run.mem_used))
}

/// Every segment of the plan run; Err at the first refused.
fn run_plan(plan: &Plan) -> Result<(usize, usize), String> {
    let n = plan.segments.len();
    let (mut cycles, mut mem) = (0, 0);
    for k in 0..n {
        let (from, to) = plan.digests(k);
        let (c, m) = run_segment(plan, k, statement(k == 0, k + 1 == n, &from, &to)).map_err(|e| format!("segment {k}: {e}"))?;
        cycles = cycles.max(c);
        mem = mem.max(m);
    }
    Ok((cycles, mem))
}

fn cells(f: &std::collections::BTreeMap<&str, &[u8]>) -> Vec<String> {
    let rows = std::str::from_utf8(f["rows"]).expect("rows");
    let mut out = Vec::new();
    for row in rows.split(',') {
        let n = u32::from_be_bytes(f[format!("{row}_cells").as_str()].try_into().expect("a count"));
        for c in 0..n {
            out.push(format!("{row}_c{c}"));
        }
    }
    out
}

#[test]
fn every_honest_cell_proves_to_f_cell() {
    let only: Option<Vec<String>> = std::env::var("CE_CELLS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let (mut proven, mut unread) = (0, vec![]);
    for (file, bytes) in VECTORS {
        let f = vector_fields(bytes).expect("the vector's fields");
        for cell in cells(&f) {
            let name = format!("{file}:{cell}");
            if only.as_ref().is_some_and(|o| !o.contains(&name)) {
                continue;
            }
            for variant in ["honest", "busy"] {
                let r = vector_reading(&f, &cell, variant).expect("a reading");
                let fin = reading(&r).expect("the reference reads it Final");
                match Plan::planned(&r) {
                    None => {
                        assert!(!r.leader.before.is_empty(), "{name} {variant}: only a leader with earlier entries is unread");
                        unread.push(format!("{name} {variant}"));
                    }
                    Some(plan) => {
                        assert!(fin.refused_owed.is_empty());
                        let (cycles, mem) = run_plan(&plan).unwrap_or_else(|e| panic!("{name} {variant}: {e}"));
                        eprintln!("CE {name:40} {variant:6} segments={} cycles={cycles} mem={mem}", plan.segments.len());
                        proven += 1;
                    }
                }
            }
        }
    }
    if only.is_none() {
        assert_eq!(proven, 55, "every honest reading");
        assert_eq!(unread.len(), 55, "every busy reading: its leader holds three entries before its copy");
    }
}

fn honest() -> Reading {
    let f = vector_fields(VECTORS[1].1).expect("fields");
    vector_reading(&f, "r_a_wins_c0", "honest").expect("r_a_wins' start cell")
}

#[track_caller]
fn refused(r: &Reading) {
    let plan = Plan::planned(r).expect("the program reads it");
    assert!(run_plan(&plan).is_err(), "a forged reading proves at {}", std::panic::Location::caller());
}

#[test]
fn forged_reads_are_refused_by_constraint() {
    let r = honest();
    assert!(reading(&r).is_ok());
    run_plan(&Plan::planned(&r).expect("read")).expect("the honest reading proves");
    // A draw past an accepted word.
    let mut x = r.clone();
    x.counters[0] += 1;
    refused(&x);
    // Another value.
    let mut x = r.clone();
    x.value[0] ^= 1;
    refused(&x);
    // A later link at another seat's position.
    let mut x = r.clone();
    let (a, b) = (x.later[0].position, x.later[1].position);
    x.later[0].position = b;
    x.later[1].position = if b + 1 < sc::ROUTE_LEN { b + 1 } else { a };
    if x.later[0].position < x.later[1].position {
        refused(&x);
    }
    // An altered digest after a later copy, before one.
    let mut x = r.clone();
    x.later[0].after.push([7; 32]);
    x.later[0].committed.index += 1;
    refused(&x);
    let mut x = r.clone();
    x.later[1].before.push([7; 32]);
    refused(&x);
    // An opening past the entries given, before the record.
    let mut x = r.clone();
    x.later[0].committed.index += 1;
    refused(&x);
    let mut x = r.clone();
    x.leader.committed.index = 0;
    refused(&x);
    // A broken chain link.
    let mut x = r.clone();
    x.leader.committed.commit.parent_digest[0] ^= 1;
    refused(&x);
    // A view of the leader by another seat's ByteCommit.
    let mut x = r.clone();
    x.later[0].leader_seen = x.later[0].committed.clone();
    refused(&x);
}
