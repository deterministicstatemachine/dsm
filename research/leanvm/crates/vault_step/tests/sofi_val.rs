//! Research build: SoFi validation of a swap, a close and a release (piece 4, `vault_step::sofi_val_program`).
//!
//! The rows are `reserve_vectors/vectors/sofi_val.bin`'s, each built with Core and given Core's `validate` verdict
//! (every setup valid). The reference's rule over each row's values and facts gives Core's verdict on every row: the
//! valid ones, each invalid one with Core's first reason, and no verdict where Core's is Incomplete.
use vault_step::econ::vector_fields;
use vault_step::sofi_val_program::{ev_of, op_of, rule, Outcome};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_val.bin");

fn rows() -> Vec<(String, Vec<u8>, Vec<u8>, String)> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names");
    names
        .split(',')
        .map(|n| {
            let g = |k: &str| f[format!("{n}_{k}").as_str()].to_vec();
            (n.to_string(), g("in"), g("ev"), String::from_utf8(g("verdict")).expect("a verdict"))
        })
        .collect()
}

#[test]
fn the_rule_gives_cores_verdict_on_every_row() {
    let mut seen = (0, 0, 0);
    for (name, i, e, core) in rows() {
        let (op, ev) = (op_of(&i).expect("the row's values"), ev_of(&e).expect("the row's facts"));
        let got = rule(&op, &ev);
        match &got {
            Outcome::Valid => seen.0 += 1,
            Outcome::Invalid(_) => seen.1 += 1,
            Outcome::Missing => seen.2 += 1,
        }
        match got.verdict() {
            Some(v) => assert_eq!(v, core, "{name}"),
            None => assert!(core.starts_with("incomplete: "), "{name}: no verdict, Core's {core}"),
        }
    }
    assert_eq!(seen, (8, 28, 2));
}

// ── the program (`guests/sofi_val.py`, mark 30) ─────────────────────────────────────────────────────────────────

use primitives::field::F128;
use std::sync::OnceLock;
use vault_step::sofi_val_program::{self as va, walk};

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 30
    fi, la, i0, i1, o0, o1 = va_segment()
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
        if let Ok(path) = std::env::var("VA_DUMP") {
            std::fs::write(path, va::source_with(SEG_MAIN).0).expect("the dump");
        }
        va::program_with(SEG_MAIN)
    })
}

fn run(w: va::Streams, io: [F128; 8]) -> Result<(usize, usize), String> {
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = lean_vm_core::cpu::execute(seg_program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok((run.cycles, run.mem_used))
}

fn fid(name: &str) -> [u8; 32] {
    *blake3::hash(name.as_bytes()).as_bytes()
}

#[test]
fn the_program_states_cores_verdict_on_every_row_and_refuses_a_forged_bit() {
    let (mut proved, mut refused, mut forged, mut worst) = (0, 0, 0, (0, 0));
    for (name, i, e, core) in rows() {
        let (op, ev) = (op_of(&i).expect("the row's values"), ev_of(&e).expect("the row's facts"));
        let (w, r) = walk(&op, &ev, &fid(&name), None);
        assert_eq!(r.outcome, rule(&op, &ev), "{name}: the walk is the rule");
        let io = va::statement(&r.fact());
        let got = run(w, io);
        match r.outcome.verdict() {
            Some(v) => {
                assert_eq!(v, core, "{name}");
                let (cycles, mem) = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                eprintln!("VA {name:28} {v:48} cycles {cycles:>8} mem {mem:>8}");
                worst = (worst.0.max(cycles), worst.1.max(mem));
                proved += 1;
                // A forged comparison bit and a forged lookup index, first, middle and last, each refused by a
                // constraint.
                let (nb, nj) = va::forgeable(&op, &ev);
                let picks = |n: usize| -> Vec<usize> {
                    let mut v = vec![0, n / 2, n.saturating_sub(1)];
                    v.dedup();
                    v.retain(|k| *k < n);
                    v
                };
                let forges = picks(nb).into_iter().map(va::Forge::Bit).chain(picks(nj).into_iter().map(va::Forge::Index));
                for f in forges {
                    let (wf, rf) = walk(&op, &ev, &fid(&name), Some(f));
                    assert_eq!(rf.outcome, r.outcome);
                    assert!(run(wf, io).is_err(), "{name}: {f:?} is refused");
                    forged += 1;
                }
            }
            None => {
                assert!(core.starts_with("incomplete: "), "{name}");
                assert!(got.is_err(), "{name}: an incomplete row has no proof");
                refused += 1;
            }
        }
    }
    eprintln!("VA proved {proved}, refused {refused}, forged hints refused {forged}, worst cycles {} mem {}", worst.0, worst.1);
    assert_eq!((proved, refused), (36, 2));
}
