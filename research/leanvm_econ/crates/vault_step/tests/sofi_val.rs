//! Research build: SoFi validation of a swap, a close and a release (piece 4, `vault_step::sofi_val_program`).
//!
//! The rows are `reserve_vectors/vectors/sofi_val.bin`'s, each built with Core and given Core's `validate` verdict
//! (every setup valid). The reference's rule over each row's values and facts gives Core's verdict on every row: the
//! valid ones, each invalid one with Core's first reason, and no verdict where Core's is Incomplete. Each row's parent
//! bit (whether P(E)'s closure carries P's parent reference, the exercise reader's) is `sofi_val_parent.bin`'s, which
//! adds the rows whose closure does not carry it.
use vault_step::econ::vector_fields;
use vault_step::sofi_val_program::{ev_of, op_of, rule, Outcome};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_val.bin");
const PARENT: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_val_parent.bin");

/// Each row: its name, `{row}_in`, `{row}_ev`, Core's verdict and the parent bit.
fn rows() -> Vec<(String, Vec<u8>, Vec<u8>, String, bool)> {
    let p = vector_fields(PARENT).expect("the parent vector's fields");
    let mut out = vec![];
    for (v, own) in [(VECTOR, false), (PARENT, true)] {
        let f = vector_fields(v).expect("the vector's fields");
        let names = std::str::from_utf8(f["rows"]).expect("names");
        for n in names.split(',') {
            let g = |k: &str| f[format!("{n}_{k}").as_str()].to_vec();
            let member = p[format!("{n}_member").as_str()];
            assert!(member == [1] || member == [0], "{n}: one parent bit");
            assert_eq!(member == [0], own, "{n}: the parent bit is clear exactly on the parent vector's rows");
            out.push((n.to_string(), g("in"), g("ev"), String::from_utf8(g("verdict")).expect("a verdict"), member == [1]));
        }
    }
    out
}

#[test]
fn the_rule_gives_cores_verdict_on_every_row() {
    let mut seen = (0, 0, 0);
    for (name, i, e, core, member) in rows() {
        let (op, ev) = (op_of(&i, member).expect("the row's values"), ev_of(&e).expect("the row's facts"));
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
    assert_eq!(seen, (8, 34, 2));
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
    for (name, i, e, core, member) in rows() {
        let (op, ev) = (op_of(&i, member).expect("the row's values"), ev_of(&e).expect("the row's facts"));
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
    assert_eq!((proved, refused), (42, 2));
}

/// The parent bit is the operation's element of tag 11: the other bit gives another FP_op (so the carry, comparing
/// FP_op with F_claim's elements, F_ex's FP_op and F_ex's parent bit, takes no fact with a forged bit), and a hint that
/// is not a bit is refused by the program.
#[test]
fn the_parent_bit_enters_fp_op_and_must_be_a_bit() {
    let mut checked = 0;
    for (name, i, e, core, member) in rows() {
        let (op, ev) = (op_of(&i, member).expect("the row's values"), ev_of(&e).expect("the row's facts"));
        let (w, r) = walk(&op, &ev, &fid(&name), None);
        if r.outcome.verdict().is_none() {
            continue;
        }
        let flipped = vault_step::sofi_val_program::Op { member: !member, ..op.clone() };
        let (_, rf) = walk(&flipped, &ev, &fid(&name), None);
        assert_ne!(rf.fp_op, r.fp_op, "{name}: the other parent bit, another FP_op");
        if !member {
            assert_eq!(core, format!("invalid: {}", if name == "p_no_parent_void" { "VoidRootIsNotThePreRoot" } else { "ParentReferenceNotInClosure" }));
            let mut wf = w.into_entries();
            let m = wf.get_mut("va_m").expect("the parent bit's hint");
            assert_eq!(m, &vec![vec![F128::new(0, 0)]]);
            m[0][0] = F128::new(2, 0);
            let witness: Vec<(String, Vec<Vec<F128>>)> = wf.into_iter().collect();
            let run = lean_vm_core::cpu::execute(seg_program(), &witness_with_io(witness, va::statement(&r.fact())), [F128::new(0, 0); 2]);
            assert!(run.is_err(), "{name}: a parent bit of 2 is refused");
            checked += 1;
        }
    }
    assert_eq!(checked, 6);
}

fn witness_with_io(mut w: Vec<(String, Vec<Vec<F128>>)>, io: [F128; 8]) -> Vec<(String, Vec<Vec<F128>>)> {
    w.push(("t_io".to_string(), vec![io.to_vec()]));
    w
}
