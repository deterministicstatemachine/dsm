//! Research build: the vault side of SoFi validation (piece 5, `vault_step::sofi_ws_program`).
//!
//! The rows are `reserve_vectors/vectors/sofi_ws.bin`'s, each built with Core and given Core's `validate` verdict:
//! piece 4's rows and the vault side's own. Each record is one DLV core whose side Core computes, with the side's code
//! from Core's `swap_vault_post` / `retire_vault_post` and `check_vault_write_set`'s rule. The reference gives that
//! code on every record, and where a row's verdict is a side's reason, a side of the row gives it.
use vault_step::econ::vector_fields;
use vault_step::sofi_val_program::code::NAMES;
use vault_step::sofi_ws_program::{self as ws, rule, sides_of, walk};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_ws.bin");

/// The side's reasons, by discriminant.
const SIDE: [u8; 8] = [8, 9, 10, 11, 14, 20, 23, 27];

fn rows() -> Vec<(String, Vec<(ws::WsIn, u8)>, String)> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names");
    names
        .split(',')
        .map(|n| {
            let g = |k: &str| f[format!("{n}_{k}").as_str()].to_vec();
            (n.to_string(), sides_of(&g("ws")).expect("the row's sides"), String::from_utf8(g("verdict")).expect("a verdict"))
        })
        .collect()
}

#[test]
fn the_rule_gives_cores_side_on_every_record() {
    let (mut records, mut by_code) = (0, std::collections::BTreeMap::<u8, usize>::new());
    for (name, sides, core) in rows() {
        for (x, c) in &sides {
            assert_eq!(rule(x), *c, "{name}: core {}", x.core_index);
            *by_code.entry(*c).or_default() += 1;
            records += 1;
        }
        if core == "valid" {
            assert!(sides.iter().all(|(_, c)| *c == 0), "{name}: a valid row's sides are all 0");
        } else if let Some(reason) = core.strip_prefix("invalid: ") {
            let d = NAMES.iter().position(|n| *n == reason).expect("Core's reason") as u8;
            if SIDE.contains(&d) && name.starts_with("w_") {
                assert!(sides.iter().any(|(_, c)| *c == d), "{name}: a side gives Core's {reason}");
            }
        }
    }
    eprintln!("WS records {records}, by code {by_code:?}");
    let codes: Vec<u8> = by_code.keys().copied().collect();
    assert_eq!(codes, vec![0, 8, 9, 10, 11, 14, 20, 23, 27], "every side verdict has a record");
}

// ── the program (`guests/sofi_ws.py`, mark 31) ──────────────────────────────────────────────────────────────────

use primitives::field::F128;
use std::sync::OnceLock;

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 31
    fi, la, i0, i1, o0, o1 = ws_segment()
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
        if let Ok(path) = std::env::var("WS_DUMP") {
            std::fs::write(path, ws::source_with(SEG_MAIN).0).expect("the dump");
        }
        ws::program_with(SEG_MAIN)
    })
}

fn run(w: ws::Streams, io: [F128; 8]) -> Result<(usize, usize), String> {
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
fn the_program_states_cores_side_on_every_record_and_refuses_a_forged_hint() {
    let only: Option<Vec<String>> = std::env::var("WS_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let (mut proved, mut forged, mut worst) = (0, 0, (0, 0));
    for (name, sides, _) in rows() {
        if only.as_ref().is_some_and(|o| !o.contains(&name)) {
            continue;
        }
        for (x, c) in &sides {
            let tag = format!("{name}/{}", x.core_index);
            let (w, r) = walk(x, &fid(&tag), None);
            assert_eq!(r.code, *c, "{tag}: the walk is Core's side");
            let io = ws::statement(&r.fact());
            let (cycles, mem) = run(w, io).unwrap_or_else(|e| panic!("{tag}: {e}"));
            eprintln!("WS {tag:28} code {c:>3} cycles {cycles:>8} mem {mem:>8}");
            worst = (worst.0.max(cycles), worst.1.max(mem));
            proved += 1;
            // A forged comparison bit, first, middle and last, and a forged quotient, each refused by a constraint.
            let nb = ws::forgeable(x);
            let mut picks = vec![0, nb / 2, nb.saturating_sub(1)];
            picks.dedup();
            let mut forges: Vec<ws::Forge> = picks.into_iter().filter(|k| *k < nb).map(ws::Forge::Bit).collect();
            if ws::divides(x) {
                forges.push(ws::Forge::Quotient);
            }
            for f in forges {
                let (wf, _) = walk(x, &fid(&tag), Some(f));
                assert!(run(wf, io).is_err(), "{tag}: {f:?} is refused");
                forged += 1;
            }
        }
    }
    eprintln!("WS proved {proved}, forged hints refused {forged}, worst cycles {} mem {}", worst.0, worst.1);
}
