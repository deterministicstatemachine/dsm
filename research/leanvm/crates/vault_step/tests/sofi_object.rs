//! Research build: the SoFi policy-object program (`guests/sofi_object.py`, `vault_step::sofi_object_program`).
//!
//! The rows are `reserve_vectors/vectors/sofi_object.bin`'s, each a market vault's three slots and the objects Core's
//! evidence holds under them, with Core's `VaultTerms::resolve` verdict. The reference states each object's fact
//! (`resolve`), and the reader's rule over a vault's three facts (`vault_terms`) gives Core's verdict on every row the
//! program has the objects of; the one row past the program's 1 MiB bound is named. Every object is read in segments
//! by the program to its fact, and a head claiming the bytes decode when they do not, or the reverse, is refused.
//!
//! The row past the bound (`r_market_past_bound`) is not a case Core reaches in production: a storage node refuses a
//! put over `MAX_IMMUTABLE_PAYLOAD_BYTES` (1 MiB, `dsm/src/storage_object.rs:47`) before hashing it
//! (`dsm_storage_node/src/api/objects/immutable.rs:103`), and a reader refuses a longer answer before holding it
//! (`storage_node_sdk.rs` `immutable_at`, `Bound::Limit(MAX_IMMUTABLE_PAYLOAD_BYTES)`). Its Invalid verdict comes from
//! evidence the vector builds directly.
use std::sync::OnceLock;

use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::sofi_object_program::{self as op, Plan, Streams, read_bytes, resolve, statement, vault_terms, CLASSES};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_object.bin");
/// The slots' classes by slot (market, fee, release) as the program's class indices.
const SLOT_CLASS: [usize; 3] = [0, 2, 1];

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 25
    fi, la, i0, i1, o0, o1 = so_segment()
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
        if let Ok(path) = std::env::var("SO_DUMP") {
            std::fs::write(path, op::source_with(SEG_MAIN).0).expect("the dump");
        }
        op::program_with(SEG_MAIN)
    })
}

fn run_segment(m: &[u8], plan: &Plan, k: usize, io: [F128; 8]) -> Result<(usize, usize), String> {
    let mut w = Streams::default();
    plan.hints(m, k, &mut w);
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = lean_vm_core::cpu::execute(seg_program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok((run.cycles, run.mem_used))
}

/// Every row: its name, slots, the read's bytes for each held object (by slot), Core's verdict.
fn rows() -> Vec<(String, [[u8; 32]; 3], [Option<Vec<u8>>; 3], String)> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    names
        .into_iter()
        .map(|n| {
            let slot = |k: usize| -> [u8; 32] { f[format!("{n}_slot{k}").as_str()].try_into().expect("32") };
            let obj = |k: usize| f.get(format!("{n}_obj{k}").as_str()).map(|o| read_bytes(CLASSES[SLOT_CLASS[k]].0, o));
            let v = String::from_utf8_lossy(f[format!("{n}_verdict").as_str()]).to_string();
            let (s, o) = ([slot(0), slot(1), slot(2)], [obj(0), obj(1), obj(2)]);
            (n.clone(), s, o, v)
        })
        .collect()
}

#[test]
fn sofi_object_reference_gives_cores_verdict_on_every_row() {
    let mut past_bound = vec![];
    for (name, slots, held, core) in rows() {
        let facts: Vec<Option<op::Resolved>> = held.iter().map(|m| m.as_ref().and_then(|m| resolve(m).ok())).collect();
        for (m, f) in held.iter().zip(&facts) {
            if let (Some(m), None) = (m, f) {
                assert_eq!(resolve(m), Err("an object past 1 MiB"), "{name}");
                past_bound.push(name.clone());
            }
        }
        let refs: Vec<Option<&op::Resolved>> = facts.iter().map(Option::as_ref).collect();
        let ours = vault_terms(slots, &refs);
        let agrees = match &ours {
            Ok(Ok((a, b, fee))) => *core == format!("market: {:02x?} {:02x?} {fee}", &a[..4], &b[..4]),
            Ok(Err(class)) => *core == format!("invalid: {class:#06x}"),
            Err(_) => core.starts_with("refused: "),
        };
        eprintln!("SO {name:22} reader: {ours:?}  Core: {core}");
        if past_bound.last() == Some(&name) {
            assert!(!agrees, "{name}: past the bound the reader has no verdict");
            continue;
        }
        assert!(agrees, "{name}: the reader's verdict is Core's");
    }
    assert_eq!(past_bound, ["r_market_past_bound"]);
}

#[test]
fn sofi_object_every_object_is_read_in_segments_and_a_forged_head_is_refused() {
    let (mut read, mut refused, mut worst_mem, mut worst_cycles) = (0, 0, 0, 0);
    for (name, _, held, _) in rows() {
        for m in held.iter().flatten() {
            let Ok(r) = resolve(m) else { continue };
            let plan = Plan::planned(m);
            let fact = r.fact();
            for k in 0..plan.segments.len() {
                let (from, to) = plan.digests(k, &fact);
                let io = statement(k == 0, k + 1 == plan.segments.len(), &from, &to);
                let (cycles, mem) = run_segment(m, &plan, k, io).unwrap_or_else(|e| panic!("{name} segment {k}: {e}"));
                worst_mem = worst_mem.max(mem);
                worst_cycles = worst_cycles.max(cycles);
            }
            read += 1;
            // The head claiming the reverse of what the bytes say: no run of the first segment.
            let mut forged = plan.clone();
            forged.forged = Some(!r.decodes);
            let (from, to) = forged.digests(0, &fact);
            let io = statement(true, forged.segments.len() == 1, &from, &to);
            let ran = std::panic::catch_unwind(|| run_segment(m, &forged, 0, io)).map_or(false, |r| r.is_ok());
            assert!(!ran, "{name}: a head claiming decodes={} runs", !r.decodes);
            refused += 1;
            eprintln!("SO {name:22} class={} bytes={} segments={} decodes={}", r.class, m.len() - 6, plan.segments.len(), r.decodes);
        }
    }
    eprintln!("SO {read} objects read, {refused} forged heads refused; worst segment cycles={worst_cycles} memory={worst_mem}");
}
