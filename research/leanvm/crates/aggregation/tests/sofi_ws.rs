//! Research build: the vault side of SoFi validation (`reserve_vectors/vectors/sofi_ws.bin`, each row built with Core
//! and given Core's `validate` verdict, one record for each DLV core whose side Core computes), each record proven
//! through the third program's node (`aggregation::sofi::ws`, mark 31) to F_ws, the proof's statement: F's identity,
//! B's branch, FP_op and FP_ev over the side's elements, the vault and the side's code. Every record proves and the
//! proof states Core's code (0, or the side's first Invalid). Each proof is held under 2^24 committed words (no
//! signature in it).
//!
//! `WS_ROWS=a,b` proves only those rows' records.
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_val_program::Entry;
use vault_step::sofi_ws_program::{rule, sides_of, WsIn};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_ws.bin");
const GATE: usize = 1 << 24;

/// One record proven: (proofs, worst committed words).
fn prove(tag: &str, x: &WsIn) -> (usize, usize) {
    let fid = vault_step::reference::h(b"sofi-ws test identity", &[tag.as_bytes()]);
    let (r, out) = aggregation::sofi::ws::<StableProver>(x, &fid).unwrap_or_else(|e| panic!("{tag}: {e:?}"));
    assert_eq!(r.code, rule(x), "{tag}: the proof states the rule's side");
    for (claims, proof) in &out.proofs {
        assert!(proof.verify_sofi(claims), "{tag} verifies");
    }
    let mut worst = 0;
    for (s, _) in &out.stats {
        assert!(s.total_committed < GATE, "{tag}: {} committed words", s.total_committed);
        worst = worst.max(s.total_committed);
    }
    let run = out.run().0.economic.expect("a statement");
    assert_eq!(run.kind, aggregation::EconomicKind::SofiWsSegment);
    assert_eq!((run.device[0], run.device[16]), (1, 1), "{tag}: one segment, the whole read");
    assert_eq!(run.genesis, r.fact(), "{tag}: the proof states F_ws");
    (out.proofs.len(), worst)
}

#[test]
fn every_ws_record_proves_to_cores_side() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("WS_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(names.len(), 62);
    let (mut worst_all, mut proved) = (0, 0);
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let g = |k: &str| f[format!("{name}_{k}").as_str()].to_vec();
        let core = String::from_utf8(g("verdict")).expect("a verdict");
        for (x, c) in sides_of(&g("ws")).expect("the row's sides") {
            let tag = format!("{name}/{}", x.core_index);
            assert_eq!(rule(&x), c, "{tag}: the rule is Core's side");
            let started = std::time::Instant::now();
            let (proofs, worst) = prove(&tag, &x);
            proved += 1;
            worst_all = worst_all.max(worst);
            eprintln!(
                "WS {tag:28} code={c:>2} proofs={proofs} worst={worst} margin={} ms={} Core={core}",
                GATE - worst,
                started.elapsed().as_millis()
            );
        }
    }
    if only.is_none() {
        assert_eq!(proved, 73);
    }
    eprintln!("WS proved={proved} worst={worst_all} margin={}", GATE - worst_all);
}

/// The largest core the program takes: MAX_CORE_ENTRIES (31) entries (not a Core row: its side is the reference
/// rule's, WriteSetNotExact; the program's work past two entries is the fingerprint's alone).
#[test]
fn the_largest_core_holds_under_the_gate() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let (mut x, _) = sides_of(f["v_swap1_ws"]).expect("the row's sides").remove(0);
    x.entries = (0..31u8).map(|k| Entry::Read { key: [k; 32], value: [0x42; 32] }).collect();
    x.core_index = 2730;
    if let Some((i, _)) = x.hop.as_mut() {
        *i = 2730;
    }
    let started = std::time::Instant::now();
    let (proofs, worst) = prove("largest", &x);
    assert_eq!(rule(&x), 8);
    eprintln!("WS largest (31 entries) proofs={proofs} worst={worst} margin={} ms={}", GATE - worst, started.elapsed().as_millis());
}
