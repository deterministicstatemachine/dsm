//! Research build: every cell T's and U's positions read (`reserve_vectors/vectors/sofi_cell_*.bin`), its honest and
//! its busy reading proven through the third program's node in segments (`aggregation::sofi::cell`, mark 42) to F_cell,
//! the run's statement. The cell reader verifies no signature, so its words are the same at Core's 16,830-step signature
//! bound: each proof is held at least 1,500,000 words under 2^24 committed words. A busy leader holds three entries
//! before its copy, read in full by the before-entry arm: the busy reading's F_cell is the honest one's with the
//! refused copy owed (its value's id and head).
//!
//! `CE_CELLS=file:cell,..` proves only those cells.
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_cell_program::{fact_of, vector_reading};

const VECTORS: [(&str, &[u8]); 3] = [
    ("keyed_trader", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_keyed_trader.bin")),
    ("release_trader", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_release_trader.bin")),
    ("keyed_trader_u", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_keyed_trader_u.bin")),
];
const GATE: usize = 1 << 24;
const MARGIN: usize = 1_500_000;

#[test]
fn every_honest_cell_proves_to_f_cell() {
    StableProver::init();
    let only: Option<Vec<String>> = std::env::var("CE_CELLS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let (mut worst_all, mut mem_all, mut cells) = (0, 0, 0);
    for (file, bytes) in VECTORS {
        let f = vector_fields(bytes).expect("the vector's fields");
        let rows = std::str::from_utf8(f["rows"]).expect("rows");
        for row in rows.split(',') {
            let n = u32::from_be_bytes(f[format!("{row}_cells").as_str()].try_into().expect("a count"));
            for c in 0..n {
                let cell = format!("{row}_c{c}");
                let name = format!("{file}:{cell}");
                if only.as_ref().is_some_and(|o| !o.contains(&name)) {
                    continue;
                }
                let mut honest = None;
                for variant in ["honest", "busy"] {
                    let r = vector_reading(&f, &cell, variant).expect("a reading");
                    let started = std::time::Instant::now();
                    let (fin, plan, out) = aggregation::sofi::cell::<StableProver>(&r).unwrap_or_else(|e| panic!("{name} {variant}: {e}"));
                    let ms = started.elapsed().as_millis();
                    for (claims, proof) in &out.proofs {
                        assert!(proof.verify_sofi(claims), "{name} {variant} verifies");
                    }
                    let (mut worst, mut mem) = (0, 0);
                    for (s, _) in &out.stats {
                        worst = worst.max(s.total_committed);
                        mem = mem.max(s.memory_used);
                    }
                    assert!(worst + MARGIN <= GATE, "{name} {variant}: {worst} committed words");
                    let run = out.run().0.economic.expect("a run's statement");
                    assert_eq!((run.device[0], run.device[16]), (1, 1), "{name} {variant}: the run is the whole read");
                    assert_eq!(run.genesis, plan.fact(), "{name} {variant}: the run states F_cell");
                    assert_eq!(run.genesis, fact_of(&fin), "{name} {variant}: F_cell is the reference's");
                    assert_eq!(f[format!("{cell}_value_id").as_str()], fin.value_id.as_slice(), "{name}: Core's id");
                    if variant == "honest" {
                        assert!(fin.refused_owed.is_empty(), "{name}: no refusal owed");
                        honest = Some(fin);
                    } else {
                        let owed = vec![vault_step::sofi_cell_program::Owed::of(b"DSM/cell-vector/refused-value")];
                        assert_eq!(fin.refused_owed, owed, "{name}: the busy leader's refused copy is owed");
                        let h = honest.take().expect("the honest reading first");
                        assert_eq!(vault_step::sofi_cell_program::Finality { refused_owed: vec![], ..fin }, h, "{name}: the honest reading's F_cell");
                    }
                    eprintln!("CE {name:36} {variant:6} proofs={} worst={worst} margin={} memory={mem} ms={ms}", out.proofs.len(), GATE - worst);
                    worst_all = worst_all.max(worst);
                    mem_all = mem_all.max(mem);
                    cells += 1;
                }
            }
        }
    }
    if only.is_none() {
        assert_eq!(cells, 110, "55 cells, honest and busy");
    }
    eprintln!("CE cells={cells} worst={worst_all} margin={} memory={mem_all}", GATE - worst_all);
}

/// The route layer (`route_chain.rs` 1131-1136, 390-400; `vectors/sofi_cell_route_layer.bin`): Core-built copies of
/// the cell's value before the leader's copy that Core passes over for the route alone (position 1, seated at seat 1,
/// seated at a longer id) are the cell reader's non-copies: proven through V3 to F_cell owing nothing, the honest
/// reading's F_cell.
#[test]
fn copies_off_the_route_prove_to_the_honest_f_cell() {
    StableProver::init();
    let f = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_route_layer.bin")).expect("the vector's fields");
    let mut facts = Vec::new();
    for variant in ["honest", "route"] {
        let r = vector_reading(&f, "route_layer_c0", variant).expect("a reading");
        let started = std::time::Instant::now();
        let (fin, plan, out) = aggregation::sofi::cell::<StableProver>(&r).unwrap_or_else(|e| panic!("{variant}: {e}"));
        let ms = started.elapsed().as_millis();
        for (claims, proof) in &out.proofs {
            assert!(proof.verify_sofi(claims), "{variant} verifies");
        }
        let worst = out.stats.iter().map(|(s, _)| s.total_committed).max().unwrap_or(0);
        assert!(worst + MARGIN <= GATE, "{variant}: {worst} committed words");
        let run = out.run().0.economic.expect("a run's statement");
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{variant}: the run is the whole read");
        assert_eq!(run.genesis, plan.fact(), "{variant}: the run states F_cell");
        assert_eq!(run.genesis, fact_of(&fin), "{variant}: F_cell is the reference's");
        assert!(fin.refused_owed.is_empty(), "{variant}: nothing owed refused");
        assert_eq!(f["route_layer_c0_value_id"], fin.value_id.as_slice(), "{variant}: Core's id");
        eprintln!("CE route layer {variant:6} proofs={} worst={worst} margin={} ms={ms}", out.proofs.len(), GATE - worst);
        facts.push(run.genesis);
    }
    assert_eq!(facts[0], facts[1], "the route reading's F_cell is the honest one's");
}

/// Copies Core's signed verdict reader passes over for a deep refusal (`vectors/sofi_verdict_passed_over.bin`, one per
/// reason, Core's `passed_over` recorded), each about 50 KB and so read across segments: proven through V3 to F_cell
/// with the copy owed refused under its own head (00 64), the cell Final at `s_a_win`'s verdict.
#[test]
fn verdict_copies_core_passes_over_prove_owed() {
    StableProver::init();
    let f = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_verdict_passed_over.bin")).expect("the vector's fields");
    let rows = ["does_not_decode", "not_this_cell", "outcome_not_in_table", "not_the_outcomes_signers", "signature"];
    assert_eq!(std::str::from_utf8(f["rows"]).expect("rows"), rows.join(","));
    for row in rows {
        let r = vector_reading(&f, &format!("{row}_c0"), "deep").expect("the deep reading");
        let started = std::time::Instant::now();
        let (fin, plan, out) = aggregation::sofi::cell::<StableProver>(&r).unwrap_or_else(|e| panic!("{row}: {e}"));
        let ms = started.elapsed().as_millis();
        for (claims, proof) in &out.proofs {
            assert!(proof.verify_sofi(claims), "{row} verifies");
        }
        let worst = out.stats.iter().map(|(s, _)| s.total_committed).max().unwrap_or(0);
        assert!(worst + MARGIN <= GATE, "{row}: {worst} committed words");
        let run = out.run().0.economic.expect("a run's statement");
        assert_eq!(run.genesis, plan.fact(), "{row}: the run states F_cell");
        assert_eq!(run.genesis, fact_of(&fin), "{row}: F_cell is the reference's");
        let refused = f[format!("{row}_refused").as_str()];
        assert_eq!(fin.refused_owed, vec![vault_step::sofi_cell_program::Owed::of(refused)], "{row}: owed under its own head");
        assert_eq!(&fin.refused_owed[0].head, &[0x00, 0x64], "{row}");
        eprintln!("CE verdict passed over {row:26} proofs={} worst={worst} margin={} ms={ms}", out.proofs.len(), GATE - worst);
    }
}
