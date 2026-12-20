//! Research build: refused copies' heads through the third program. A busy leader holding, before its link, copies of
//! the cell whose values are empty, one byte, two bytes and a 40 KB value, its cell proven by the cell reader
//! (`aggregation::sofi::cell`, mark 42) to F_cell: the refusals owed are the reference's, each copy's value read once
//! for its entry id and its head (`sofi_cell_program::owed_next`), each proof at least 1,500,000 words under 2^24 (no
//! signature, so the same at Core's 16,830-step bound). The ladder takes each owed copy by a refusal ingest of no child
//! (`sofi_trader_tests`).
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_cell_program::{self as sc, Owed, fact_of, vector_reading};

const CELLS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_release_trader.bin");
const GATE: usize = 1 << 24;
const MARGIN: usize = 1_500_000;

#[test]
fn refused_copies_heads_prove_into_f_cell() {
    StableProver::init();
    let f = vector_fields(CELLS).expect("fields");
    let r = vector_reading(&f, "r_a_wins_c0", "busy").expect("r_a_wins' start cell, busy");
    let id = sc::leader_id(&r);
    let (ns, key) = (r.namespace.clone(), r.key);
    let big = vec![0x5au8; 40_000];
    let cases: [(&str, [&[u8]; 3]); 2] = [("one byte, two bytes, 0A", [b"r", &[0x00, 0x5D], &[0x0A]]), ("empty, 40 KB, the vectors' refused value", [b"", &big, b"DSM/cell-vector/refused-value"])];
    for (what, values) in cases {
        let before: Vec<Vec<u8>> = values.iter().map(|v| sc::copy_bytes(&ns, &key, v, &id, 0, None)).collect();
        let x = sc::with_before(&r, before);
        let started = std::time::Instant::now();
        let (fin, plan, out) = aggregation::sofi::cell::<StableProver>(&x).unwrap_or_else(|e| panic!("{what}: {e}"));
        let ms = started.elapsed().as_millis();
        for (claims, proof) in &out.proofs {
            assert!(proof.verify_sofi(claims), "{what} verifies");
        }
        let (mut worst, mut mem) = (0, 0);
        for (s, _) in &out.stats {
            worst = worst.max(s.total_committed);
            mem = mem.max(s.memory_used);
        }
        assert!(worst + MARGIN <= GATE, "{what}: {worst} committed words");
        let owed: Vec<Owed> = values.iter().map(|v| Owed::of(v)).collect();
        assert_eq!(fin.refused_owed, owed, "{what}: each copy's id and head owed");
        let run = out.run().0.economic.expect("a run's statement");
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{what}: the run is the whole read");
        assert_eq!(run.genesis, plan.fact(), "{what}: the run states F_cell");
        assert_eq!(run.genesis, fact_of(&fin), "{what}: F_cell is the reference's");
        eprintln!("RF {what:40} proofs={} worst={worst} margin={} memory={mem} ms={ms}", out.proofs.len(), GATE - worst);
    }
}
