//! Research build: every cell T's and U's positions read (`reserve_vectors/vectors/sofi_cell_*.bin`), its honest
//! reading proven through the third program's node in segments (`aggregation::sofi::cell`, mark 42) to F_cell, the
//! run's statement. The cell reader verifies no signature, so its words are the same at Core's 16,830-step signature
//! bound: each proof is held at least 1,500,000 words under 2^24 committed words. The busy readings (entries before the
//! leader's copy) have no proof in this build, named.
//!
//! `CE_CELLS=file:cell,..` proves only those cells.
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_cell_program::vector_reading;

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
    let (mut worst_all, mut mem_all, mut cells, mut unread) = (0, 0, 0, vec![]);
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
                let busy = vector_reading(&f, &cell, "busy").expect("a busy reading");
                assert!(aggregation::sofi::cell::<StableProver>(&busy).is_err(), "{name}: busy reads have no proof here");
                unread.push(format!("{name} busy"));
                let r = vector_reading(&f, &cell, "honest").expect("an honest reading");
                let started = std::time::Instant::now();
                let (fin, plan, out) = aggregation::sofi::cell::<StableProver>(&r).unwrap_or_else(|e| panic!("{name}: {e}"));
                let ms = started.elapsed().as_millis();
                for (claims, proof) in &out.proofs {
                    assert!(proof.verify_sofi(claims), "{name} verifies");
                }
                let (mut worst, mut mem) = (0, 0);
                for (s, _) in &out.stats {
                    worst = worst.max(s.total_committed);
                    mem = mem.max(s.memory_used);
                }
                assert!(worst + MARGIN <= GATE, "{name}: {worst} committed words");
                let run = out.run().0.economic.expect("a run's statement");
                assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole read");
                assert_eq!(run.genesis, plan.fact(), "{name}: the run states F_cell");
                assert_eq!(f[format!("{cell}_value_id").as_str()], fin.value_id.as_slice(), "{name}: Core's id");
                eprintln!("CE {name:36} proofs={} worst={worst} margin={} memory={mem} ms={ms}", out.proofs.len(), GATE - worst);
                worst_all = worst_all.max(worst);
                mem_all = mem_all.max(mem);
                cells += 1;
            }
        }
    }
    if only.is_none() {
        assert_eq!(cells, 55);
        assert_eq!(unread.len(), 55);
    }
    eprintln!("CE cells={cells} worst={worst_all} margin={} memory={mem_all}", GATE - worst_all);
}
