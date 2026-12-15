//! Research build: SoFi validation of a swap, a close and a release (`reserve_vectors/vectors/sofi_val.bin`, each row
//! built with Core and given Core's `validate` verdict, every setup valid), each row proven through the third
//! program's node (`aggregation::sofi::val`, mark 30) to F_val, the proof's statement: F's identity, Core's verdict
//! and first reason, FP_op over the operation's values and FP_ev over the evidence's facts. Every row with a verdict
//! (valid or invalid) proves, and the proof states Core's; the two rows Core finds incomplete have no proof. Each proof
//! is held under 2^24 committed words (no signature in it).
//!
//! `VA_ROWS=a,b` proves only those rows.
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_val_program::{ev_of, op_of, rule, Outcome};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_val.bin");
const GATE: usize = 1 << 24;

#[test]
fn every_val_row_proves_to_cores_verdict() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("VA_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(names.len(), 38);
    let (mut worst_all, mut proved, mut unproven) = (0, 0, vec![]);
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let g = |k: &str| f[format!("{name}_{k}").as_str()].to_vec();
        let core = String::from_utf8(g("verdict")).expect("a verdict");
        let (op, ev) = (op_of(&g("in")).expect("the row's values"), ev_of(&g("ev")).expect("the row's facts"));
        let fid = vault_step::reference::h(b"sofi-val test identity", &[name.as_bytes()]);
        let started = std::time::Instant::now();
        match aggregation::sofi::val::<StableProver>(&op, &ev, &fid) {
            Ok((r, out)) => {
                assert_eq!(r.outcome.verdict().as_deref(), Some(core.as_str()), "{name}: the proof states Core's verdict");
                let mut worst = 0;
                for (claims, proof) in &out.proofs {
                    assert!(proof.verify_sofi(claims), "{name} verifies");
                }
                for (s, _) in &out.stats {
                    assert!(s.total_committed < GATE, "{name}: {} committed words", s.total_committed);
                    worst = worst.max(s.total_committed);
                }
                let run = out.run().0.economic.expect("a statement");
                assert_eq!(run.kind, aggregation::EconomicKind::SofiValSegment);
                assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: one segment, the whole read");
                assert_eq!(run.genesis, r.fact(), "{name}: the proof states F_val");
                proved += 1;
                worst_all = worst_all.max(worst);
                eprintln!(
                    "VA {name:28} proofs={} worst={worst} margin={} ms={} Core={core}",
                    out.proofs.len(),
                    GATE - worst,
                    started.elapsed().as_millis()
                );
            }
            Err(e) => {
                assert_eq!(rule(&op, &ev), Outcome::Missing, "{name}: only an incomplete row has no proof ({e:?})");
                assert!(core.starts_with("incomplete: "), "{name}");
                eprintln!("VA {name:28} no proof ({e:?}) Core={core}");
                unproven.push(name.clone());
            }
        }
    }
    if only.is_none() {
        assert_eq!(proved, 36);
        assert_eq!(unproven.len(), 2);
    }
    eprintln!("VA proved={proved} unproven={unproven:?} worst={worst_all} margin={}", GATE - worst_all);
}
