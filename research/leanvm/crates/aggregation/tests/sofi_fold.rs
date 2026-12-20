//! Research build: the trader fold `realize_root(T°, E)` across Core's range, proven through the third program's node
//! (`aggregation::sofi::fold`).
//!
//! The rows are `reserve_vectors/vectors/sofi_fold.bin`: cores built with `TraderCore::new` over Core's own
//! `EconomicSmt`, each with Core's verdict and, accepted, Core's realize root. Every accepted row is proven as an SDK
//! proves it (the run of its segments, each over the run before it), each proof under 2^24 committed words, and the
//! run states the fold's fact with Core's root. Every row Core refuses has no proof.
//!
//! `SF_ROWS=a,b` proves only those rows; `SF_EVERY=1` prints every proof.

use aggregation::AggregateError;
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_fold_program as fp;

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_fold.bin");
const GATE: usize = 1 << 24;

#[test]
fn every_core_core_folds_is_proven_and_every_core_it_refuses_is_not() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("SF_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    let mut worst_all = 0;
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let core: &[u8] = f[format!("{name}_core").as_str()];
        let e: [u8; 32] = f[format!("{name}_e").as_str()].try_into().unwrap();
        let verdict = std::str::from_utf8(f[format!("{name}_verdict").as_str()]).unwrap();
        let reference = fp::resolve(core, &e);
        assert_eq!(reference.is_ok(), verdict == "accepted", "{name}: the reference and Core ({verdict}): {:?}", reference.as_ref().err());
        let proven = aggregation::sofi::fold::<StableProver>(core, &e);
        let Ok(r) = reference else {
            assert!(matches!(proven, Err(AggregateError::InvalidInput(_))), "{name}: no proof of a core Core refuses");
            eprintln!("SF {name:10} refused before proving, as Core refuses it: {verdict}");
            continue;
        };
        let root: [u8; 32] = f[format!("{name}_root").as_str()].try_into().unwrap();
        assert_eq!(r.realize_root, root, "{name}: the reference's realize root is Core's");
        let (plan, p) = proven.unwrap_or_else(|e| panic!("{name}: {e}"));
        let (mut worst, mut ms_max, mut run_ms) = (0, 0, 0);
        for (k, ((claims, proof), (s, ms))) in p.proofs.iter().zip(&p.stats).enumerate() {
            assert!(proof.verify_sofi(claims), "{name} {k} verifies");
            assert!(!proof.verify_economic(claims), "{name} {k}: the second program's verifier refuses it");
            assert!(s.total_committed < GATE, "{name} {k}: {} committed words", s.total_committed);
            worst = worst.max(s.total_committed);
            ms_max = ms_max.max(*ms);
            run_ms += ms;
            if std::env::var_os("SF_EVERY").is_some() {
                eprintln!(
                    "SF {name:10} {k}: committed={} prove_ms={ms} cycles={} rows={:?} memory={}",
                    s.total_committed, s.cycles, s.table_heights, s.memory_used
                );
            }
        }
        let run = p.run().0.economic.expect("a run's statement");
        assert_eq!(run.kind, aggregation::EconomicKind::SofiFoldSegment);
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole core");
        assert_eq!(run.network, fp::start_digest(&[0; 32]), "{name}: from the fold's start");
        assert_eq!(run.genesis, r.fact(), "{name}: the run states the fold's fact");
        worst_all = worst_all.max(worst);
        eprintln!(
            "SF {name:10} bytes={} entries={} segments={} worst={worst} margin={} prove_ms_max={ms_max} run_ms={run_ms}",
            core.len(),
            r.entries.len(),
            plan.segments.len(),
            GATE.saturating_sub(worst),
        );
    }
    eprintln!("SF worst: {worst_all}, under 2^24 by {}", GATE.saturating_sub(worst_all));
}

/// The reference's image starts where the program's start digest says.
#[test]
fn the_fold_start_image_is_the_start_digest() {
    assert_eq!(fp::Image::start(&[0; 32]).digest(), fp::start_digest(&[0; 32]));
}
