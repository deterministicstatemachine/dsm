//! Research build: the exercise at a SoFi conditional position's first leg's attempt cell, proven through the third
//! program's node (`aggregation::sofi::exercise`, mark 20).
//!
//! The rows are `reserve_vectors/vectors/sofi_resolution.bin`'s exercises, built through Core's producers and each
//! given Core's verdict. Every exercise the reader accepts is proven as an SDK proves it: the run of its segments, each
//! a node of the third program (the first alone; the one verifying F's signature alone and then joined to the run
//! before it; any other over the run before it). Each proof is held under 2^24 committed words, the one that verifies
//! F's signature at Core's signature bound (16,830 WOTS chain steps). The run's fact is the reader's. Every exercise
//! the reader refuses has no proof (`x_e` and `x_closure` among them: the reader recomputes E from P(E) and checks
//! each closure object against its reference). Rows Core refuses for what is checked elsewhere are proven here and
//! refused there: `x_record_key` by the conditional carry's comparison of this fact with F_claim's
//! (`Resolved::binds`, run in `vault_step`'s `sofi_exercise` test), `x_proof` by acceptance's b3 `check_records`.
//!
//! `SX_ROWS=a,b` proves only those rows; `SX_EVERY=1` prints every proof.

use aggregation::AggregateError;
use aggregation::sofi::Part;
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::reference::{D32, h};
use vault_step::sofi_claim_program as cp;
use vault_step::sofi_exercise_program::{self as xp, Plan, arm};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_resolution.bin");

const STEP_BOUND: u32 = 16_830;
const GATE: usize = 1 << 24;

fn committed_of(memory: usize, rows: [usize; 7]) -> usize {
    let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
    l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
}

fn steps_and_d15(key: &[u8; 64], signed: &D32, signature: &[u8]) -> (u32, u32) {
    let walk = vault_step::spx::walk(key, signed, signature);
    let (mut message, mut steps, mut d15) = (walk.fors_pk, 0, 0);
    for root in &walk.roots {
        let digits = vault_step::spx::wots_digits(&message);
        steps += digits.iter().map(|d| 15 - d).sum::<u32>();
        d15 += digits.iter().filter(|&&d| d == 15).count() as u32;
        message = *root;
    }
    (steps, d15)
}

/// F's key, m_F and signature in the exercise: F's body at byte 18, its key 96 bytes before its end, the signature
/// after its algorithm and length.
fn f_signature(e: &[u8]) -> ([u8; 64], D32, &[u8]) {
    let lb = u32::from_be_bytes(e[14..18].try_into().unwrap()) as usize;
    let body = &e[18..18 + lb];
    let key: [u8; 64] = body[lb - 96..lb - 32].try_into().unwrap();
    let at = 18 + lb + 6;
    (key, h(cp::TAG_FULFILLMENT_SIGN, &[body]), &e[at..at + vault_step::spx::SIG_BYTES])
}

/// A proof's words, at the signature bound when its segment verifies F's signature.
fn words(e: &[u8], plan: &Plan, k: usize, s: &Stats) -> (usize, bool) {
    if !plan.segments[k].steps.iter().any(|t| t.arm == arm::F_SIGNATURE) {
        return (s.total_committed, false);
    }
    let (key, m, sig) = f_signature(e);
    let (steps, d15) = steps_and_d15(&key, &m, sig);
    let mut rows = s.table_heights;
    rows[6] += (STEP_BOUND - steps) as usize;
    rows[4] += d15 as usize;
    rows[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, rows);
    rows[1] += 2 * 1088;
    (jump.max(committed_of(s.memory_used, rows)), true)
}

#[test]
fn every_exercise_the_reader_accepts_is_proven_and_every_one_it_refuses_is_not() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("SX_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    let mut exercises: Vec<(String, &[u8], String)> = vec![];
    for name in &names {
        let verdict = String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]).to_string();
        exercises.push((name.clone(), f[format!("{name}_exercise").as_str()], verdict));
        if let Some(held) = f.get(format!("{name}_held_exercise").as_str()) {
            exercises.push((format!("{name}_held"), held, "held".into()));
        }
    }
    let mut worst_all = 0;
    for (name, e, verdict) in exercises.iter().filter(|(n, ..)| only.as_ref().is_none_or(|o| o.contains(n))) {
        let reference = xp::resolve(e);
        let proven = aggregation::sofi::exercise::<StableProver>(e);
        let Ok(r) = reference else {
            assert!(matches!(proven, Err(AggregateError::InvalidInput(_))), "{name}: no proof of an exercise the reader refuses");
            eprintln!("SX {name:18} refused before proving ({}), Core: {verdict}", reference.unwrap_err());
            continue;
        };
        let (_, plan, p) = proven.unwrap_or_else(|e| panic!("{name}: {e}"));
        let run_ms: u128 = p.stats.iter().map(|(_, ms)| ms).sum();
        let (mut worst, mut worst_at, mut sigs, mut ms_max) = (0, Part::Extends(0), 0, 0);
        for (k, ((claims, proof), (s, ms))) in p.proofs.iter().zip(&p.stats).enumerate() {
            let part = p.parts[k];
            assert!(proof.verify_sofi(claims), "{name} {part:?} verifies");
            assert!(!proof.verify_economic(claims), "{name} {part:?}: the second program's verifier refuses it");
            let (w, sig) = match part {
                Part::Extends(i) | Part::Alone(i) => words(e, &plan, i, s),
                Part::Join(_) => (s.total_committed, false),
            };
            assert!(s.total_committed < GATE, "{name} {part:?}: {} committed words", s.total_committed);
            assert!(w < GATE, "{name} {part:?}: {w} committed words at the signature bound");
            sigs += usize::from(sig);
            if w > worst {
                (worst, worst_at) = (w, part);
            }
            ms_max = ms_max.max(*ms);
            if std::env::var_os("SX_EVERY").is_some() {
                eprintln!(
                    "SX {name:18} {part:?}: committed={} bound={w} sig={sig} prove_ms={ms} cycles={} rows={:?} memory={}",
                    s.total_committed, s.cycles, s.table_heights, s.memory_used
                );
            }
        }
        assert_eq!(sigs, 1, "{name}: F's signature in a segment of its own");
        let run = p.run().0.economic.expect("a run's statement");
        assert_eq!(run.kind, aggregation::EconomicKind::SofiExerciseSegment);
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole exercise");
        assert_eq!(run.network, xp::Image::start().digest(), "{name}: from the exercise's start");
        assert_eq!(run.genesis, r.fact(), "{name}: the run states the exercise's fact");
        worst_all = worst_all.max(worst);
        eprintln!(
            "SX {name:18} bytes={} segments={} proofs={} worst_bound={worst} ({worst_at:?}) margin={} prove_ms_max={ms_max} run_ms={run_ms} core={verdict}",
            e.len(),
            plan.segments.len(),
            p.proofs.len(),
            GATE.saturating_sub(worst),
        );
    }
    eprintln!("SX worst at the bound: {worst_all}, under 2^24 by {}", GATE.saturating_sub(worst_all));
}
