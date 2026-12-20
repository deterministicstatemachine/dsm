//! Research build: SoFi validation piece 6, each DLV core's fold read inside the exercise (mark 20), proven through the
//! third program's node (`aggregation::sofi::exercise`).
//!
//! The rows are `reserve_vectors/vectors/sofi_dlv_fold.bin`'s, built through Core's constructors and each given Core's
//! verdict: cores that fold (the swap, the two-leg route, a vault already holding the trader's relationship leaf),
//! cores Core refuses (CoreDoesNotFold, RelationshipIdentityMismatch, RelationshipBaseMismatch) and a vault whose
//! leaves the verifier does not hold (Incomplete). Every row is proven as an SDK proves it, each proof under 2^24
//! committed words (the one verifying F's signature at Core's signature bound of 16,830 WOTS chain steps), the run's
//! fact the reader's, its DLV folds' verdicts Core's (`vault_step`'s `sofi_dlv` test). An exercise whose DLV core's
//! bytes were changed after E has no proof.
//!
//! `SD_ROWS=a,b` proves only those rows; `SD_EVERY=1` prints every proof.

use aggregation::AggregateError;
use aggregation::sofi::Part;
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::sofi_exercise_program::{self as xp, Plan, arm};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_dlv_fold.bin");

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

/// The key, the signed digest and the signature's first byte of the signature segment `k` verifies (F's, or a
/// setup's in the closure): the segment's steps replayed from the state it starts at to its signature step.
fn signature_in(e: &[u8], plan: &Plan, k: usize) -> Option<([u8; 64], D32, usize)> {
    let seg = &plan.segments[k];
    let mut s = seg.from.clone();
    for t in &seg.steps {
        if s.at == arm::F_SIGNATURE {
            return Some((s.key, s.m_f, s.p as usize));
        }
        let until = (t.arm == arm::SKIP).then_some(s.p + t.take);
        s.step(e, None, until, None)?;
    }
    None
}

/// A proof's words, at the signature bound when its segment verifies F's signature.
fn words(e: &[u8], plan: &Plan, k: usize, s: &Stats) -> (usize, bool) {
    let signs = plan.segments[k].steps.iter().filter(|t| t.arm == arm::F_SIGNATURE).count();
    assert!(signs <= 1, "segment {k}: {signs} signatures");
    let Some((key, m, at)) = signature_in(e, plan, k) else {
        return (s.total_committed, false);
    };
    let (steps, d15) = steps_and_d15(&key, &m, &e[at..at + vault_step::spx::SIG_BYTES]);
    let mut rows = s.table_heights;
    rows[6] += (STEP_BOUND - steps) as usize;
    rows[4] += d15 as usize;
    rows[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, rows);
    rows[1] += 2 * 1088;
    (jump.max(committed_of(s.memory_used, rows)), true)
}

#[test]
fn every_dlv_fold_row_is_proven() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("SD_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    let mut worst_all = 0;
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let e = f[format!("{name}_exercise").as_str()];
        let fold = String::from_utf8_lossy(f[format!("{name}_fold").as_str()]).to_string();
        let r = xp::resolve(e).unwrap_or_else(|why| panic!("{name}: the reader refuses it ({why})"));
        let t = std::time::Instant::now();
        let (_, plan, p) = aggregation::sofi::exercise::<StableProver>(e).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (mut worst, mut worst_at, mut ms_max) = (0, Part::Extends(0), 0);
        for (k, ((claims, proof), (s, ms))) in p.proofs.iter().zip(&p.stats).enumerate() {
            let part = p.parts[k];
            assert!(proof.verify_sofi(claims), "{name} {part:?} verifies");
            let (w, _) = match part {
                Part::Extends(i) | Part::Alone(i) => words(e, &plan, i, s),
                Part::Join(_) => (s.total_committed, false),
            };
            assert!(s.total_committed < GATE, "{name} {part:?}: {} committed words", s.total_committed);
            assert!(w < GATE, "{name} {part:?}: {w} committed words at the signature bound");
            if w > worst {
                (worst, worst_at) = (w, part);
            }
            ms_max = ms_max.max(*ms);
            if std::env::var_os("SD_EVERY").is_some() {
                eprintln!("SD {name:16} {part:?}: committed={} bound={w} prove_ms={ms} cycles={} memory={}", s.total_committed, s.cycles, s.memory_used);
            }
        }
        let run = p.run().0.economic.expect("a run's statement");
        assert_eq!(run.kind, aggregation::EconomicKind::SofiExerciseSegment);
        assert_eq!(run.genesis, r.fact(), "{name}: the run states the exercise's fact");
        worst_all = worst_all.max(worst);
        eprintln!(
            "SD {name:16} segments={} proofs={} worst_bound={worst} ({worst_at:?}) margin={} prove_ms_max={ms_max} total_ms={} core={}",
            plan.segments.len(),
            p.proofs.len(),
            GATE.saturating_sub(worst),
            t.elapsed().as_millis(),
            fold.chars().take(90).collect::<String>(),
        );
    }
    // A DLV core's sibling changed after E: P(E) no longer recomputes P's E, and nothing is proven.
    let mut e = f["d_swap_exercise"].to_vec();
    let core_at = (0..e.len() - 4).rev().find(|&i| e[i..i + 4] == [0x00, 0x52, 0x00, 0x01]).expect("a DLV core");
    e[core_at + 168 + 200] ^= 1;
    assert!(xp::resolve(&e).is_err(), "the reader refuses the changed core");
    assert!(matches!(aggregation::sofi::exercise::<StableProver>(&e), Err(AggregateError::InvalidInput(_))), "no proof of the changed core");
    eprintln!("SD worst at the bound: {worst_all}, under 2^24 by {}", GATE.saturating_sub(worst_all));
}
