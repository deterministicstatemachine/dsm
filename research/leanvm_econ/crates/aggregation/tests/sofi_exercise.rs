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
//! `vectors/sofi_parent_ref.bin`'s `s_no_parent` (P's parent reference not in the closure: Core's verdict Invalid,
//! `ParentReferenceNotInClosure`) is proven too, its fact stating the bit 0.
//!
//! `vectors/sofi_exercise_arms.bin`'s rows are proven too: `a_not_fold` (T° does not fold: Core's `CoreDoesNotFold`,
//! its fact stating the realize root zero), closes and releases (Valid and Invalid; a release's outcome of 4, 3 and 40
//! bytes, `a_release_void` the shape of a computed escrow's void result).
//!
//! `SX_VECTOR=path` adds the rows of another vector file of the same layout (another branch's exercises, measured
//! under this reader and planner); `SX_ROWS=a,b` proves only those rows; `SX_EVERY=1` prints every proof.

use aggregation::AggregateError;
use aggregation::sofi::Part;
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::sofi_exercise_program::{self as xp, Plan, arm};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_resolution.bin");
const PARENT_REF: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_parent_ref.bin");
const ARMS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_exercise_arms.bin");

const STEP_BOUND: u32 = 16_830;
const GATE: usize = 1 << 24;
/// What the planner keeps every proof under the gate by (planner cuts only): a void release with a 4-byte label cut a
/// segment 741,376 under 2^24 on an earlier planner (feat/sofi-carry, `sofi_release_keyed.bin` `r_void`, budget
/// 250,000); at this planner's budget it is 2,576,384 under.
const MARGIN: usize = 1_500_000;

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
fn every_exercise_the_reader_accepts_is_proven_and_every_one_it_refuses_is_not() {
    StableProver::init();
    let only: Option<Vec<String>> = std::env::var("SX_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let mut exercises: Vec<(String, &[u8], String)> = vec![];
    let extra: Option<&'static [u8]> =
        std::env::var("SX_VECTOR").ok().map(|p| &*Box::leak(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")).into_boxed_slice()));
    for vector in [VECTOR, PARENT_REF, ARMS].into_iter().chain(extra) {
    let f = vector_fields(vector).expect("the vector's fields");
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    for name in &names {
        let verdict = String::from_utf8_lossy(f.get(format!("{name}_verdict").as_str()).copied().unwrap_or(b"")).to_string();
        exercises.push((name.clone(), f[format!("{name}_exercise").as_str()], verdict));
        if let Some(held) = f.get(format!("{name}_held_exercise").as_str()) {
            exercises.push((format!("{name}_held"), held, "held".into()));
        }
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
            assert!(w + MARGIN <= GATE, "{name} {part:?}: {w} committed words, under 2^24 by less than {MARGIN}");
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
        let setups = xp::closure_objects(e).map_or(0, |o| o.iter().filter(|b| xp::setup_object(b).is_some()).count());
        assert_eq!(sigs, 1 + setups, "{name}: F's signature, and each setup's in the closure, in a segment of its own");
        let run = p.run().0.economic.expect("a run's statement");
        assert_eq!(run.kind, aggregation::EconomicKind::SofiExerciseSegment);
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole exercise");
        assert_eq!(run.network, xp::Image::start().digest(), "{name}: from the exercise's start");
        assert_eq!(run.genesis, r.fact(), "{name}: the run states the exercise's fact");
        assert_eq!(r.parent_in_closure, name != "s_no_parent", "{name}: the parent bit");
        assert_eq!(r.realize_root == [0; 32], name == "a_not_fold", "{name}: the realize root zero exactly when T° does not fold");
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
