//! Research build: the `0x007A` claim at a SoFi conditional position's root cell (F_claim) across Core's range,
//! proven through the third program's node (`aggregation::sofi::claim`).
//!
//! The rows are `reserve_vectors/vectors/sofi_claim.bin`, built through Core's producers (`TraderPrecommitBody::new`,
//! `TraderFulfillmentBody::new`, `SignedSofiObject::new`, `AuthorizedSofiResolutionClaim::new`) and each given Core's
//! verdict (`authorized_resolution_claim`, then `derive_resolved`'s position rule). Every accepted row is proven as
//! an SDK proves it: the run of its segments, each a node of the third program (the first alone; the one verifying
//! F's signature alone and then joined to the run before it; any other over the run before it). Each proof is held
//! under 2^24 committed words, and the one that verifies F's signature also at Core's signature bound (16,830 WOTS
//! chain steps). The run's fact is F_claim as the reference states it. Every row Core refuses has no proof.
//!
//! `SC_ROWS=a,b` proves only those rows; `SC_EVERY=1` prints every proof.

use aggregation::AggregateError;
use aggregation::sofi::Part;
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::sofi_claim_program::{self as cp, Plan, arm};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_claim.bin");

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

/// F's signature's bytes in the claim: after F's body, its algorithm and its length.
fn f_signature(claim: &[u8]) -> &[u8] {
    let lb = u32::from_be_bytes(claim[14..18].try_into().unwrap()) as usize;
    let at = 18 + lb + 6;
    &claim[at..at + vault_step::spx::SIG_BYTES]
}

/// A proof's words, at the signature bound when its segment verifies F's signature.
fn words(claim: &[u8], r: &cp::Resolved, plan: &Plan, k: usize, s: &Stats) -> (usize, bool) {
    if !plan.segments[k].steps.iter().any(|t| t.arm == arm::F_SIGNATURE) {
        return (s.total_committed, false);
    }
    let (steps, d15) = steps_and_d15(&r.key, &r.signing_digest, f_signature(claim));
    let mut rows = s.table_heights;
    rows[6] += (STEP_BOUND - steps) as usize;
    rows[4] += d15 as usize;
    rows[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, rows);
    rows[1] += 2 * 1088;
    (jump.max(committed_of(s.memory_used, rows)), true)
}

#[test]
fn every_claim_core_accepts_is_proven_and_every_claim_it_refuses_is_not() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("SC_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    let mut worst_all = 0;
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let claim: &[u8] = f[format!("{name}_claim").as_str()];
        let verdict = std::str::from_utf8(f[format!("{name}_verdict").as_str()]).unwrap();
        let reference = cp::resolve(claim);
        assert_eq!(reference.is_ok(), verdict == "accepted", "{name}: the reference and Core ({verdict}): {:?}", reference.as_ref().err());
        if std::env::var_os("SC_PLAN").is_some() {
            let _ = tracing_subscriber::fmt().with_env_filter("aggregation=debug").with_writer(std::io::stderr).try_init();
            for (k, seg) in cp::Plan::planned(claim).segments.iter().enumerate() {
                let arms: Vec<(u64, u64)> = seg.steps.iter().map(|t| (t.arm, t.take)).collect();
                eprintln!("SC {name} plan {k}: p {}..{} steps {:?}", seg.from.p, seg.to.p, arms);
            }
        }
        let proven = aggregation::sofi::claim::<StableProver>(claim);
        let Ok(r) = reference else {
            assert!(matches!(proven, Err(AggregateError::InvalidInput(_))), "{name}: no proof of a claim Core refuses");
            eprintln!("SC {name:10} refused before proving, as Core refuses it: {verdict}");
            continue;
        };
        let (plan, p) = proven.unwrap_or_else(|e| panic!("{name}: {e}"));
        let run_ms: u128 = p.stats.iter().map(|(_, ms)| ms).sum();
        let (mut worst, mut worst_at, mut sigs, mut ms_max) = (0, Part::Extends(0), 0, 0);
        for (k, ((claims, proof), (s, ms))) in p.proofs.iter().zip(&p.stats).enumerate() {
            let part = p.parts[k];
            assert!(proof.verify_sofi(claims), "{name} {part:?} verifies");
            assert!(!proof.verify_economic(claims), "{name} {part:?}: the second program's verifier refuses it");
            let (w, sig) = match part {
                Part::Extends(i) | Part::Alone(i) => words(claim, &r, &plan, i, s),
                Part::Join(_) => (s.total_committed, false),
            };
            if std::env::var_os("SC_EVERY").is_some() {
                eprintln!(
                    "SC {name:10} {part:?}: committed={} bound={w} sig={sig} prove_ms={ms} cycles={} rows={:?} memory={}",
                    s.total_committed, s.cycles, s.table_heights, s.memory_used
                );
            }
            assert!(s.total_committed < GATE, "{name} {part:?}: {} committed words", s.total_committed);
            assert!(w < GATE, "{name} {part:?}: {w} committed words at the signature bound");
            sigs += usize::from(sig);
            if w > worst {
                (worst, worst_at) = (w, part);
            }
            ms_max = ms_max.max(*ms);
        }
        assert_eq!(sigs, 1, "{name}: F's signature in a segment of its own");
        let run = p.run().0.economic.expect("a run's statement");
        assert_eq!(run.kind, aggregation::EconomicKind::SofiClaimSegment);
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole claim");
        assert_eq!(run.network, cp::start_digest(), "{name}: from the claim's start");
        assert_eq!(run.genesis, r.fact(), "{name}: the run states F_claim");
        worst_all = worst_all.max(worst);
        eprintln!(
            "SC {name:10} bytes={} segments={} proofs={} worst_bound={worst} ({worst_at:?}) margin={} prove_ms_max={ms_max} run_ms={run_ms}",
            claim.len(),
            plan.segments.len(),
            p.proofs.len(),
            GATE.saturating_sub(worst),
        );
    }
    eprintln!("SC worst at the bound: {worst_all}, under 2^24 by {}", GATE.saturating_sub(worst_all));
}

/// The reference's image starts where the program's start digest says.
#[test]
fn the_start_image_is_the_start_digest() {
    assert_eq!(cp::Image::start().digest(), cp::start_digest());
}

/// Research diagnostic: c_cond cut after each step in turn, each cut's first segment proven alone (a segment that
/// does not end the claim).
#[test]
#[ignore]
fn diag_claim_cut_after_each_step() {
    use aggregation::sofi::{ClaimSegment, SofiWork, aggregate_sofi_work};
    StableProver::init();
    let _ = tracing_subscriber::fmt().with_env_filter("aggregation=debug").with_writer(std::io::stderr).try_init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let row = std::env::var("SC_DIAG").unwrap_or("c_cond".into());
    let claim: &[u8] = f[format!("{row}_claim").as_str()];
    let fact = cp::resolve(claim).unwrap().fact();
    let mut s = cp::Image::start();
    let mut k = 0;
    while let Some(step) = s.step(claim, None, None) {
        k += 1;
        if s.at == cp::AT_DONE {
            break;
        }
        let plan = Plan::new(claim, &[s.p]);
        let seg = ClaimSegment { claim, plan: &plan, index: 0, fact, child: None };
        let out = aggregate_sofi_work::<StableProver>(&[], SofiWork::Claim(&seg));
        eprintln!("DIAG cut after step {k} (arm {} at p {}): {:?}", step.arm, s.p, out.as_ref().map(|_| ()).err());
    }
}
