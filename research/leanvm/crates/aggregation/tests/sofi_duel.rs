//! Research build: the computed-escrow match cell's occupant proven through the third program's node
//! (`aggregation::sofi::duel`, mark 24).
//!
//! The rows are `reserve_vectors/vectors/sofi_duel.bin`'s occupants, built with Core's API and each given Core's
//! verdict under the production outcome-program registry (`wildstate-duel` v1). Every occupant Core accepts is proven
//! as an SDK proves it: the run of its segments, each a node of the third program (the first alone; each one
//! verifying a signature alone and then joined to the run before it; any other over the run before it). Each proof is
//! held under 2^24 committed words, a signature's at Core's signature bound (16,830 WOTS chain steps). The run's fact
//! is the reference's F_duel. Every occupant Core refuses has no proof, but `x_cell`, an occupant of another match's
//! cell: it is proven to a fact naming that other cell, and the fact's reader holds `K_match` to the vault's.
//!
//! `SD_ROWS=a,b` proves only those rows; `SD_EVERY=1` prints every proof.

use aggregation::AggregateError;
use aggregation::sofi::Part;
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::sofi_duel_program::{self as dp, Plan};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel.bin");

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

/// A proof's words, at the signature bound when its segment verifies a signature.
fn words(o: &[u8], plan: &Plan, k: usize, s: &Stats) -> (usize, bool) {
    let Some((key, m, at)) = plan.signature_in(o, k) else {
        return (s.total_committed, false);
    };
    let (steps, d15) = steps_and_d15(&key, &m, &o[at..at + vault_step::spx::SIG_BYTES]);
    let mut rows = s.table_heights;
    rows[6] += (STEP_BOUND - steps) as usize;
    rows[4] += d15 as usize;
    rows[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, rows);
    rows[1] += 2 * 1088;
    (jump.max(committed_of(s.memory_used, rows)), true)
}

#[test]
fn every_occupant_core_accepts_is_proven_and_every_one_it_refuses_is_not() {
    prove_rows(VECTOR, |k| k);
}

/// The start cell's rows (`sofi_duel_start.bin`, Core's `start_occupant`): every Start and Withdraw Core accepts
/// proven, every one it refuses not, but `r_cell` and `w_cell` (another match's Start and Withdraw), proven to a fact
/// naming that match's cell, which the consumer refuses as it refuses `x_cell`.
#[test]
fn every_start_occupant_core_accepts_is_proven_and_every_one_it_refuses_is_not() {
    prove_rows(START_VECTOR, |k| dp::start_cell(&k));
}

const START_VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel_start.bin");

fn prove_rows(vector: &[u8], cell_of: fn(D32) -> D32) {
    StableProver::init();
    let f = vector_fields(vector).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("SD_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    let mut worst_all = 0;
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let o = f[format!("{name}_bytes").as_str()];
        let cell: D32 = f[format!("{name}_cell").as_str()].try_into().expect("a cell");
        let verdict = String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]).to_string();
        let reference = dp::resolve(o);
        let proven = aggregation::sofi::duel::<StableProver>(o);
        let Ok(r) = reference else {
            assert!(!verdict.starts_with("accepted"), "{name}: Core accepts it");
            assert!(matches!(proven, Err(AggregateError::InvalidInput(_))), "{name}: no proof of an occupant Core refuses");
            eprintln!("SD {name:16} refused before proving ({}), Core: {verdict}", reference.unwrap_err());
            continue;
        };
        assert_eq!(verdict.starts_with("accepted"), cell_of(r.match_cell) == cell, "{name}: Core's verdict, the cell aside");
        let (_, plan, p) = proven.unwrap_or_else(|e| panic!("{name}: {e}"));
        let run_ms: u128 = p.stats.iter().map(|(_, ms)| ms).sum();
        let (mut worst, mut worst_at, mut sigs, mut ms_max) = (0, Part::Extends(0), 0, 0);
        for (k, ((claims, proof), (s, ms))) in p.proofs.iter().zip(&p.stats).enumerate() {
            let part = p.parts[k];
            assert!(proof.verify_sofi(claims), "{name} {part:?} verifies");
            assert!(!proof.verify_economic(claims), "{name} {part:?}: the second program's verifier refuses it");
            let (w, sig) = match part {
                Part::Extends(i) | Part::Alone(i) => words(o, &plan, i, s),
                Part::Join(_) => (s.total_committed, false),
            };
            assert!(s.total_committed < GATE, "{name} {part:?}: {} committed words", s.total_committed);
            assert!(w < GATE, "{name} {part:?}: {w} committed words at the signature bound");
            sigs += usize::from(sig);
            if w > worst {
                (worst, worst_at) = (w, part);
            }
            ms_max = ms_max.max(*ms);
            if std::env::var_os("SD_EVERY").is_some() {
                eprintln!(
                    "SD {name:16} {part:?}: committed={} bound={w} sig={sig} prove_ms={ms} cycles={} rows={:?} memory={}",
                    s.total_committed, s.cycles, s.table_heights, s.memory_used
                );
            }
        }
        let signed = (0..plan.segments.len()).filter(|k| plan.signs(*k)).count();
        assert!((1..=2).contains(&sigs) && sigs == signed, "{name}: each signature in a segment of its own");
        let run = p.run().0.economic.expect("a run's statement");
        assert_eq!(run.kind, aggregation::EconomicKind::SofiDuelSegment);
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole occupant");
        assert_eq!(run.network, dp::start_digest(), "{name}: from the occupant's start");
        assert_eq!(run.genesis, r.fact(), "{name}: the run states F_duel");
        worst_all = worst_all.max(worst);
        eprintln!(
            "SD {name:16} bytes={} segments={} proofs={} worst_bound={worst} ({worst_at:?}) margin={} prove_ms_max={ms_max} run_ms={run_ms} core={verdict}",
            o.len(),
            plan.segments.len(),
            p.proofs.len(),
            GATE.saturating_sub(worst),
        );
    }
    eprintln!("SD worst at the bound: {worst_all}, under 2^24 by {}", GATE.saturating_sub(worst_all));
}

/// `x_cell`: a transcript outcome that is valid for another match, put at this vault's match cell. Core refuses it
/// there (`NotThisCell`); this piece cannot, because the vault's cell is not in the bytes it reads. It proves here,
/// and the proven F_duel names the other match's cell (the `K_match` its own `Y` and table derive), never the
/// vault's.
///
/// Obligation on the consumer (the validation and ladder that read F_duel): its end-to-end test must refuse this
/// exact row, comparing F_duel's `K_match` with the vault's match cell, with no SoFi position proof made from it.
/// Until that test exists and passes, mandatory acceptance is not ready for game-settled (computed) escrow.
#[test]
fn a_result_from_another_matchs_cell_proves_naming_that_cell_and_the_consumer_must_refuse_it() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let o = f["x_cell_bytes"];
    let vault_cell: D32 = f["x_cell_cell"].try_into().expect("a cell");
    let verdict = String::from_utf8_lossy(f["x_cell_verdict"]).to_string();
    assert_eq!(verdict, "refused: NotThisCell", "Core refuses the row at the vault's cell");
    let y: D32 = o[4..36].try_into().expect("Y");
    let other_cell = dp::match_cell(&y, &o[36..36 + dp::TABLE_BYTES]);
    assert_ne!(other_cell, vault_cell, "the row is another match's result");
    let (r, _, p) = aggregation::sofi::duel::<StableProver>(o).expect("the occupant proves here");
    let run = p.run().0.economic.expect("a run's statement");
    assert!(p.run().1.verify_sofi(&p.run().0), "the run verifies");
    assert_eq!((run.device[0], run.device[16]), (1, 1), "the run is the whole occupant");
    assert_eq!(run.genesis, r.fact(), "the run states F_duel");
    assert_eq!(r.match_cell, other_cell, "F_duel's K_match is the other match's cell");
    assert_ne!(r.match_cell, vault_cell, "F_duel's K_match is not the vault's cell");
    let cells = r.fact_cells();
    let named: Vec<u8> = cells[4..6].iter().flat_map(|c| {
        let mut b = c.c0.to_le_bytes().to_vec();
        b.extend(c.c1.to_le_bytes());
        b
    }).collect();
    assert_eq!(named, other_cell.to_vec(), "the fact's K_match cells are the other match's cell");
}
