//! Research build: authority evidence across Core's range, proven through the node (`aggregation::authority`).
//!
//! The rows are `reserve_vectors/vectors/authority_range.bin`, built through Core's producers and each given Core's
//! own verdict (`verify_authority_evidence`): a single device; each device of a two-device identity; a device after a
//! revocation; ladders of five and three delegations; a chain of twenty transitions; an inclusion proof of one
//! sibling and of none in the other order; the smallest evidence; the largest (the store's 1 MiB). Every accepted row
//! is proven here as an SDK proves it: the run of its segments, each a node of the second program (the first alone; a
//! later one that verifies a signature alone and then joined to the run before it; any other over the run before
//! it), then the facts node over the run. Each proof is held under 2^24 committed words, and a proof that
//! verifies a signature is also held there at Core's signature bound (16,830 WOTS chain steps; every digit 0, or every
//! message digit 15, the larger), from the rows the prover reports.
//!
//! `AUTH_ROWS=a,b` proves only those rows (run one row a process for its peak resident set).

use aggregation::{AggregateError, EconomicFacts, EconomicWork, aggregate_economic_work};
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use aggregation::authority::Part;
use vault_step::authority_seg_program::{self as ap, Plan, arm};
use vault_step::econ::vector_fields;
use vault_step::reference::D32;

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/authority_range.bin");

/// Core's SPX256f bound on a signature's WOTS chain steps: 17 layers of 990.
const STEP_BOUND: u32 = 16_830;
const GATE: usize = 1 << 24;

struct Row {
    name: String,
    evidence: &'static [u8],
    genesis: D32,
    device: D32,
    position: D32,
    accepted: bool,
}

fn rows() -> Vec<Row> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names").split(',').map(str::to_string);
    let only: Option<Vec<String>> = std::env::var("AUTH_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    names
        .filter(|n| only.as_ref().is_none_or(|o| o.contains(n)))
        .map(|name| {
            let g = |k: &str| -> &'static [u8] { f[format!("{name}_{k}").as_str()] };
            let d = |k: &str| -> D32 { g(k).try_into().expect("32 bytes") };
            Row {
                evidence: g("evidence"),
                genesis: d("genesis"),
                device: d("device"),
                position: d("position"),
                accepted: g("verdict").starts_with(b"accepted"),
                name,
            }
        })
        .collect()
}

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

/// A proof's words, at the signature bound when its segment verifies a signature (`long_successor::at_bound`).
fn words(e: &[u8], plan: &Plan, k: usize, s: &Stats) -> (usize, bool) {
    let seg = &plan.segments[k];
    let Some(i) = seg.steps.iter().position(|t| t.arm == arm::SIGNATURE) else {
        return (s.total_committed, false);
    };
    let mut img = seg.from.clone();
    for _ in 0..i {
        img.step(e, &plan.walk, None, None);
    }
    let sig = &e[img.p as usize..img.p as usize + vault_step::spx::SIG_BYTES];
    let (steps, d15) = steps_and_d15(&img.pkey, &img.psd, sig);
    let mut r = s.table_heights;
    r[6] += (STEP_BOUND - steps) as usize;
    r[4] += d15 as usize;
    r[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, r);
    r[1] += 2 * 1088;
    (jump.max(committed_of(s.memory_used, r)), true)
}

/// Every row Core accepts is proven through the node, each proof under the gate at the signature bound, and the
/// facts node over the run states Core's fact; every row Core refuses has no proof.
#[test]
fn every_row_core_accepts_is_proven_and_every_row_it_refuses_is_not() {
    StableProver::init();
    for r in rows() {
        let proven = aggregation::authority::prove::<StableProver>(r.evidence, &r.genesis, &r.device, &r.position);
        // `over` is accepted by Core's resolver but is past the store's cap: no node takes it, nor reads it back.
        if !r.accepted || r.name == "over" {
            assert!(matches!(proven, Err(AggregateError::InvalidInput(_))), "{}: Core refuses it", r.name);
            eprintln!("AUTH {:8} refused, as Core refuses it ({} bytes)", r.name, r.evidence.len());
            continue;
        }
        let p = proven.unwrap_or_else(|e| panic!("{}: {e}", r.name));
        let all_ms: u128 = p.stats.iter().map(|(_, ms)| ms).sum();
        let resolved = ap::resolve(r.evidence, &r.genesis, &r.device, &r.position).expect("Core's evidence");
        let plan = Plan::new(r.evidence, &resolved.walk, &p.cuts);
        let (n, proofs) = (plan.segments.len(), p.proofs.len());
        let (mut worst, mut worst_at, mut sigs, mut ms_max) = (0, Part::Extends(0), 0, 0);
        for (k, ((claims, proof), (s, ms))) in p.proofs.iter().zip(&p.stats).enumerate() {
            let part = p.parts[k];
            assert!(proof.verify_economic(claims), "{} {part:?} verifies", r.name);
            let (w, sig) = match part {
                Part::Extends(i) | Part::Alone(i) => words(r.evidence, &plan, i, s),
                Part::Join(_) => (s.total_committed, false),
            };
            if std::env::var_os("AUTH_EVERY").is_none() {
                assert!(s.total_committed < GATE, "{} {part:?}: {} committed words", r.name, s.total_committed);
                assert!(w < GATE, "{} {part:?}: {w} committed words at the signature bound", r.name);
            }
            sigs += usize::from(sig);
            if w > worst {
                (worst, worst_at) = (w, part);
            }
            ms_max = ms_max.max(*ms);
            if std::env::var_os("AUTH_EVERY").is_some() {
                eprintln!(
                    "AUTH {:8} {part:?}: committed={} bound={w} sig={sig} prove_ms={ms} rows={:?} memory={}",
                    r.name, s.total_committed, s.table_heights, s.memory_used
                );
            }
        }
        let facts = EconomicFacts { authority: Some(0), ..no_facts() };
        let t = std::time::Instant::now();
        let (claims, proof, s) =
            aggregate_economic_work::<StableProver>(&[p.run().clone()], 1, EconomicWork::Facts(&facts)).expect("the facts node");
        let facts_ms = t.elapsed().as_millis();
        assert!(proof.verify_economic(&claims), "{}: the facts node verifies", r.name);
        assert!(s.total_committed < GATE);
        assert_eq!(
            claims.economic.expect("a list").network,
            vault_step::facts::list(&[resolved.fact()]),
            "{}: the facts node states Core's fact",
            r.name
        );
        eprintln!(
            "AUTH {:8} bytes={} segments={n} proofs={proofs} signatures={sigs} worst_bound={worst} ({worst_at:?}) margin={} \
             prove_ms_max={ms_max} run_ms={all_ms} facts_committed={} facts_ms={facts_ms}",
            r.name,
            r.evidence.len(),
            GATE.saturating_sub(worst),
            s.total_committed
        );
    }
}

fn no_facts() -> EconomicFacts {
    EconomicFacts {
        kids: vec![],
        authority: None,
        successor: None,
        credit_successor: None,
        faucet_successor: None,
        release: None,
        release_head: None,
        source: None,
        successor_run: None,
        reserve: None,
    }
}
