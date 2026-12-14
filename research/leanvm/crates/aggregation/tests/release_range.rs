//! Research build: reserve releases across Core's range, proven through the node (`aggregation::release`).
//!
//! The rows are `reserve_vectors/vectors/release_range.bin`, built through Core's producers (`DirectoryEntry::sign`,
//! `sign_release`) and each given Core's own verdict (`decode_and_verify_release`, the entry's decode, and
//! `release_constructible` from the parent the row names, or the lineage's first release from the reserve's genesis):
//! the entry's counter 0 (left out), 1, 2, 127, 128, 2^32 and 2^64 − 1; entries from the smallest Core accepts to its
//! cap (262,144 bytes); the entry's authority evidence of each layout (a device of a two-device identity, a revocation,
//! a ladder of delegations, an inclusion proof of one sibling and of none, the smallest, one with the largest
//! signatures); the recipient's position 0 (left out); later generations (128, 2^63, 2^64 − 1, 800,000,000 at
//! positions past one byte). Every accepted row is proven here as an SDK proves it: the run of its segments, each a
//! node of the second program (the first alone; a later one that verifies a signature alone and then joined to the
//! run before it; any other over the run before it), then the facts node over the run. Each proof is held under 2^24
//! committed words, and a proof that verifies a signature is also held there at Core's signature bound (16,830 WOTS
//! chain steps; every digit 0, or every message digit 15, the larger), from the rows the prover reports. The rows at
//! generation 1 are also carried as the reserve-lineage carry RC_1 from R_0 (`reserve::extend`).
//!
//! Every row Core refuses has no proof: the release's own checks refuse it before anything is proven (an entry past
//! the cap, a bad signature, equal locks, a counter of 0 written out); a release whose entry's evidence does not prove
//! the entry's key reads (its bytes are what they are) but its entry's authority fact has no proof, so no carry
//! extends over it.
//!
//! `REL_ROWS=a,b` proves only those rows; `REL_EVERY=1` prints every proof.

use aggregation::release::Part;
use aggregation::{AggregateError, EconomicFacts, EconomicWork, aggregate_economic_work, reserve};
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::release_seg_program::{self as rp, Plan, arm};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/release_range.bin");

/// Core's SPX256f bound on a signature's WOTS chain steps: 17 layers of 990.
const STEP_BOUND: u32 = 16_830;
const GATE: usize = 1 << 24;

struct Row {
    name: String,
    release: &'static [u8],
    entry_len: usize,
    generation: u64,
    verdict: String,
}

fn rows() -> Vec<Row> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names").split(',').map(str::to_string);
    let only: Option<Vec<String>> = std::env::var("REL_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    names
        .filter(|n| only.as_ref().is_none_or(|o| o.contains(n)))
        .map(|name| {
            let g = |k: &str| -> &'static [u8] { f[format!("{name}_{k}").as_str()] };
            let parent_generation = u64::from_be_bytes(g("parent_generation").try_into().expect("eight bytes"));
            Row {
                release: g("release"),
                entry_len: u64::from_be_bytes(g("entry_len").try_into().expect("eight bytes")) as usize,
                generation: parent_generation + 1,
                verdict: String::from_utf8(g("verdict").to_vec()).expect("a verdict"),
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

/// A proof's words, at the signature bound when its segment verifies a signature (`long_successor::at_bound`): the
/// entry's under the entry's AK and digest, the release's under the claimant's key and its digest.
fn words(e: &[u8], plan: &Plan, k: usize, s: &Stats) -> (usize, bool) {
    let seg = &plan.segments[k];
    let (r, parts) = vault_step::econ::release(e).expect("Core's release");
    let signed = if seg.steps.iter().any(|t| t.arm == arm::ENTRY_SIGNATURE) {
        steps_and_d15(&r.entry.key, &r.entry.sign_digest, parts.entry_signature)
    } else if seg.steps.iter().any(|t| t.arm == arm::RELEASE_SIGNATURE) {
        steps_and_d15(&r.claimant_key, &r.sign_digest, parts.signature)
    } else {
        return (s.total_committed, false);
    };
    let (steps, d15) = signed;
    let mut rows = s.table_heights;
    rows[6] += (STEP_BOUND - steps) as usize;
    rows[4] += d15 as usize;
    rows[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, rows);
    rows[1] += 2 * 1088;
    (jump.max(committed_of(s.memory_used, rows)), true)
}

fn no_facts() -> EconomicFacts {
    EconomicFacts {
        kids: vec![],
        authority: None,
        successor: None,
        credit_successor: None,
        faucet_successor: None,
        release_run: None,
        source: None,
        successor_run: None,
        reserve: None,
    }
}

/// Every row Core accepts is proven through the node, each proof under the gate at the signature bound, and the
/// facts node over the run states the release's fact; every row Core refuses has no proof.
#[test]
fn every_release_core_accepts_is_proven_and_every_release_it_refuses_is_not() {
    StableProver::init();
    let rows = rows();
    assert!(!rows.is_empty(), "rows");
    let mut table = Vec::new();
    for r in rows {
        let accepted = r.verdict == "accepted";
        let proven = aggregation::release::prove::<StableProver>(r.release);
        if !accepted {
            match proven {
                Err(AggregateError::InvalidInput(why)) => {
                    eprintln!("REL {:12} refused before proving ({why}), as Core refuses it: {}", r.name, r.verdict);
                }
                Ok(_) => {
                    // The release's bytes read, and its fact is stated; Core refuses it for its entry's evidence,
                    // whose authority fact has no proof, so no carry extends over it.
                    let (rel, parts) = vault_step::econ::release(r.release).expect("its release decodes");
                    let authority = aggregation::authority::prove::<StableProver>(
                        parts.entry_evidence,
                        &rel.entry.genesis,
                        &rel.entry.device,
                        &rel.entry.authority_position,
                    );
                    assert!(matches!(authority, Err(AggregateError::InvalidInput(_))), "{}: its entry's authority has no proof", r.name);
                    let siblings = vault_step::history::Fixed::default().siblings(r.generation);
                    assert!(reserve::extend::<StableProver>(None, r.release, &siblings).is_err(), "{}: no carry over it", r.name);
                    eprintln!("REL {:12} its entry's authority has no proof and no carry extends over it, as Core refuses it: {}", r.name, r.verdict);
                }
                Err(e) => panic!("{}: {e:?}", r.name),
            }
            continue;
        }
        let p = proven.unwrap_or_else(|e| panic!("{}: {e}", r.name));
        let all_ms: u128 = p.stats.iter().map(|(_, ms)| ms).sum();
        let plan = Plan::new(r.release, &p.cuts);
        let (n, proofs) = (plan.segments.len(), p.proofs.len());
        let (mut worst, mut worst_at, mut sigs, mut ms_max) = (0, Part::Extends(0), 0, 0);
        for (k, ((claims, proof), (s, ms))) in p.proofs.iter().zip(&p.stats).enumerate() {
            let part = p.parts[k];
            assert!(proof.verify_economic(claims), "{} {part:?} verifies", r.name);
            let (w, sig) = match part {
                Part::Extends(i) | Part::Alone(i) => words(r.release, &plan, i, s),
                Part::Join(_) => (s.total_committed, false),
            };
            assert!(s.total_committed < GATE, "{} {part:?}: {} committed words", r.name, s.total_committed);
            assert!(w < GATE, "{} {part:?}: {w} committed words at the signature bound", r.name);
            sigs += usize::from(sig);
            if w > worst {
                (worst, worst_at) = (w, part);
            }
            ms_max = ms_max.max(*ms);
            if std::env::var_os("REL_EVERY").is_some() {
                eprintln!(
                    "REL {:12} {part:?}: committed={} bound={w} sig={sig} prove_ms={ms} cycles={} rows={:?} memory={}",
                    r.name, s.total_committed, s.cycles, s.table_heights, s.memory_used
                );
            }
        }
        assert_eq!(sigs, 2, "{}: two signatures, each in a segment of its own", r.name);
        let facts = EconomicFacts { release_run: Some(0), ..no_facts() };
        let t = std::time::Instant::now();
        let (claims, proof, s) =
            aggregate_economic_work::<StableProver>(&[p.run().clone()], 1, EconomicWork::Facts(&facts)).expect("the facts node");
        let facts_ms = t.elapsed().as_millis();
        assert!(proof.verify_economic(&claims), "{}: the facts node verifies", r.name);
        assert!(s.total_committed < GATE);
        let fact = rp::resolve(r.release).expect("Core's release").fact();
        assert_eq!(claims.economic.expect("a list").network, vault_step::facts::list(&[fact]), "{}: the facts node states its fact", r.name);
        // The lineage's first release is carried as RC_1 from R_0, through the same nodes.
        let carried = if r.generation == 1 {
            let siblings = vault_step::history::Fixed::default().siblings(1);
            let x = reserve::extend::<StableProver>(None, r.release, &siblings).unwrap_or_else(|e| panic!("{}: RC_1: {e:?}", r.name));
            assert!(x.carry.1.verify_economic(&x.carry.0), "{}: RC_1 verifies", r.name);
            "RC_1"
        } else {
            "-"
        };
        eprintln!(
            "REL {:12} generation={} bytes={} entry={} segments={n} proofs={} signatures={sigs} worst_bound={worst} ({worst_at:?}) \
             margin={} prove_ms_max={ms_max} run_ms={all_ms} facts_committed={} facts_ms={facts_ms} carried={carried}",
            r.name,
            r.generation,
            r.release.len(),
            r.entry_len,
            proofs + 1,
            GATE.saturating_sub(worst),
            s.total_committed
        );
        table.push((r.name, worst, proofs + 1));
    }
    if let Some((name, worst, _)) = table.iter().max_by_key(|t| t.1) {
        eprintln!("REL worst at the bound: {worst} ({name}), under 2^24 by {}", GATE - worst);
    }
}
