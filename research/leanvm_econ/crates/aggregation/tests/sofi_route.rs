//! Research build: two-leg routes built with Core (`reserve_vectors/vectors/sofi_route.bin`), proven through the third
//! program's node: the exercise at the first leg's attempt cell (`aggregation::sofi::exercise`, mark 20) and the setups
//! the validation fetches (`aggregation::sofi::setups`, mark 21), each leg a segment.
//!
//! Rows: `m_route` (each leg's setup fetched; Core realized), `m_route_closure` (the closure carrying both setups;
//! realized), `m_shared_setup` (both legs naming the first vault's setup, which the closure carries; Core's conformance
//! Invalid by item 7, validation `Invalid(SetupNotThisVault)`, resolution invalid). Each proof is held under 2^24
//! committed words at Core's signature bound (16,830 WOTS chain steps). The fetch's conformance and validation bits are
//! Core's; where the closure carries the setups, the fetch's fingerprint equals the exercise's (the carry's comparison,
//! an S1 obligation), each factor of the shared setup raised to the two legs naming it.
//!
//! `SM_ROWS=a,b` proves only those rows.
use aggregation::sofi::Part;
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::history::{Entry, Fixed};
use vault_step::program::cells;
use vault_step::reference::{D32, h};
use vault_step::sofi_claim_program as cp;
use vault_step::sofi_exercise_program::{self as xp, Plan, arm};
use vault_step::sofi_setups_program::{self as sp, LegFetch, Trader};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route.bin");
const STEP_BOUND: u32 = 16_830;
const GATE: usize = 1 << 24;
const NETWORK: D32 = [0x4E; 32];
const LAST: u64 = 5;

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

fn at_bound(s: &Stats, key: &[u8; 64], m: &D32, sig: &[u8]) -> usize {
    let (steps, d15) = steps_and_d15(key, m, sig);
    let mut rows = s.table_heights;
    rows[6] += (STEP_BOUND - steps) as usize;
    rows[4] += d15 as usize;
    rows[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, rows);
    rows[1] += 2 * 1088;
    jump.max(committed_of(s.memory_used, rows))
}

/// The key, signed digest and signature's first byte of the signature segment `k` verifies (F's, or a setup's in the
/// closure), if it verifies one.
fn f_signature_in(e: &[u8], plan: &Plan, k: usize) -> Option<([u8; 64], D32, usize)> {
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

fn leg_count(f: &std::collections::BTreeMap<&str, &'static [u8]>, name: &str) -> usize {
    u32::from_be_bytes(f[format!("{name}_legs").as_str()].try_into().expect("a u32")) as usize
}

/// The fetch of a row: P's fields from its claim, each leg's setup (P's order), the claim the lineage accepted at each
/// setup's position under a history of positions 1 .. LAST holding them.
fn fetch(f: &std::collections::BTreeMap<&str, &'static [u8]>, name: &str, closure: bool) -> (Trader, Vec<LegFetch>) {
    let g = |k: String| f[format!("{name}_{k}").as_str()];
    let c = cp::resolve(g("claim".into())).expect("the row's claim is one Core accepts");
    let n = leg_count(f, name);
    let held: Vec<(u64, Vec<u8>)> = (0..n)
        .map(|i| (u64::from_be_bytes(g(format!("setup_pos{i}")).try_into().expect("a u64")), g(format!("setup_claim{i}")).to_vec()))
        .collect();
    let entry = |q: u64| -> Entry {
        let (cid, root) = match held.iter().find(|(p, _)| *p == q) {
            Some((_, b)) => (h(vault_step::econ::TAG_CELL_ENTRY, &[b]), vault_step::econ::claim(b).expect("a claim").0.root),
            None => (h(b"another claim", &[&q.to_be_bytes()]), [q as u8; 32]),
        };
        Entry { network: NETWORK, genesis: c.genesis, device: c.device, position: q, claim: cid, root }
    };
    let mut t = Fixed::default();
    for q in 1..=LAST {
        t.append(&entry(q));
    }
    let [z, al] = cells(&c.fulfillment_id);
    let p = Trader { network: NETWORK, genesis: c.genesis, device: c.device, position: c.precommit_position, key: c.key, history: t.root(), z, al };
    assert_eq!(c.legs.len(), n);
    let legs = c
        .legs
        .iter()
        .enumerate()
        .map(|(i, l)| LegFetch {
            vault_id: l.vault_id,
            parent_root: l.parent_root,
            setup: g(format!("setup{i}")).to_vec(),
            claim: Some(held[i].1.clone()),
            siblings: t.siblings(held[i].0),
            closure,
        })
        .collect();
    (p, legs)
}

#[test]
fn every_route_row_proves_its_exercise_and_setups_with_cores_bits() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("SM_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(names, ["m_route", "m_route_closure", "m_shared_setup"]);
    let mut worst_all = 0;
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let field = |k: &str| String::from_utf8_lossy(f[format!("{name}_{k}").as_str()]).to_string();
        let (verdict, validation, conformance) = (field("verdict"), field("validation"), field("conformance"));
        let e = f[format!("{name}_exercise").as_str()];
        assert_eq!(leg_count(&f, name), 2, "{name}: a two-leg route");

        // The exercise.
        let (xr, plan, xo) = aggregation::sofi::exercise::<StableProver>(e).unwrap_or_else(|err| panic!("{name}: the exercise: {err}"));
        assert_eq!(xr.records, 2, "{name}: a record for each leg");
        let (mut worst, mut sigs) = (0, 0);
        for (k, ((claims, proof), (s, ms))) in xo.proofs.iter().zip(&xo.stats).enumerate() {
            let part = xo.parts[k];
            assert!(proof.verify_sofi(claims), "{name} {part:?} verifies");
            assert!(!proof.verify_economic(claims), "{name} {part:?}: the second program's verifier refuses it");
            let w = match part {
                Part::Extends(i) | Part::Alone(i) => match f_signature_in(e, &plan, i) {
                    Some((key, m, at)) => {
                        sigs += 1;
                        at_bound(s, &key, &m, &e[at..at + vault_step::spx::SIG_BYTES])
                    }
                    None => s.total_committed,
                },
                Part::Join(_) => s.total_committed,
            };
            assert!(s.total_committed < GATE && w < GATE, "{name} {part:?}: {w} committed words at the bound");
            worst = worst.max(w);
            eprintln!("SM {name:16} exercise {part:?}: committed={} bound={w} prove_ms={ms} memory={}", s.total_committed, s.memory_used);
        }
        let setups = xp::closure_objects(e).map_or(0, |o| o.iter().filter(|b| xp::setup_object(b).is_some()).count());
        assert_eq!(setups, if name == "m_route" { 0 } else if name == "m_shared_setup" { 1 } else { 2 }, "{name}: the closure's setups");
        assert_eq!(sigs, 1 + setups, "{name}: F's signature, and each setup's in the closure, in a segment of its own");
        let run = xo.run().0.economic.expect("a run's statement");
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole exercise");
        assert_eq!(run.genesis, xr.fact(), "{name}: the run states the exercise's fact");
        eprintln!("SM {name:16} exercise proofs={} worst_bound={worst} margin={}", xo.proofs.len(), GATE - worst);
        worst_all = worst_all.max(worst);

        // The setups the validation fetches, each leg its own segment.
        let closure = name != "m_route";
        let (p, legs) = fetch(&f, name, closure);
        let (sr, splan, so) = aggregation::sofi::setups::<StableProver>(&p, &legs).unwrap_or_else(|err| panic!("{name}: the setups: {err}"));
        let mut worst = 0;
        for (k, ((claims, proof), (s, ms))) in so.proofs.iter().zip(&so.stats).enumerate() {
            let part = so.parts[k];
            assert!(proof.verify_sofi(claims), "{name} {part:?} verifies");
            let w = match part {
                Part::Extends(i) | Part::Alone(i) if matches!(splan.segs[i], sp::Seg::Leg(_)) => {
                    let read = &sr.reads[splan.leg_of(i)];
                    if read.closure {
                        s.total_committed
                    } else {
                        let b = &read.body;
                        at_bound(s, &b.key, &sp::signing_digest(&b.bytes), &b.signature)
                    }
                }
                _ => s.total_committed,
            };
            assert!(s.total_committed < GATE && w < GATE, "{name} {part:?}: {w} committed words at the bound");
            worst = worst.max(w);
            eprintln!("SM {name:16} setups {part:?}: committed={} bound={w} prove_ms={ms} memory={}", s.total_committed, s.memory_used);
        }
        let run = so.run().0.economic.expect("a run's statement");
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is every leg");
        assert_eq!(run.genesis, sr.fact(), "{name}: the run states the setups' fact");
        worst_all = worst_all.max(worst);
        // Core's bits: conformance first (item 7), validation's only beside a clear conformance bit.
        let core_conformance_invalid = conformance.starts_with("Ok(Invalid(");
        assert_eq!(sr.conformance_invalid, core_conformance_invalid, "{name}: the conformance bit is Core's ({conformance})");
        if !core_conformance_invalid {
            assert_eq!(sr.validation_invalid, validation != "Ok(())", "{name}: the validation bit is Core's ({validation})");
        }
        // The carry's comparison: where the closure carries the setups, the fetch's fingerprint is the exercise's.
        if closure {
            assert_eq!(sr.setups_fingerprint, xr.setups_fingerprint, "{name}: the fetch's closure fingerprint is the exercise's");
        }
        eprintln!(
            "SM {name:16} setups proofs={} worst_bound={worst} margin={} conformance_invalid={} validation_invalid={} core: {conformance} / {validation} / {verdict}",
            so.proofs.len(),
            GATE - worst,
            sr.conformance_invalid,
            sr.validation_invalid,
        );
    }
    eprintln!("SM worst at the bound: {worst_all}, under 2^24 by {}", GATE.saturating_sub(worst_all));
}
