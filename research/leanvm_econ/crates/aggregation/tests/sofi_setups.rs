//! Research build: the setups a SoFi conditional position's validation fetches, proven through the third program's
//! node (`aggregation::sofi::setups`, mark 21), one leg a segment.
//!
//! The rows are `reserve_vectors/vectors/sofi_setups.bin`'s, built through Core's producers and each given Core's
//! verdict over the whole position. Each row's setup is fetched under P's leg, and the claim the trader's lineage
//! accepted at the setup's position is read against a history root holding it (the ancestry witness the carry's
//! history root admits). Every row Core resolves is proven, each proof under 2^24 committed words at Core's signature
//! bound (16,830 WOTS chain steps), the run's fact the reader's; every row Core refuses has no proof (the program's
//! refusal of them is `vault_step`'s `sofi_setups` test).
//!
//! `SU_ROWS=a,b` proves only those rows.
use aggregation::AggregateError;
use aggregation::sofi::Part;
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::history::{Entry, Fixed};
use vault_step::reference::{D32, h};
use primitives::field::F128;
use vault_step::program::cells;
use vault_step::sofi_claim_program as cp;
use vault_step::sofi_exercise_program as ex;
use vault_step::sofi_setups_program::{self as sp, LegFetch, Trader};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_setups.bin");
const STEP_BOUND: u32 = 16_830;
const GATE: usize = 1 << 24;
const NETWORK: D32 = [0x4E; 32];
const LAST: u64 = 5;

/// The trader's history root and the setup position's witness. Below 2^32: the fixed tree of positions 1 .. LAST.
/// From 2^32 (a history of 64 levels, which no test can fill position by position): the tree holding the setup
/// position's entry alone, its siblings the empty subtrees.
fn witness(t: &Fixed, setup_pos: u64, entry: Entry) -> (D32, Vec<D32>) {
    if setup_pos < 1 << 32 {
        return (t.root(), t.siblings(setup_pos));
    }
    let sib: Vec<D32> = (0..vault_step::history::TOP).map(vault_step::history::empty).collect();
    (vault_step::history::fold(vault_step::history::leaf(&entry), setup_pos, &sib), sib)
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

/// A segment proof's words at the signature bound (a segment verifies its setup's signature unless the closure carries
/// the setup, when it verifies none).
fn words(read: &sp::LegRead, s: &Stats) -> usize {
    if read.closure {
        return s.total_committed;
    }
    let b = &read.body;
    let (steps, d15) = steps_and_d15(&b.key, &sp::signing_digest(&b.bytes), &b.signature);
    let mut rows = s.table_heights;
    rows[6] += (STEP_BOUND - steps) as usize;
    rows[4] += d15 as usize;
    rows[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, rows);
    rows[1] += 2 * 1088;
    jump.max(committed_of(s.memory_used, rows))
}

/// The fetch of a row: P's fields from the row's claim, each leg's setup, the lineage's claim at the setup's position
/// and its witness under a history of positions 1 .. LAST holding it.
fn fetch(f: &std::collections::BTreeMap<&str, &'static [u8]>, name: &str, closure: bool) -> (Trader, Vec<LegFetch>) {
    let g = |k: &str| f[format!("{name}_{k}").as_str()];
    let c = cp::resolve(g("claim")).expect("the row's claim is one Core accepts");
    let setup_pos = u64::from_be_bytes(g("setup_pos").try_into().expect("a u64"));
    let claim = Some(g("setup_claim").to_vec()).filter(|c| !c.is_empty());
    let mut t = Fixed::default();
    for q in 1..=LAST {
        let (cid, root) = match (&claim, q == setup_pos) {
            (Some(b), true) => (h(vault_step::econ::TAG_CELL_ENTRY, &[b]), leaf_root(b)),
            _ => (h(b"another claim", &[&q.to_be_bytes()]), [q as u8; 32]),
        };
        t.append(&Entry { network: NETWORK, genesis: c.genesis, device: c.device, position: q, claim: cid, root });
    }
    let (claim_id, root) = claim
        .as_ref()
        .map(|b| (h(vault_step::econ::TAG_CELL_ENTRY, &[b]), leaf_root(b)))
        .unwrap_or(([0; 32], [0; 32]));
    let at = Entry { network: NETWORK, genesis: c.genesis, device: c.device, position: setup_pos, claim: claim_id, root };
    let (root, siblings) = witness(&t, setup_pos, at);
    let [z, al] = cells(&c.fulfillment_id);
    let p = Trader { network: NETWORK, genesis: c.genesis, device: c.device, position: c.precommit_position, key: c.key, history: root, z, al };
    let legs = c
        .legs
        .iter()
        .map(|l| LegFetch {
            vault_id: l.vault_id,
            parent_root: l.parent_root,
            setup: g("setup").to_vec(),
            claim: claim.clone(),
            siblings: siblings.clone(),
            closure,
        })
        .collect();
    (p, legs)
}

#[test]
fn every_setups_row_core_resolves_is_proven_and_every_one_it_refuses_is_not() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("SU_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    let mut worst_all = 0;
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let verdict = String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]).to_string();
        let (p, legs) = fetch(&f, name, false);
        let proven = aggregation::sofi::setups::<StableProver>(&p, &legs);
        if verdict.starts_with("refused") {
            assert!(matches!(proven, Err(AggregateError::InvalidInput(_))), "{name}: no proof of a fetch Core refuses");
            eprintln!("SU {name:16} refused before proving ({:?}), Core: {verdict}", sp::resolve(&p, &legs).err());
            continue;
        }
        let (r, plan, out) = proven.unwrap_or_else(|e| panic!("{name}: {e}"));
        let run_ms: u128 = out.stats.iter().map(|(_, ms)| ms).sum();
        let (mut worst, mut ms_max) = (0, 0);
        for (k, ((claims, proof), (s, ms))) in out.proofs.iter().zip(&out.stats).enumerate() {
            let part = out.parts[k];
            assert!(proof.verify_sofi(claims), "{name} {part:?} verifies");
            assert!(!proof.verify_economic(claims), "{name} {part:?}: the second program's verifier refuses it");
            // A leg's segment verifies its setup's signature; a segment reading the claim at a SoFi position none.
            let w = match part {
                Part::Extends(i) | Part::Alone(i) if matches!(plan.segs[i], sp::Seg::Leg(_)) => words(&r.reads[plan.leg_of(i)], s),
                _ => s.total_committed,
            };
            assert!(s.total_committed < GATE, "{name} {part:?}: {} committed words", s.total_committed);
            assert!(w < GATE, "{name} {part:?}: {w} committed words at the signature bound");
            worst = worst.max(w);
            ms_max = ms_max.max(*ms);
            eprintln!(
                "SU {name:16} {part:?}: committed={} bound={w} prove_ms={ms} cycles={} memory={}",
                s.total_committed, s.cycles, s.memory_used
            );
        }
        let run = out.run().0.economic.expect("a run's statement");
        assert_eq!(run.kind, aggregation::EconomicKind::SofiSetupsSegment);
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is every leg");
        assert_eq!(run.network, h(sp::TAG_START, &[]), "{name}: from the setups' start");
        assert_eq!(run.genesis, r.fact(), "{name}: the run states the setups' fact");
        assert_eq!(plan.segs.iter().filter(|g| matches!(g, sp::Seg::Leg(_))).count(), legs.len());
        worst_all = worst_all.max(worst);
        eprintln!(
            "SU {name:16} legs={} proofs={} conformance_invalid={} validation_invalid={} worst_bound={worst} margin={} prove_ms_max={ms_max} run_ms={run_ms} core={verdict}",
            legs.len(),
            out.proofs.len(),
            r.conformance_invalid,
            r.validation_invalid,
            GATE.saturating_sub(worst),
        );
    }
    eprintln!("SU worst at the bound: {worst_all}, under 2^24 by {}", GATE.saturating_sub(worst_all));
}

/// The exercise's closure setups' fingerprint over the setups the closure carries, one for each leg: each verified by
/// the exercise's own reader (`setup_object`), its element `setup_element`.
fn exercise_fingerprint(p: &Trader, legs: &[LegFetch]) -> F128 {
    legs.iter().fold(F128::new(1, 0), |fp, l| {
        let rho = ex::setup_object(&l.setup).expect("a setup the exercise's reader accepts");
        fp * (p.z + ex::setup_element(p.al, &l.setup[10..10 + sp::SETUP_BODY], &rho))
    })
}

/// The closure carrying every leg's setup (the exercise verified and hashed it): the fetch proven through the node,
/// its fingerprint compared with the exercise's as the carry will (an S1 obligation). The honest fetch's is equal; a
/// fetch differing from the exercise's setup in any one field proves, but its fingerprint is another, so the
/// comparison leaves it no proof.
#[test]
fn closure_setups_prove_and_the_fingerprint_comparison_refuses_a_differing_hint() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let compare = |p: &Trader, legs: &[LegFetch], want: F128| -> Result<usize, String> {
        let (r, _, out) = aggregation::sofi::setups::<StableProver>(p, legs).map_err(|e| format!("{e}"))?;
        let mut worst = 0;
        for (k, ((claims, proof), (s, _))) in out.proofs.iter().zip(&out.stats).enumerate() {
            assert!(proof.verify_sofi(claims), "{:?} verifies", out.parts[k]);
            assert!(s.total_committed < GATE);
            worst = worst.max(s.total_committed);
        }
        assert_eq!(out.run().0.economic.expect("a run").genesis, r.fact());
        if r.setups_fingerprint != want {
            return Err("the fingerprint is not the exercise's".to_string());
        }
        Ok(worst)
    };
    let (p, legs) = fetch(&f, "u_honest", true);
    let want = exercise_fingerprint(&p, &legs);
    let worst = compare(&p, &legs, want).expect("the honest closure fetch");
    eprintln!("SU u_honest (closure) legs={} worst={worst} margin={}", legs.len(), GATE - worst);
    let fields: [(&str, usize, usize); 6] =
        [("genesis", 4, 32), ("device", 36, 32), ("position", 68, 8), ("vault", 76, 32), ("claim_ref", 108, 32), ("key", 178, 64)];
    let mut refused = vec![];
    for (name, at, n) in fields {
        let mut legs = legs.clone();
        for l in &mut legs {
            if name == "position" {
                l.setup[10 + at..10 + at + n].copy_from_slice(&(p.position + 1).to_be_bytes());
            } else {
                l.setup[10 + at + n - 1] ^= 1;
            }
        }
        let got = compare(&p, &legs, want);
        eprintln!("SU closure hint differing in {name}: {got:?}");
        if got == Err("the fingerprint is not the exercise's".to_string()) {
            refused.push(name);
        }
    }
    assert_eq!(refused, ["genesis", "device", "position", "vault", "claim_ref", "key"]);
}

/// The root the history leaf at the setup's position holds: a single-root claim's, or at a resolved SoFi position the
/// one it selected (the producer's rows realize).
fn leaf_root(c: &[u8]) -> D32 {
    if vault_step::sofi_setups_program::is_sofi_claim(c) {
        cp::resolve(c).expect("a 0x007A claim Core accepts").realize_root
    } else {
        vault_step::econ::claim(c).expect("a claim").0.root
    }
}
