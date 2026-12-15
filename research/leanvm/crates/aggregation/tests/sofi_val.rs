//! Research build: SoFi validation of a swap, a close and a release (`reserve_vectors/vectors/sofi_val.bin`, each row
//! built with Core and given Core's `validate` verdict, every setup valid), each row proven through the third
//! program's node (`aggregation::sofi::val`, mark 30) to F_val, the proof's statement: F's identity, Core's verdict
//! and first reason, FP_op over the operation's values and FP_ev over the evidence's facts. Every row with a verdict
//! (valid or invalid) proves, and the proof states Core's; the two rows Core finds incomplete have no proof. Each proof
//! is held under 2^24 committed words (no signature in it).
//!
//! `VA_ROWS=a,b` proves only those rows.
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_val_program::{ev_of, op_of, rule, Outcome};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_val.bin");
/// Each row's parent bit, and the rows whose closure does not carry P's parent reference.
const PARENT: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_val_parent.bin");
const GATE: usize = 1 << 24;

#[test]
fn every_val_row_proves_to_cores_verdict() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let p = vector_fields(PARENT).expect("the parent vector's fields");
    let only: Option<Vec<String>> = std::env::var("VA_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let mut names: Vec<(String, bool)> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(|n| (n.to_string(), false)).collect();
    names.extend(std::str::from_utf8(p["rows"]).unwrap().split(',').map(|n| (n.to_string(), true)));
    assert_eq!(names.len(), 44);
    let (mut worst_all, mut proved, mut unproven) = (0, 0, vec![]);
    for (name, own) in names.iter().filter(|(n, _)| only.as_ref().is_none_or(|o| o.contains(n))) {
        let g = |k: &str| if *own { p[format!("{name}_{k}").as_str()].to_vec() } else { f[format!("{name}_{k}").as_str()].to_vec() };
        let core = String::from_utf8(g("verdict")).expect("a verdict");
        let member = p[format!("{name}_member").as_str()] == [1];
        assert_eq!(member, !own, "{name}: the parent bit is clear exactly on the parent vector's rows");
        let (op, ev) = (op_of(&g("in"), member).expect("the row's values"), ev_of(&g("ev")).expect("the row's facts"));
        let fid = vault_step::reference::h(b"sofi-val test identity", &[name.as_bytes()]);
        let started = std::time::Instant::now();
        match aggregation::sofi::val::<StableProver>(&op, &ev, &fid) {
            Ok((r, out)) => {
                assert_eq!(r.outcome.verdict().as_deref(), Some(core.as_str()), "{name}: the proof states Core's verdict");
                let mut worst = 0;
                for (claims, proof) in &out.proofs {
                    assert!(proof.verify_sofi(claims), "{name} verifies");
                }
                for (s, _) in &out.stats {
                    assert!(s.total_committed < GATE, "{name}: {} committed words", s.total_committed);
                    worst = worst.max(s.total_committed);
                }
                let run = out.run().0.economic.expect("a statement");
                assert_eq!(run.kind, aggregation::EconomicKind::SofiValSegment);
                assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: one segment, the whole read");
                assert_eq!(run.genesis, r.fact(), "{name}: the proof states F_val");
                proved += 1;
                worst_all = worst_all.max(worst);
                eprintln!(
                    "VA {name:28} proofs={} worst={worst} margin={} ms={} Core={core}",
                    out.proofs.len(),
                    GATE - worst,
                    started.elapsed().as_millis()
                );
            }
            Err(e) => {
                assert_eq!(rule(&op, &ev), Outcome::Missing, "{name}: only an incomplete row has no proof ({e:?})");
                assert!(core.starts_with("incomplete: "), "{name}");
                eprintln!("VA {name:28} no proof ({e:?}) Core={core}");
                unproven.push(name.clone());
            }
        }
    }
    if only.is_none() {
        assert_eq!(proved, 42);
        assert_eq!(unproven.len(), 2);
    }
    eprintln!("VA proved={proved} unproven={unproven:?} worst={worst_all} margin={}", GATE - worst_all);
}

/// The largest shapes the program takes, built here (not Core rows: their verdicts are the reference rule's, which the
/// walk is), to hold its words under the gate. P's legs (F_claim's) and B's core references are at their decode bound,
/// CANONICAL_MAX_LEGS (2,730); the hops at the most a P(E) holds: each DLV core carries an entry with its 256-sibling
/// path (`ECONOMIC_SMT_HEIGHT`), at least 8,432 bytes a core and 8,640 a hop with its core reference, so under
/// `MAX_SETTLEMENT_PREIMAGE_BYTES` (256 KiB, refused before decode) a P(E) holds at most 29 hops; 31 T° entries and
/// 64 named pre-balances (`MAX_CLOSURE_REFS`). Shapes: a route of 29 hops (TooManyLegs, Core's first Invalid whatever
/// the evidence holds, so no facts), a two-hop swap with every hop vault's state, terms, side and fold and the 64
/// pre-balances, all the trader's, and a two-hop swap whose 29 named pre-balances are each read and keyed.
#[test]
fn the_largest_shapes_hold_under_the_gate() {
    use vault_step::sofi_val_program::{Body, Core, Entry, Ev, Hop, Leg, Op, PreBalance, State, Terms};
    StableProver::init();
    let d = |tag: &str, i: usize| vault_step::reference::h(b"sofi-val worst", &[tag.as_bytes(), &(i as u64).to_be_bytes()]);
    let (g, dev) = (d("g", 0), d("d", 0));
    let shape = |nl: usize, hops: usize, ncr: usize, facts: bool| -> (Op, Ev) {
        let legs: Vec<Leg> = (0..nl).map(|i| Leg { vault: d("v", i), parent: d("p", i), setup: d("s", i) }).collect();
        let hs = legs[..hops]
            .iter()
            .map(|l| Hop { leg: l.clone(), token_in: d("ta", 0), amount_in: 5, token_out: d("tb", 0), amount_out: 7 })
            .collect();
        let cores: Vec<Core> = legs[..hops]
            .iter()
            .enumerate()
            .map(|(i, l)| Core { vault: l.vault, pre_root: l.parent, genesis: g, device: dev, base: d("b", i), digest: d("c", i) })
            .collect();
        let entries = (0..31)
            .map(|i| {
                if i < hops.min(2) {
                    Entry::Relationship { genesis: g, device: dev, vault: d("v", i), base: d("b", i) }
                } else {
                    Entry::Mutation { key: d("k", i), pre: d("pre", i), post: d("post", i) }
                }
            })
            .collect();
        // 64 named (MAX_CLOSURE_REFS); with as many as the entries' present pre values (29), the named pre-balances
        // are each read and keyed before the set is found not exact.
        let named: Vec<[u8; 32]> = (0..if nl == 2 { 29 } else { 64 }).map(|i| d("n", i)).collect();
        let op = Op {
            genesis: g,
            device: dev,
            position: 9,
            void_root: d("void", 0),
            storage_set: d("ss", 0),
            realize_root: d("rr", 0),
            legs: legs.clone(),
            body: Body::Swap {
                token_in: d("ta", 0),
                amount_in: 10,
                token_out: d("tb", 0),
                exact_out: 14,
                hops: hs,
                trader_ref: d("tref", 0),
                core_refs: (0..ncr).map(|i| d("c", i)).collect(),
            },
            t_genesis: g,
            t_device: dev,
            t_position: 10,
            t_pre_root: d("void", 0),
            entries,
            t_digest: d("tref", 0),
            fold: Some(d("rr", 0)),
            cores,
            named: named.clone(),
            member: true,
        };
        let mut ev = Ev::default();
        if facts {
            for (i, l) in legs[..hops].iter().enumerate() {
                let s = State {
                    owner_genesis: d("og", i),
                    owner_device: d("od", i),
                    create_position: 3,
                    slots: [d("s0", i), d("s1", i), d("s2", i)],
                    storage_set: d("ss", 0),
                    generation: 1,
                    reserve_a: 100,
                    reserve_b: 200,
                    status: 1,
                };
                ev.states.insert(l.vault, Some(s));
                ev.terms.insert(l.vault, Terms::Market { token_a: d("ta", 0), token_b: d("tb", 0), fee_bps: 30 });
                ev.vault_sides.insert(l.vault, (2, 1, 1, 1, 0));
                ev.folds.insert(l.vault, 0);
            }
            ev.tokens.insert(d("ta", 0), 0);
            ev.tokens.insert(d("tb", 0), 0);
            for (i, a) in named.iter().enumerate() {
                ev.pre_balances.insert(*a, Some(PreBalance { genesis: g, device: dev, token: d("t", i), amount: 1 << 40 }));
            }
        }
        (op, ev)
    };
    let mut worst_all = 0;
    for (nl, hops, ncr, facts) in [(2730, 29, 2730, false), (2730, 2, 2730, true), (2, 2, 2, true)] {
        let (op, ev) = shape(nl, hops, ncr, facts);
        let fid = d("fid", hops);
        let started = std::time::Instant::now();
        let (r, out) = aggregation::sofi::val::<StableProver>(&op, &ev, &fid).expect("a verdict");
        assert_eq!(r.outcome, rule(&op, &ev));
        for (claims, proof) in &out.proofs {
            assert!(proof.verify_sofi(claims), "{hops} hops verifies");
        }
        let worst = out.stats.iter().map(|(s, _)| s.total_committed).max().expect("a proof");
        assert!(worst < GATE, "{nl} legs, {hops} hops: {worst} committed words");
        worst_all = worst_all.max(worst);
        eprintln!(
            "VA largest shape: {nl} legs, {hops} hops, {ncr} core refs: {:?} worst={worst} margin={} ms={}",
            r.outcome,
            GATE - worst,
            started.elapsed().as_millis()
        );
    }
    eprintln!("VA largest shapes worst={worst_all} margin={}", GATE - worst_all);
}
