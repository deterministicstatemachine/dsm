//! The SoFi exercise reader (`guests/sofi_exercise.py`), run by the interpreter on Core's own exercises
//! (`research/reserve_vectors/vectors/sofi_resolution.bin`, which `reserve_vectors/tests/sofi_resolution_vectors.rs`
//! writes with Core's verdicts).
//!
//! - The reference (`sofi_exercise_program::resolve`, then `Resolved::binds` against the position's claim) accepts
//!   every exercise Core recognizes, and refuses every exercise Core refuses for what this piece reads; the rows Core
//!   refuses for what other pieces read are named, with the piece that refuses them.
//! - Every accepted exercise is read in the planner's segments, each from the digest of the state the previous one ends
//!   in, the last stating the reference's fact; a changed byte, a changed handed-over state and a segment marked last
//!   that does not end the read are refused. Every exercise the reader refuses is refused by the program too.
//!
//! `EX_ROWS` (comma separated) restricts the rows run.
use std::sync::OnceLock;

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::sofi_claim_program as cp;
use vault_step::sofi_exercise_program::{self as ex, Image, Plan, Streams, arm, program_with, statement};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_resolution.bin");

const MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    ex_statement(o)
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        // EX_DUMP names a file the program's source is written to (the lines an ExecError's site names).
        if let Ok(path) = std::env::var("EX_DUMP") {
            std::fs::write(path, ex::source_with(MAIN).0).expect("the dump");
        }
        program_with(MAIN)
    })
}

struct Row {
    name: String,
    exercise: &'static [u8],
    /// The claim it is bound against; none for the void row's held exercise (trader B's, whose claim is not in the
    /// vector): it is read alone.
    claim: Option<&'static [u8]>,
    recognized: bool,
    verdict: String,
}

/// Every exercise of the vector: each row's, and the void row's held exercise. A row without a claim of its own (the
/// exercise refusal rows, all built from `s_swap`'s exercise) is bound against `s_swap`'s claim.
fn rows() -> Vec<Row> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names").split(',').map(str::to_string);
    let only: Option<Vec<String>> = std::env::var("EX_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let mut out = vec![];
    for name in names.filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let g = |k: &str| -> Option<&'static [u8]> { f.get(format!("{name}_{k}").as_str()).copied() };
        let claim = Some(g("claim").unwrap_or(f["s_swap_claim"]));
        out.push(Row {
            exercise: g("exercise").expect("an exercise"),
            claim,
            recognized: g("recognized") == Some(b"yes"),
            verdict: String::from_utf8_lossy(g("verdict").unwrap_or(b"")).to_string(),
            name: name.clone(),
        });
        if let Some(held) = g("held_exercise") {
            out.push(Row { exercise: held, claim: None, recognized: true, verdict: "held".into(), name: format!("{name}_held") });
        }
    }
    out
}

/// What this piece leaves to another (by row): the piece that refuses it.
fn other_piece(name: &str) -> Option<&'static str> {
    match name {
        "x_proof" => Some("acceptance's b3 check_records on the exercise the carry names"),
        _ => None,
    }
}

#[derive(Debug)]
struct Cost {
    cycles: usize,
    memory: usize,
    rows: [usize; 7],
}

fn run_entries(w: Streams, io: [F128; 8]) -> Result<Cost, String> {
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = execute(program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok(Cost { cycles: run.cycles, memory: run.mem.len(), rows: run.rows() })
}

fn hints(e: &[u8], r: Option<&ex::Resolved>, plan: &Plan, k: usize) -> Streams {
    let mut w = Streams::default();
    plan.hints(e, r, k, &mut w);
    w
}

fn run_plan(e: &[u8], r: Option<&ex::Resolved>, plan: &Plan, fact: &D32) -> Result<Vec<Cost>, String> {
    (0..plan.segments.len())
        .map(|k| {
            let (from, to) = plan.digests(k, fact);
            let (first, last) = (k == 0, k + 1 == plan.segments.len());
            run_entries(hints(e, r, plan, k), statement(first, last, &from, &to)).map_err(|x| format!("segment {k}: {x}"))
        })
        .collect()
}

/// The read to its end without checks, and what it would state (the setup refs hinted from `r`, zero without it),
/// its fingerprints' challenge and weight F's identity's.
fn image_resolved(e: &[u8], r: Option<&ex::Resolved>) -> Option<ex::Resolved> {
    let (z, al) = ex::challenge(e);
    let mut s = Image::start_with(z, al);
    let mut n = 0;
    while s.at != arm::DONE && n < 1 << 20 {
        let p = s.p;
        if s.step(e, r, None, None).is_none() || (s.p < p) || s.p > e.len() as u64 {
            return None;
        }
        n += 1;
    }
    s.resolved()
}

#[test]
fn the_reference_agrees_with_core_on_every_exercise() {
    for r in rows() {
        let claim = r.claim.map(|c| cp::resolve(c).expect("the row's claim is one Core accepts"));
        let got = ex::resolve(r.exercise).and_then(|x| match &claim {
            Some(c) => x.binds(c).map(|()| x),
            None => Ok(x),
        });
        eprintln!("EX {:18} recognized={} reader={:?} core={}", r.name, r.recognized, got.as_ref().err(), r.verdict);
        match other_piece(&r.name) {
            Some(piece) => assert!(got.is_ok(), "{}: Core refuses it for what {piece} reads; this piece reads it", r.name),
            None => assert_eq!(got.is_ok(), r.recognized, "{}: the reader and Core ({})", r.name, r.verdict),
        }
        if let Ok(x) = got {
            assert_eq!(x.exercise_id, vault_step::reference::h(vault_step::econ::TAG_CELL_ENTRY, &[r.exercise]));
            assert_eq!(image_resolved(r.exercise, Some(&x)).map(|i| i.fact()), Some(x.fact()), "{}: the image states the fact", r.name);
            // The closure setups' fingerprint: a factor for each leg naming a setup the closure carries (none for a
            // carried setup no leg names, s_closure_unnamed_setup's).
            let named = ex::closure_objects(r.exercise)
                .unwrap_or_default()
                .iter()
                .filter_map(|o| ex::setup_object(o))
                .map(|rho| ex::setup_multiplicity(&x.legs, &rho))
                .sum::<u64>();
            assert_eq!(x.setups_fingerprint == F128::new(1, 0), named == 0, "{}: {named} legs name a closure setup", r.name);
            if r.name == "s_closure_unnamed_setup" || r.name == "s_closure_setup" {
                assert_eq!(named, u64::from(r.name == "s_closure_setup"), "{}", r.name);
            }
        }
    }
}

#[test]
fn the_start_image_is_the_start_digest_the_program_holds() {
    assert_eq!(Image::start().cells().len(), ex::STATE_CELLS);
    assert!(ex::placeholders().contains_key("EX_START0_PLACEHOLDER"));
}

#[test]
fn every_exercise_the_reader_accepts_is_read_in_segments() {
    for r in rows() {
        let Ok(x) = ex::resolve(r.exercise) else { continue };
        let plan = Plan::planned(r.exercise, &x);
        let t = std::time::Instant::now();
        let costs = run_plan(r.exercise, Some(&x), &plan, &x.fact()).unwrap_or_else(|e| panic!("{}: {e}", r.name));
        let max = costs.iter().map(|c| c.cycles).max().unwrap_or(0);
        let sig = (0..plan.segments.len()).find(|&k| plan.signs(k));
        eprintln!(
            "EX {:18} bytes={} segments={} signature_in={sig:?} cycles_max={max} memory_max={} run_ms={}",
            r.name,
            r.exercise.len(),
            plan.segments.len(),
            costs.iter().map(|c| c.memory).max().unwrap_or(0),
            t.elapsed().as_millis()
        );
        for (k, c) in costs.iter().enumerate() {
            eprintln!("EX {:18}   segment {k}: p {}..{} steps {} cost {c:?}", r.name, plan.segments[k].from.p, plan.segments[k].to.p, plan.segments[k].steps.len());
            if std::env::var_os("EX_STEPS").is_some() {
                eprintln!("EX {:18}     steps {:?}", r.name, plan.segments[k].steps.iter().map(|t| (t.arm, t.take)).collect::<Vec<_>>());
            }
        }
    }
}

#[test]
fn a_changed_byte_a_changed_state_and_an_early_last_are_refused() {
    let r = rows().into_iter().find(|r| r.name == "s_swap").expect("s_swap");
    let x = ex::resolve(r.exercise).expect("accepted");
    let plan = Plan::planned(r.exercise, &x);
    let fact = x.fact();
    // A changed byte in F's body: the fact names another F (and its signature no longer verifies).
    let mut e = r.exercise.to_vec();
    e[40] ^= 1;
    assert!(run_plan(&e, Some(&x), &plan, &fact).is_err(), "a changed byte");
    // The second segment from another state than the first ends in.
    if plan.segments.len() > 1 {
        let (from, to) = plan.digests(1, &fact);
        let mut bad = from;
        bad[0] ^= 1;
        let last = plan.segments.len() == 2;
        assert!(run_entries(hints(r.exercise, Some(&x), &plan, 1), statement(false, last, &bad, &to)).is_err(), "another state");
        // The first segment marked last.
        let (f0, _) = plan.digests(0, &fact);
        assert!(run_entries(hints(r.exercise, Some(&x), &plan, 0), statement(true, true, &f0, &fact)).is_err(), "an early last");
    }
}

#[test]
fn every_exercise_the_reader_refuses_the_program_refuses() {
    for r in rows() {
        let Err(why) = ex::resolve(r.exercise) else { continue };
        let real = vault_step::reference::h(vault_step::econ::TAG_CELL_ENTRY, &[r.exercise]);
        // The setup refs hinted are the row's claim's legs', as an honest prover's would be: the program is to refuse
        // the exercise for what it reads, not for setup refs it was never given.
        let legs = r.claim.map(|c| cp::resolve(c).expect("the row's claim").legs).unwrap_or_default();
        let Some(mut image) = image_resolved(r.exercise, None) else {
            eprintln!("EX {:18} refused ({why}); the read does not reach an end", r.name);
            continue;
        };
        image.legs = legs;
        let image = image_resolved(r.exercise, Some(&image)).map(|mut i| {
            i.legs = image.legs.clone();
            i
        });
        let Some(image) = image else { continue };
        let cuts = ex::planned_cuts(r.exercise, &image, &ex::BUDGET);
        let plan = Plan::new_with(r.exercise, Some(&image), &cuts);
        let ran = run_plan(r.exercise, Some(&image), &plan, &image.fact());
        match ran {
            Err(e) => eprintln!("EX {:18} refused ({why}); the program refuses it: {e}", r.name),
            Ok(_) if why == "a closure conditional claim F_claim refuses" => {
                // The program states the claim's cell-entry id among the conditional claims; the carry names F_claim's
                // reading of that claim, and F_claim refuses these bytes, so no fact names it.
                let objects = ex::closure_objects(r.exercise).expect("the exercise's closure objects");
                let refused: Vec<D32> = objects
                    .iter()
                    .filter(|o| cp::resolve(o).is_err())
                    .map(|o| vault_step::reference::h(vault_step::econ::TAG_CELL_ENTRY, &[o]))
                    .collect();
                assert!(!refused.is_empty(), "{}: a closure claim F_claim refuses", r.name);
                eprintln!("EX {:18} refused ({why}); the program states the claim's id, which no F_claim fact names", r.name);
            }
            Ok(_) => {
                assert_ne!(image.exercise_id, real, "{}: the program states this exercise, which the reader refuses ({why})", r.name);
                eprintln!("EX {:18} refused ({why}); the program states only another exercise's id", r.name);
            }
        }
    }
}
