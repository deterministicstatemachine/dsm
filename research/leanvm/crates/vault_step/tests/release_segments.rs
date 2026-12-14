//! The release segment program (`guests/rel_seg.py`), run by the interpreter on Core's own releases across the range
//! Core accepts (`research/reserve_vectors/vectors/release_range.bin`, which
//! `reserve_vectors/tests/release_range_vectors.rs` writes with Core's verdict beside each row).
//!
//! - The reference (`release_seg_program::resolve`) agrees with Core's verdict on every row but `evbad`, whose
//!   release Core refuses for its entry's authority evidence alone: that is the authority leaf's, and the authority
//!   reference refuses it.
//! - Every accepted row is read in the planner's segments, each from the digest of the state the previous one ends
//!   in, the last stating the reference's fact; and whole-step cuts after every step of the small rows.
//! - A changed handed-over state, a segment marked last that does not end the release, a changed byte and a
//!   wrong hint are refused; so is every Core-refused row, under the fact the program would state were its checks
//!   skipped.
//!
//! `REL_ROWS` (comma separated) restricts the rows run; `REL_PROVE` proves the planner's heaviest segments.
use std::sync::OnceLock;

use lean_vm_core::cpu::{execute, prove, verify};
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::release_seg_program::{
    self as rel, AT_DONE, BUDGET, Image, Plan, Streams, arm, planned_cuts, program_with, start_digest, statement,
};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/release_range.bin");

const MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    rr_statement(o)
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(MAIN))
}

struct Row {
    name: String,
    release: &'static [u8],
    accepted: bool,
}

fn rows() -> Vec<Row> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names").split(',').map(str::to_string);
    let only: Option<Vec<String>> = std::env::var("REL_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    names
        .filter(|n| only.as_ref().is_none_or(|o| o.contains(n)))
        .map(|name| {
            let g = |k: &str| -> &'static [u8] { f[format!("{name}_{k}").as_str()] };
            Row { release: g("release"), accepted: g("verdict").starts_with(b"accepted"), name }
        })
        .collect()
}

#[derive(Debug)]
struct Cost {
    cycles: usize,
    memory: usize,
    rows: [usize; 7],
}

/// Core's SPX256f bound on a signature's WOTS chain steps: 17 layers of 990.
const STEP_BOUND: u32 = 16_830;
const GATE: usize = 1 << 24;

/// The committed words the prover's layout gives for `rows` and `memory` in the aggregation guest's bytecode (2^19).
fn committed_of(memory: usize, rows: [usize; 7]) -> usize {
    let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
    l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
}

/// A signature's WOTS chain steps and its digits equal to 15.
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

/// The words of a run holding one signature at Core's signature bound (`long_successor::at_bound`): every digit 0
/// (the most JUMP), and every message digit 15 (the most MUL), the larger.
fn at_bound(memory: usize, rows: [usize; 7], steps: u32, d15: u32) -> usize {
    let pad = (STEP_BOUND - steps) as usize;
    let mut r = rows;
    r[6] += pad;
    r[4] += d15 as usize;
    r[1] -= 2 * d15 as usize;
    let jump = committed_of(memory, r);
    r[1] += 2 * 1088;
    jump.max(committed_of(memory, r))
}

/// The key, signed digest and signature of segment `k`'s signature, if it verifies one.
fn signature_of(e: &[u8], plan: &Plan, k: usize) -> Option<([u8; 64], D32, Vec<u8>)> {
    let seg = &plan.segments[k];
    let i = seg.steps.iter().position(|t| matches!(t.arm, arm::ENTRY_SIGNATURE | arm::RELEASE_SIGNATURE))?;
    let mut s = seg.from.clone();
    for _ in 0..i {
        s.step(e, None, None);
    }
    let digest = if seg.steps[i].arm == arm::ENTRY_SIGNATURE { s.entry_sign_digest } else { s.sign_digest };
    Some((s.key, digest, e[s.p as usize..s.p as usize + vault_step::spx::SIG_BYTES].to_vec()))
}

/// A segment's words: at the signature bound when it verifies one.
fn words(e: &[u8], plan: &Plan, k: usize, c: &Cost) -> usize {
    match signature_of(e, plan, k) {
        None => committed_of(c.memory, c.rows),
        Some((key, digest, sig)) => {
            let (steps, d15) = steps_and_d15(&key, &digest, &sig);
            at_bound(c.memory, c.rows, steps, d15)
        }
    }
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

fn hints(e: &[u8], plan: &Plan, k: usize) -> Streams {
    let mut w = Streams::default();
    plan.hints(e, k, &mut w);
    w
}

fn run_segment(e: &[u8], plan: &Plan, k: usize, from: &D32, to: &D32) -> Result<Cost, String> {
    let (first, last) = (k == 0, k + 1 == plan.segments.len());
    run_entries(hints(e, plan, k), statement(first, last, from, to))
}

fn run_plan(e: &[u8], plan: &Plan, fact: &D32) -> Result<Vec<Cost>, String> {
    (0..plan.segments.len())
        .map(|k| {
            let (from, to) = plan.digests(k, fact);
            run_segment(e, plan, k, &from, &to).map_err(|x| format!("segment {k}: {x}"))
        })
        .collect()
}

/// The fact the program states of `e` were every check to hold: the fields its read leaves in the state.
fn image_fact(e: &[u8]) -> D32 {
    let mut s = Image::start();
    while s.step(e, None, None).is_some() {}
    assert_eq!(s.at, AT_DONE);
    vault_step::facts::release(&vault_step::facts::Release {
        addr: vault_step::econ::immutable_addr(vault_step::econ::TAG_RELEASE, e),
        parent_root: s.parent_root,
        generation: s.generation,
        position: s.position,
        genesis: s.genesis,
        device: s.device,
        operation_digest: s.operation_digest,
        storage_set_id: s.set,
        key: s.key,
        entry_evidence_addr: s.evidence_addr,
        entry_authority_position: s.authority_position,
        sign_digest: s.sign_digest,
        entry_sign_digest: s.entry_sign_digest,
    })
}

#[test]
fn the_reference_agrees_with_core_on_every_row() {
    for r in rows() {
        let got = rel::resolve(r.release);
        if r.name == "evbad" {
            // Core refuses it for the entry's evidence alone, which the authority leaf proves or refuses.
            let x = got.expect("evbad's release reads");
            let (er, parts) = vault_step::econ::release(r.release).expect("decodes");
            let auth = vault_step::authority_seg_program::resolve(
                parts.entry_evidence,
                &er.entry.genesis,
                &er.entry.device,
                &er.entry.authority_position,
            );
            assert!(auth.is_err(), "evbad: the authority reference refuses its evidence");
            assert_eq!(x.release.entry_evidence_addr, vault_step::reference::h(vault_step::econ::TAG_AUTHORITY_EVIDENCE, &[parts.entry_evidence]));
            continue;
        }
        assert_eq!(got.is_ok(), r.accepted, "{}: {:?}", r.name, got.as_ref().err());
        if let Ok(x) = got {
            assert_eq!(x.fact(), image_fact(r.release), "{}: the image's fact", r.name);
            println!(
                "{:12} {:>7} bytes  generation {:>9}  position {:>20}",
                r.name,
                r.release.len(),
                x.release.generation,
                x.release.position
            );
        }
    }
}

/// Every accepted row in the planner's segments: each segment runs, the statement chain closes on the fact.
#[test]
fn every_accepted_row_runs_in_the_planners_segments() {
    for r in rows().into_iter().filter(|r| r.accepted) {
        let x = rel::resolve(r.release).expect("resolves");
        let plan = Plan::planned(r.release);
        let costs = run_plan(r.release, &plan, &x.fact()).unwrap_or_else(|e| panic!("{}: {e}", r.name));
        let sigs = (0..plan.segments.len()).filter(|&k| plan.signs(k)).count();
        let worst = costs.iter().map(|c| c.cycles).max().unwrap_or(0);
        let mem = costs.iter().map(|c| c.memory).max().unwrap_or(0);
        let ws: Vec<usize> = costs.iter().enumerate().map(|(k, c)| words(r.release, &plan, k, c)).collect();
        let (wk, ww) = ws.iter().enumerate().max_by_key(|x| *x.1).map(|(k, w)| (k, *w)).unwrap_or((0, 0));
        println!(
            "{:12} {:>7} bytes  segments {} (with a signature {})  worst cycles {worst}  worst memory {mem}  words {ws:?}  worst {ww} (segment {wk}) margin {}",
            r.name,
            r.release.len(),
            plan.segments.len(),
            sigs,
            GATE as i64 - ww as i64
        );
        assert!(ww < GATE, "{}: segment {wk} at {ww} words", r.name);
    }
}

/// The small rows cut after every step: every boundary state's digest hands over.
#[test]
fn small_rows_cut_after_every_step() {
    for r in rows().into_iter().filter(|r| ["c0", "cmax", "pos0", "g16384"].contains(&r.name.as_str())) {
        let x = rel::resolve(r.release).expect("resolves");
        let mut s = Image::start();
        let mut cuts = Vec::new();
        loop {
            let until = s.p + 70_000;
            if s.step(r.release, Some(until), None).is_none() {
                break;
            }
            cuts.push(s.p);
        }
        cuts.pop();
        let plan = Plan::new(r.release, &cuts);
        assert_eq!(plan.segments.len(), cuts.len() + 1, "{}", r.name);
        run_plan(r.release, &plan, &x.fact()).unwrap_or_else(|e| panic!("{}: {e}", r.name));
    }
}

fn some_segment_fails(e: &[u8], plan: &Plan, fact: &D32) -> Option<(usize, String)> {
    (0..plan.segments.len()).find_map(|k| {
        let (from, to) = plan.digests(k, fact);
        run_segment(e, plan, k, &from, &to).err().map(|x| (k, x))
    })
}

/// Tampering is refused: a changed handed-over state, a segment marked last that does not end the release, a byte
/// changed in the evidence's run or in a field the fact names, a wrong hint.
#[test]
fn tampering_is_refused() {
    let r = rows().into_iter().find(|r| r.name == "c1").expect("c1");
    let x = rel::resolve(r.release).expect("resolves");
    let fact = x.fact();
    let mut s = Image::start();
    let mut cuts = Vec::new();
    loop {
        let until = s.p + 30_000;
        if s.step(r.release, Some(until), None).is_none() {
            break;
        }
        cuts.push(s.p);
    }
    cuts.pop();
    let plan = Plan::new(r.release, &cuts);
    assert!(plan.segments.len() >= 4);
    // A changed state between two segments: the next segment's start digest is not the one the previous ended in.
    let (from, to) = plan.digests(2, &fact);
    let mut bad = from;
    bad[0] ^= 1;
    assert!(run_segment(r.release, &plan, 2, &bad, &to).is_err(), "a changed handed-over digest");
    // A segment marked last that is not.
    assert!(
        run_entries(hints(r.release, &plan, 0), statement(true, true, &start_digest(), &fact)).is_err(),
        "a first segment marked last"
    );
    // A byte of the evidence's run, in a later segment: the evidence's address, the entry's digest and the body's
    // digest move, the signatures no longer verify, and the fact is another.
    let ev = vault_step::econ::release(r.release).expect("decodes").1.entry_evidence;
    let at = ev.as_ptr() as usize - r.release.as_ptr() as usize + ev.len() / 2;
    let mut e2 = r.release.to_vec();
    e2[at] ^= 1;
    let p2 = Plan::new(&e2, &cuts);
    assert!(some_segment_fails(&e2, &p2, &fact).is_some(), "a changed evidence byte under the original fact");
    assert!(some_segment_fails(&e2, &p2, &image_fact(&e2)).is_some(), "a changed evidence byte: its signatures");
    // A byte of the parent root (the fact names it): the signature no longer verifies.
    let mut e3 = r.release.to_vec();
    e3[40] ^= 1;
    let p3 = Plan::new(&e3, &cuts);
    assert!(some_segment_fails(&e3, &p3, &image_fact(&e3)).is_some(), "a changed parent root");
    // A wrong hint: the position said not written where it is.
    let mut w = hints(r.release, &plan, 0).into_entries();
    if let Some(v) = w.get_mut("rr_hp") {
        v[0] = vec![F128::new(0, 0)];
    }
    let (from, to) = plan.digests(0, &fact);
    let mut s = Streams::default();
    for (name, entries) in w {
        for entry in entries {
            s.push(&name, entry);
        }
    }
    assert!(run_entries(s, statement(true, false, &from, &to)).is_err(), "a position said not written");
}

/// Every Core-refused row fails, under the fact the program would state of it were its checks skipped; `evbad`'s
/// release reads (its evidence is the authority leaf's, which refuses it).
#[test]
fn core_refused_rows_fail() {
    for r in rows().into_iter().filter(|r| !r.accepted) {
        let plan = Plan::new(r.release, &planned_cuts(r.release, &BUDGET));
        let fact = image_fact(r.release);
        let failed = some_segment_fails(r.release, &plan, &fact);
        if r.name == "evbad" {
            assert!(failed.is_none(), "evbad's release reads: {failed:?}");
            println!("{:12} the release reads; its evidence is refused by the authority leaf", r.name);
            continue;
        }
        let (k, e) = failed.unwrap_or_else(|| panic!("{}: every segment ran", r.name));
        println!("{:12} refused in segment {k}: {}", r.name, &e[..e.len().min(100)]);
    }
}

/// The planner's heaviest segments proved: a signature segment and the heaviest plain one of each accepted row
/// (`REL_PROVE` set).
#[test]
fn heaviest_segments_prove() {
    if std::env::var("REL_PROVE").is_err() {
        return;
    }
    for r in rows().into_iter().filter(|r| r.accepted) {
        let x = rel::resolve(r.release).expect("resolves");
        let plan = Plan::planned(r.release);
        let fact = x.fact();
        let mut costs: Vec<(usize, usize, bool)> = Vec::new();
        for k in 0..plan.segments.len() {
            let (from, to) = plan.digests(k, &fact);
            let c = run_segment(r.release, &plan, k, &from, &to).expect("runs");
            costs.push((c.cycles, k, plan.signs(k)));
        }
        let pick: Vec<usize> = [true, false]
            .into_iter()
            .filter_map(|sig| costs.iter().filter(|c| c.2 == sig).max().map(|c| c.1))
            .collect();
        for k in pick {
            let (from, to) = plan.digests(k, &fact);
            let (first, last) = (k == 0, k + 1 == plan.segments.len());
            let mut w = hints(r.release, &plan, k).into_entries();
            w.insert("t_io".to_string(), vec![statement(first, last, &from, &to).to_vec()]);
            let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
            let public = [F128::new(0, 0); 2];
            let t = std::time::Instant::now();
            let (proof, stats) = prove(program(), &witness, public, 1).expect("the segment proves");
            let ms = t.elapsed().as_secs_f64() * 1e3;
            verify(program(), &public, &proof).expect("verifies");
            println!(
                "{:12} segment {k} (signature {}): cycles={} committed={} margin={} prove_ms={ms:.0}",
                r.name,
                costs[k].2,
                stats.cycles,
                stats.total_committed,
                (1usize << 24) as i64 - stats.total_committed as i64
            );
        }
    }
}
