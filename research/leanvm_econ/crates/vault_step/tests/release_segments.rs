//! The release read (`guests/rel_seg.py`, `rr_read`, as the reserve step's proof calls it), run by the interpreter
//! on Core's own releases across the range Core accepts (`research/reserve_vectors/vectors/release_range.bin`,
//! which `reserve_vectors/tests/release_range_vectors.rs` writes with Core's verdict beside each row).
//!
//! - The reference (`release_seg_program::resolve`) agrees with Core's verdict on every row but `evbad`, whose
//!   release Core refuses for its entry's authority evidence alone, which the authority reference refuses.
//! - Every accepted row is read whole, stating the reference's fact, under the reserve step's trace at the
//!   signatures' bound.
//! - A changed byte, a changed fact and a wrong hint are refused; so is every Core-refused row, under the fact the
//!   read would state were its checks skipped.
//!
//! `REL_ROWS` (comma separated) restricts the rows run; `REL_PROVE` proves each accepted row's read. Until
//! 2026-12-21 this file also ran the read cut into segments handed on by a state's digest; no proof takes them.
use std::sync::OnceLock;

use lean_vm_core::cpu::{execute, prove, verify};
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::program::cells;
use vault_step::reference::D32;
use vault_step::release_seg_program::{self as rel, AT_DONE, Image, Plan, Streams, arm, program_with};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/release_range.bin");

/// The read, its fact asserted equal to the hinted `t_fact`.
const MAIN: &str = r#"
def main():
    w = HeapBuf(2)
    hint_witness(w[0:2], "t_fact")
    a0, a1 = rr_read()
    assert a0 == w[1]
    assert a1 == w[GEN]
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
/// The reserve step's trace (owner, 2026-12-21: one 2^25 proof): what the read alone must stay under.
const GATE: usize = 1 << 25;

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

/// The words of a run holding signatures at Core's signature bound (`long_successor::at_bound`), each signature's
/// `(steps, d15)`: every digit 0 (the most JUMP), and every message digit 15 (the most MUL), the larger.
fn at_bound(memory: usize, rows: [usize; 7], signatures: &[(u32, u32)]) -> usize {
    let mut r = rows;
    for &(steps, d15) in signatures {
        r[6] += (STEP_BOUND - steps) as usize;
        r[4] += d15 as usize;
        r[1] -= 2 * d15 as usize;
    }
    let jump = committed_of(memory, r);
    r[1] += 2 * 1088 * signatures.len();
    jump.max(committed_of(memory, r))
}

/// The key, signed digest and signature of each signature the read verifies, in its order.
fn signatures_of(e: &[u8], plan: &Plan) -> Vec<([u8; 64], D32, Vec<u8>)> {
    let mut s = plan.from.clone();
    let mut out = Vec::new();
    for step in &plan.steps {
        if matches!(step.arm, arm::ENTRY_SIGNATURE | arm::RELEASE_SIGNATURE) {
            let digest = if step.arm == arm::ENTRY_SIGNATURE { s.entry_sign_digest } else { s.sign_digest };
            out.push((s.key, digest, e[s.p as usize..s.p as usize + vault_step::spx::SIG_BYTES].to_vec()));
        }
        s.step(e, None);
    }
    out
}

/// The read's words, at the bound of the signatures it verifies.
fn words(e: &[u8], plan: &Plan, c: &Cost) -> usize {
    let sigs: Vec<(u32, u32)> =
        signatures_of(e, plan).iter().map(|(key, digest, sig)| steps_and_d15(key, digest, sig)).collect();
    at_bound(c.memory, c.rows, &sigs)
}

fn run_entries(w: Streams, fact: &D32) -> Result<Cost, String> {
    let mut w = w.into_entries();
    w.insert("t_fact".to_string(), vec![cells(fact).to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = execute(program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok(Cost { cycles: run.cycles, memory: run.mem.len(), rows: run.rows() })
}

fn hints(e: &[u8], plan: &Plan) -> Streams {
    let mut w = Streams::default();
    plan.hints(e, &mut w);
    w
}

/// The read of `e`, asserting `fact`.
fn run_read(e: &[u8], fact: &D32) -> Result<Cost, String> {
    run_entries(hints(e, &Plan::new(e)), fact)
}

/// The fact the read states of `e` were every check to hold: the fields its read leaves in the state.
fn image_fact(e: &[u8]) -> D32 {
    let mut s = Image::start();
    while s.step(e, None).is_some() {}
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
            // Core refuses it for the entry's evidence alone, which the authority reference refuses.
            let x = got.expect("evbad's release reads");
            let (er, parts) = vault_step::econ::release(r.release).expect("decodes");
            let auth = vault_step::authority::resolve(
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

/// Every accepted row read whole: the read states the reference's fact, under the reserve step's trace at the
/// signatures' bound.
#[test]
fn every_accepted_row_is_read_whole() {
    for r in rows().into_iter().filter(|r| r.accepted) {
        let x = rel::resolve(r.release).expect("resolves");
        let plan = Plan::new(r.release);
        let cost = run_entries(hints(r.release, &plan), &x.fact()).unwrap_or_else(|e| panic!("{}: {e}", r.name));
        let w = words(r.release, &plan, &cost);
        println!(
            "{:12} {:>7} bytes  {} steps  cycles {}  memory {}  words at the bound {w}  margin {}",
            r.name,
            r.release.len(),
            plan.steps.len(),
            cost.cycles,
            cost.memory,
            GATE as i64 - w as i64
        );
        assert!(w < GATE, "{}: {w} words", r.name);
    }
}

/// Tampering is refused: a byte changed in the evidence's run or in a field the fact names, a changed fact, a wrong
/// hint.
#[test]
fn tampering_is_refused() {
    let r = rows().into_iter().find(|r| r.name == "c1").expect("c1");
    let x = rel::resolve(r.release).expect("resolves");
    let fact = x.fact();
    run_read(r.release, &fact).expect("the honest read");
    // A changed fact.
    let mut lie = fact;
    lie[3] ^= 1;
    assert!(run_read(r.release, &lie).is_err(), "a changed fact");
    // A byte of the evidence's run: the evidence's address, the entry's digest and the body's digest move, the
    // signatures no longer verify, and the fact is another.
    let ev = vault_step::econ::release(r.release).expect("decodes").1.entry_evidence;
    let at = ev.as_ptr() as usize - r.release.as_ptr() as usize + ev.len() / 2;
    let mut e2 = r.release.to_vec();
    e2[at] ^= 1;
    assert!(run_read(&e2, &fact).is_err(), "a changed evidence byte under the original fact");
    assert!(run_read(&e2, &image_fact(&e2)).is_err(), "a changed evidence byte: its signatures");
    // A byte of the parent root (the fact names it): the signature no longer verifies.
    let mut e3 = r.release.to_vec();
    e3[40] ^= 1;
    assert!(run_read(&e3, &image_fact(&e3)).is_err(), "a changed parent root");
    // A wrong hint: the position said not written where it is.
    let mut w = hints(r.release, &Plan::new(r.release)).into_entries();
    if let Some(v) = w.get_mut("rr_hp") {
        v[0] = vec![F128::new(0, 0)];
    }
    let mut s = Streams::default();
    for (name, entries) in w {
        for entry in entries {
            s.push(&name, entry);
        }
    }
    assert!(run_entries(s, &fact).is_err(), "a position said not written");
}

/// Every Core-refused row fails, under the fact the read would state of it were its checks skipped; `evbad`'s
/// release reads (its evidence is the authority reference's to refuse, and Core's).
#[test]
fn core_refused_rows_fail() {
    for r in rows().into_iter().filter(|r| !r.accepted) {
        let got = run_read(r.release, &image_fact(r.release));
        if r.name == "evbad" {
            got.unwrap_or_else(|e| panic!("evbad's release reads: {e}"));
            println!("{:12} the release reads; its evidence is refused by Core's authority check", r.name);
            continue;
        }
        let e = got.expect_err("a Core-refused release read");
        println!("{:12} refused: {}", r.name, &e[..e.len().min(100)]);
    }
}

/// Each accepted row's read proved (`REL_PROVE` set).
#[test]
fn each_accepted_rows_read_proves() {
    if std::env::var("REL_PROVE").is_err() {
        return;
    }
    for r in rows().into_iter().filter(|r| r.accepted) {
        let x = rel::resolve(r.release).expect("resolves");
        let mut w = hints(r.release, &Plan::new(r.release)).into_entries();
        w.insert("t_fact".to_string(), vec![cells(&x.fact()).to_vec()]);
        let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
        let public = [F128::new(0, 0); 2];
        let t = std::time::Instant::now();
        let (proof, stats) = prove(program(), &witness, public, 1).expect("the read proves");
        let ms = t.elapsed().as_secs_f64() * 1e3;
        verify(program(), &public, &proof).expect("verifies");
        println!(
            "{:12} cycles={} committed={} margin={} prove_ms={ms:.0}",
            r.name,
            stats.cycles,
            stats.total_committed,
            GATE as i64 - stats.total_committed as i64
        );
    }
}
