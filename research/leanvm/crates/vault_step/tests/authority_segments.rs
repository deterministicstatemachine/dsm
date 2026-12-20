//! The authority segment program (`guests/auth_seg.py`), run by the interpreter on Core's own authority evidence
//! across the range Core accepts (`research/reserve_vectors/vectors/authority_range.bin`, which
//! `reserve_vectors/tests/authority_range_vectors.rs` writes with Core's verdict beside each row).
//!
//! - The reference (`authority_seg_program::resolve`) agrees with Core's verdict on every row; `over` (past the
//!   store's cap, which Core's resolver alone does not bound) is refused for its length.
//! - Every accepted row is read in the planner's segments, each from the digest of the state the previous one ends
//!   in, the last stating the reference's fact; and whole-step cuts after every step of the small rows.
//! - A changed evidence byte, a changed state, a changed walk and a segment marked last that does not end the
//!   evidence are refused; so is every Core-refused row under the walk a resolver that skipped the failing check
//!   would take.
//!
//! `AUTH_ROWS` (comma separated) restricts the rows run; `AUTH_PROVE` proves the planner's heaviest segments.
use std::collections::BTreeMap;
use std::sync::OnceLock;

use lean_vm_core::cpu::{execute, prove, verify};
use primitives::field::F128;
use vault_step::authority_seg_program::{
    self as auth, Image, Plan, Resolved, Streams, Walk, arm, planned_cuts, program_with, start_digest, statement,
    BUDGET,
};
use vault_step::econ::vector_fields;
use vault_step::reference::D32;

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/authority_range.bin");

const MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    as_statement(o)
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

/// A segment's words: at the signature bound when it verifies one.
fn words(e: &[u8], plan: &Plan, k: usize, c: &Cost) -> usize {
    let seg = &plan.segments[k];
    let Some(i) = seg.steps.iter().position(|t| t.arm == arm::SIGNATURE) else {
        return committed_of(c.memory, c.rows);
    };
    // The image before the signature step: its pending key and digest.
    let mut s = seg.from.clone();
    for _ in 0..i {
        s.step(e, &plan.walk, None, None);
    }
    let sig = &e[s.p as usize..s.p as usize + vault_step::spx::SIG_BYTES];
    let (steps, d15) = steps_and_d15(&s.pkey, &s.psd, sig);
    at_bound(c.memory, c.rows, steps, d15)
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

fn resolved(r: &Row) -> Resolved {
    auth::resolve(r.evidence, &r.genesis, &r.device, &r.position).expect("the reference resolves it")
}

#[test]
fn the_reference_agrees_with_core_on_every_row() {
    for r in rows() {
        let got = auth::resolve(r.evidence, &r.genesis, &r.device, &r.position);
        if r.name == "over" {
            assert!(got.is_err(), "over: past the cap");
            continue;
        }
        assert_eq!(got.is_ok(), r.accepted, "{}: {:?}", r.name, got.as_ref().err());
        if let Ok(x) = got {
            println!(
                "{:8} {:>9} bytes  delegations {:2} transitions {:2}",
                r.name,
                r.evidence.len(),
                x.walk.delegations.len(),
                x.walk.transitions.len()
            );
        }
    }
}

/// Every accepted row in the planner's segments: each segment runs, the statement chain closes on the fact.
#[test]
fn every_accepted_row_runs_in_the_planners_segments() {
    for r in rows().into_iter().filter(|r| r.accepted && r.name != "over") {
        let x = resolved(&r);
        let plan = Plan::planned(r.evidence, &x.walk);
        let costs = run_plan(r.evidence, &plan, &x.fact()).unwrap_or_else(|e| panic!("{}: {e}", r.name));
        let sigs = plan
            .segments
            .iter()
            .filter(|s| s.steps.iter().any(|t| t.arm == arm::SIGNATURE))
            .count();
        let worst = costs.iter().map(|c| c.cycles).max().unwrap_or(0);
        let mem = costs.iter().map(|c| c.memory).max().unwrap_or(0);
        let ws: Vec<usize> = costs.iter().enumerate().map(|(k, c)| words(r.evidence, &plan, k, c)).collect();
        let (wk, ww) = ws.iter().enumerate().max_by_key(|x| *x.1).map(|(k, w)| (k, *w)).unwrap_or((0, 0));
        println!(
            "{:8} {:>9} bytes  segments {:3} (with a signature {:2})  worst cycles {worst}  worst memory {mem}  worst words {ww} (segment {wk}) margin {}",
            r.name,
            r.evidence.len(),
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
    for r in rows().into_iter().filter(|r| ["single", "two_a", "rev"].contains(&r.name.as_str())) {
        let x = resolved(&r);
        let mut s = Image::start(x.walk.digest());
        let mut cuts = Vec::new();
        while let Some(_) = s.step(r.evidence, &x.walk, None, None) {
            cuts.push(s.p);
        }
        cuts.pop();
        let plan = Plan::new(r.evidence, &x.walk, &cuts);
        assert_eq!(plan.segments.len(), cuts.len() + 1, "{}", r.name);
        run_plan(r.evidence, &plan, &x.fact()).unwrap_or_else(|e| panic!("{}: {e}", r.name));
    }
}

/// Tampering is refused: a changed byte of a later segment's evidence, a changed handed-over state, a changed walk,
/// a segment marked last that does not end the evidence.
#[test]
fn tampering_is_refused() {
    let r = rows().into_iter().find(|r| r.name == "ladder5").expect("ladder5");
    let x = resolved(&r);
    let plan = Plan::planned(r.evidence, &x.walk);
    let fact = x.fact();
    assert!(plan.segments.len() >= 3);
    // A changed state between two segments: the next segment's start digest is not the one the previous ended in.
    let (from, to) = plan.digests(1, &fact);
    let mut bad = from;
    bad[0] ^= 1;
    assert!(run_segment(r.evidence, &plan, 1, &bad, &to).is_err(), "a changed handed-over digest");
    // A segment marked last that is not.
    assert!(
        run_entries(hints(r.evidence, &plan, 0), statement(true, true, &start_digest(), &fact)).is_err(),
        "a first segment marked last"
    );
    // A changed walk: the transcript of one transition.
    let mut w2 = x.walk.clone();
    w2.transitions[1].transcript[0] ^= 1;
    let p2 = Plan::new(r.evidence, &w2, &planned_cuts(r.evidence, &w2, &BUDGET));
    let mut failed = false;
    for k in 0..p2.segments.len() {
        let (from, to) = p2.digests(k, &fact);
        if run_segment(r.evidence, &p2, k, &from, &to).is_err() {
            failed = true;
        }
    }
    assert!(failed, "a changed transcript");
    // A changed byte inside a walked transition's CCB.
    let mut e2 = r.evidence.to_vec();
    let p = auth::parse(r.evidence).expect("parses");
    let t = p.entries.iter().find(|e| e.kind == auth::Kind::Transition).expect("a transition");
    e2[(t.ccb + 70) as usize] ^= 1;
    let plan2 = Plan::new(&e2, &x.walk, &planned_cuts(&e2, &x.walk, &BUDGET));
    let mut failed = false;
    for k in 0..plan2.segments.len() {
        let (from, to) = plan2.digests(k, &fact);
        if run_segment(&e2, &plan2, k, &from, &to).is_err() {
            failed = true;
        }
    }
    assert!(failed, "a changed walked byte");
}

/// A walk for evidence Core refuses, as a resolver that skipped the failing check would take it: built from the
/// accepted walk of a row with the same objects, so every check but the one Core fails holds.
fn permissive_walk(r: &Row) -> Option<Walk> {
    // The objects of the walk: the first delegation and transitions folded by predecessor, as the evidence lays
    // them out, each the first entry of its kind on its edge.
    use vault_step::econ::{TAG_DELEGATION, TAG_DELEGATION_SIGN, TAG_TRANSITION, TAG_TRANSITION_SIGN};
    use vault_step::reference::h;
    let e = r.evidence;
    let p = auth::parse(e).ok()?;
    let ccb = |x: &auth::Entry, n: u64| &e[x.ccb as usize..(x.ccb + n) as usize];
    let sig = |x: &auth::Entry| &e[x.sig as usize..(x.sig + x.sig_len) as usize];
    let grk: [u8; 64] = e[63..127].try_into().ok()?;
    let mut ds: Vec<auth::WalkedDelegation> = Vec::new();
    let mut ts: Vec<auth::WalkedTransition> = Vec::new();
    let ent: Vec<&auth::Entry> = p.entries.iter().collect();
    let d0 = ent.iter().find(|x| x.kind == auth::Kind::Delegation)?;
    let c = ccb(d0, 182);
    let key: [u8; 64] = c[46..110].try_into().ok()?;
    let sd = h(TAG_DELEGATION_SIGN, &[c]);
    ds.push(auth::WalkedDelegation {
        digest: h(TAG_DELEGATION, &[c]),
        key,
        sign_digest: sd,
        activation: 0,
        transcript: auth::transcript(&grk, &sd, sig(d0)),
    });
    let mut cursor = h(vault_step::econ::TAG_TRANSITION_SENTINEL, &[]);
    let mut version = 0;
    loop {
        let Some(t) = ent.iter().find(|x| x.kind == auth::Kind::Transition && e[(x.ccb + 36) as usize..(x.ccb + 68) as usize] == cursor) else { break };
        let c = ccb(t, 140);
        let sd = h(TAG_TRANSITION_SIGN, &[c]);
        let v = u64::from_be_bytes(c[100..108].try_into().ok()?);
        if !ts.is_empty() && v <= version {
            break;
        }
        version = v;
        let digest = h(TAG_TRANSITION, &[c]);
        ts.push(auth::WalkedTransition {
            digest,
            sign_digest: sd,
            delegation: 0,
            transcript: auth::transcript(&key, &sd, sig(t)),
            new_root: c[68..100].try_into().ok()?,
            version: v,
        });
        if digest == r.position || ts.len() == auth::WMAX {
            break;
        }
        cursor = digest;
    }
    if ts.last()?.digest != r.position {
        return None;
    }
    Some(Walk { delegations: ds, transitions: ts })
}

/// Every Core-refused row fails under the walk a resolver skipping the failing check would take.
#[test]
fn core_refused_rows_fail() {
    for r in rows().into_iter().filter(|r| !r.accepted) {
        let Some(w) = permissive_walk(&r) else {
            println!("{:8} no walk reaches the position: nothing to run", r.name);
            continue;
        };
        let plan = Plan::planned(r.evidence, &w);
        // The vectors' network; the signatures' places are not read by the fact.
        let x = Resolved {
            walk: w.clone(),
            network: vault_step::facts::NETWORK.to_vec(),
            signatures: [(0, 0); 2],
            genesis: r.genesis,
            device: r.device,
            position: r.position,
            key: r.evidence[r.evidence.len() - 98..r.evidence.len() - 34].try_into().expect("64"),
            root_key: r.evidence[63..127].try_into().expect("64"),
            addr: vault_step::reference::h(vault_step::econ::TAG_AUTHORITY_EVIDENCE, &[r.evidence]),
        };
        let fact = x.fact();
        let mut failed = None;
        for k in 0..plan.segments.len() {
            let (from, to) = plan.digests(k, &fact);
            if let Err(e) = run_segment(r.evidence, &plan, k, &from, &to) {
                failed = Some((k, e));
                break;
            }
        }
        let (k, e) = failed.unwrap_or_else(|| panic!("{}: every segment ran", r.name));
        println!("{:8} refused in segment {k}: {}", r.name, &e[..e.len().min(100)]);
    }
}

/// The planner's heaviest segments proved: a signature segment and the heaviest plain one of each accepted row
/// (`AUTH_PROVE` set).
#[test]
fn heaviest_segments_prove() {
    if std::env::var("AUTH_PROVE").is_err() {
        return;
    }
    let mut seen: BTreeMap<&'static str, ()> = BTreeMap::new();
    for r in rows().into_iter().filter(|r| r.accepted && r.name != "over") {
        let x = resolved(&r);
        let plan = Plan::planned(r.evidence, &x.walk);
        let fact = x.fact();
        let mut costs: Vec<(usize, usize, bool)> = Vec::new();
        for k in 0..plan.segments.len() {
            let (from, to) = plan.digests(k, &fact);
            let c = run_segment(r.evidence, &plan, k, &from, &to).expect("runs");
            let sig = plan.segments[k].steps.iter().any(|t| t.arm == arm::SIGNATURE);
            costs.push((c.cycles, k, sig));
        }
        let pick: Vec<usize> = [true, false]
            .into_iter()
            .filter_map(|sig| costs.iter().filter(|c| c.2 == sig).max().map(|c| c.1))
            .collect();
        for k in pick {
            let (from, to) = plan.digests(k, &fact);
            let (first, last) = (k == 0, k + 1 == plan.segments.len());
            let mut w = hints(r.evidence, &plan, k).into_entries();
            w.insert("t_io".to_string(), vec![statement(first, last, &from, &to).to_vec()]);
            let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
            let public = [F128::new(0, 0); 2];
            let t = std::time::Instant::now();
            let (proof, stats) = prove(program(), &witness, public, 1).expect("the segment proves");
            let ms = t.elapsed().as_secs_f64() * 1e3;
            verify(program(), &public, &proof).expect("verifies");
            println!(
                "{:8} segment {k:3} (signature {}): cycles={} committed={} margin={} prove_ms={ms:.0}",
                r.name,
                costs[k].2,
                stats.cycles,
                stats.total_committed,
                (1usize << 24) as i64 - stats.total_committed as i64
            );
        }
        seen.insert("x", ());
    }
}

/// Diagnostic (`AUTH_DIAG`): each segment's steps by arm, bytes, cycles, rows, memory and words.
#[test]
fn diag_segments() {
    if std::env::var("AUTH_DIAG").is_err() {
        return;
    }
    for r in rows().into_iter().filter(|r| r.accepted && r.name != "over") {
        let x = resolved(&r);
        let plan = Plan::planned(r.evidence, &x.walk);
        let fact = x.fact();
        for k in 0..plan.segments.len() {
            let (from, to) = plan.digests(k, &fact);
            let c = run_segment(r.evidence, &plan, k, &from, &to).expect("runs");
            let seg = &plan.segments[k];
            let mut by = [0usize; 8];
            for t in &seg.steps {
                by[t.arm as usize] += 1;
            }
            let sibs: u64 = seg.steps.iter().filter(|t| t.arm == arm::SIBLINGS).map(|t| t.take).sum();
            println!(
                "{:8} seg {k:3} arms {by:?} sibs {sibs} bytes {} cycles {} rows {:?} mem {} words {}",
                r.name,
                seg.to.p - seg.from.p,
                c.cycles,
                c.rows,
                c.memory,
                words(r.evidence, &plan, k, &c)
            );
        }
    }
}
