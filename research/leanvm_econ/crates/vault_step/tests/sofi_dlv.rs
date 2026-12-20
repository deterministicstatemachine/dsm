//! SoFi validation piece 6: each DLV core's fold, read inside the exercise (`guests/sofi_exercise.py`, `ex_dleaf` and
//! `ex_dfold`), run by the interpreter on Core's own operations (`research/reserve_vectors/vectors/sofi_dlv_fold.bin`,
//! which `reserve_vectors/tests/sofi_resolution_vectors.rs` writes with Core's verdicts).
//!
//! - The reference (`sofi_exercise_program::dlv_core`, through `resolve`) and the reader's rule
//!   (`DlvFold::verdict`) give, on every row, Core's verdict: the first core whose fold Core refuses, with Core's
//!   refusal (`leg_steps`, whose `vault_post_states` folds the cores in order), or, when every core folds, each core's
//!   root after its entries (Core's record root, or the root of Core's tree after the writes).
//! - Every row is read in the planner's segments and the last states the reference's fact, its DLV folds' digest
//!   among it.
//! - A forged hint is refused by a constraint: a core that folds said not to, one that does not said to, a
//!   relationship entry's identity, base or absence said otherwise.
use std::sync::OnceLock;

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::sofi_exercise_program::{self as ex, DlvVerdict, Image, Plan, Streams, arm, program_with, statement};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_dlv_fold.bin");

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
    P.get_or_init(|| program_with(MAIN))
}

struct Row {
    name: String,
    exercise: &'static [u8],
    held: Vec<bool>,
    posts: Vec<D32>,
    fold: String,
}

fn rows() -> Vec<Row> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names").split(',').map(str::to_string);
    names
        .map(|name| {
            let g = |k: &str| f[format!("{name}_{k}").as_str()];
            let held: Vec<bool> = g("held").iter().map(|&b| b == 1).collect();
            let posts = (0..held.len()).filter_map(|i| f.get(format!("{name}_post{i}").as_str()).map(|p| <D32>::try_from(*p).expect("32"))).collect();
            Row { exercise: g("exercise"), held, posts, fold: String::from_utf8_lossy(g("fold")).to_string(), name }
        })
        .collect()
}

/// Core's refusal named the way the reader's rule names it.
fn core_verdict(fold: &str) -> Option<DlvVerdict> {
    for (needle, v) in [
        ("CoreDoesNotFold", DlvVerdict::CoreDoesNotFold),
        ("RelationshipIdentityMismatch", DlvVerdict::RelationshipIdentityMismatch),
        ("RelationshipBaseMismatch", DlvVerdict::RelationshipBaseMismatch),
        ("Incomplete(VaultLeaf", DlvVerdict::VaultLeafMissing),
    ] {
        if fold.contains(needle) {
            return Some(v);
        }
    }
    assert_eq!(fold, "Ok", "a refusal the rule does not name");
    None
}

type Tamper<'a> = &'a dyn Fn(&mut std::collections::BTreeMap<String, Vec<Vec<F128>>>) -> bool;

/// Every segment of `plan` run, `tamper` applied to each segment's hints (it says whether it changed any); the
/// segments' cycles and memory.
fn run_plan(e: &[u8], r: &ex::Resolved, plan: &Plan, tamper: Tamper<'_>) -> Result<Vec<(usize, usize)>, String> {
    let fact = r.fact();
    let mut out = vec![];
    let mut changed = false;
    for k in 0..plan.segments.len() {
        let (from, to) = plan.digests(k, &fact);
        let mut w = Streams::default();
        plan.hints(e, Some(r), k, &mut w);
        let mut w = w.into_entries();
        changed |= tamper(&mut w);
        w.insert("t_io".to_string(), vec![statement(k == 0, k + 1 == plan.segments.len(), &from, &to).to_vec()]);
        let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
        let run = execute(program(), &witness, [F128::new(0, 0); 2]).map_err(|x| format!("segment {k}: {x:?}"))?;
        if !run.unconstrained_reads.is_empty() {
            return Err(format!("segment {k}: {} cells read before anything wrote them", run.unconstrained_reads.len()));
        }
        out.push((run.cycles, run.mem.len()));
    }
    assert!(changed, "the tamper changed no hint");
    Ok(out)
}

fn image_fact(e: &[u8], r: &ex::Resolved) -> Option<D32> {
    let (z, al) = ex::challenge(e);
    let mut s = Image::start_with(z, al);
    while s.at != arm::DONE {
        s.step(e, Some(r), None, None)?;
    }
    s.resolved().map(|i| i.fact())
}

#[test]
fn the_reader_gives_cores_verdict_on_every_row_and_every_row_is_proven() {
    let rows = rows();
    assert!(rows.len() >= 9);
    for r in &rows {
        let x = ex::resolve(r.exercise).unwrap_or_else(|why| panic!("{}: the reader refuses it ({why})", r.name));
        assert_eq!(x.folds.len(), r.held.len(), "{}: one fold a core", r.name);
        let verdicts: Vec<DlvVerdict> = x.folds.iter().zip(&r.held).map(|(f, &held)| f.verdict(held)).collect();
        let first_refusal = verdicts.iter().find(|v| !matches!(v, DlvVerdict::Folds(_))).cloned();
        assert_eq!(first_refusal, core_verdict(&r.fold), "{}: the reader's rule and Core ({})", r.name, r.fold);
        if first_refusal.is_none() {
            let roots: Vec<D32> = verdicts.iter().map(|v| if let DlvVerdict::Folds(root) = v { *root } else { [0; 32] }).collect();
            assert_eq!(roots, r.posts, "{}: each core's root after is Core's", r.name);
        }
        assert_eq!(image_fact(r.exercise, &x), Some(x.fact()), "{}: the image states the fact", r.name);
        let plan = Plan::planned(r.exercise, &x);
        let t = std::time::Instant::now();
        let costs = run_plan(r.exercise, &x, &plan, &|_| true).unwrap_or_else(|e| panic!("{}: {e}", r.name));
        eprintln!(
            "DF {:16} cores={} verdicts={:?} segments={} cycles_max={} memory_max={} run_ms={}",
            r.name,
            r.held.len(),
            verdicts.iter().map(|v| format!("{v:?}").chars().take(24).collect::<String>()).collect::<Vec<_>>(),
            plan.segments.len(),
            costs.iter().map(|c| c.0).max().unwrap_or(0),
            costs.iter().map(|c| c.1).max().unwrap_or(0),
            t.elapsed().as_millis()
        );
    }
}

/// Flip the first hint named `name` that is a bit (0 and 1 swapped). A fold's verdict (`ex_dok`) flipped is the
/// first entry's that does not fold said to (with an update path supplied), or else the first that folds said not to
/// (with the differing cells' choices supplied), so every hint the forged reading pops is there.
fn flip(name: &'static str) -> impl Fn(&mut std::collections::BTreeMap<String, Vec<Vec<F128>>>) -> bool {
    let (zero, one) = (F128::new(0, 0), F128::new(1, 0));
    move |w| {
        if name == "ex_dok" {
            let Some(list) = w.get_mut(name) else { return false };
            if let Some(v) = list.iter_mut().find(|v| v[0] == zero) {
                v[0] = one;
                w.entry("ex_dup".to_string()).or_default().push(vec![zero; 512]);
            } else {
                list[0][0] = zero;
                let sl = w.entry("ex_dsl".to_string()).or_default();
                sl.insert(0, vec![one]);
                sl.insert(0, vec![zero]);
            }
            return true;
        }
        let Some(list) = w.get_mut(name) else { return false };
        let Some(v) = list.first_mut() else { return false };
        v[0] = if v[0] == zero { one } else { zero };
        true
    }
}

#[test]
fn forged_fold_hints_are_refused_by_constraints() {
    let rows = rows();
    let get = |n: &str| rows.iter().find(|r| r.name == n).unwrap_or_else(|| panic!("{n}"));
    for (row, hint) in [
        ("d_swap", "ex_dok"),
        ("d_not_fold", "ex_dok"),
        ("d_not_fold_rel", "ex_dok"),
        ("d_swap", "ex_dza"),
        ("d_rel_present", "ex_dza"),
        ("d_swap", "ex_dim"),
        ("d_identity", "ex_dim"),
        ("d_swap", "ex_dbm"),
        ("d_base", "ex_dbm"),
    ] {
        let r = get(row);
        let x = ex::resolve(r.exercise).expect("accepted");
        let plan = Plan::planned(r.exercise, &x);
        let tamper = flip(hint);
        let got = run_plan(r.exercise, &x, &plan, &tamper);
        assert!(got.is_err(), "{row}: {hint} flipped is proven");
        eprintln!("DF {row:16} {hint} flipped: {}", got.unwrap_err().chars().take(140).collect::<String>());
    }
    // A forged update path: the root after another.
    let r = get("d_swap");
    let x = ex::resolve(r.exercise).expect("accepted");
    let plan = Plan::planned(r.exercise, &x);
    let tamper = |w: &mut std::collections::BTreeMap<String, Vec<Vec<F128>>>| {
        let Some(v) = w.get_mut("ex_dup").and_then(|l| l.first_mut()) else { return false };
        v[0] += F128::new(1, 0);
        true
    };
    assert!(run_plan(r.exercise, &x, &plan, &tamper).is_err(), "a forged update path is proven");
}
