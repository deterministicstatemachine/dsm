//! Research build: SoFi route validation (piece 8, `vault_step::sofi_rv_program`).
//!
//! The rows are `reserve_vectors/vectors/sofi_rv.bin`'s, each built with Core (its `Swap` and `Route` builders) and
//! given Core's `route_validation`, `validate`, conformance item 6 and `fulfillment_conformance`. Each row's facts are
//! the other pieces' references over the row's bytes: piece 4's outcome over `{row}_in` and `{row}_ev`, mark 21's read
//! of the fetched setups and the lineage's claims, and the closure's membership. The rule over them is Core's verdict on
//! every row that has one, except the rows named, and gives none where Core has none.
use primitives::field::F128;
use std::sync::OnceLock;
use vault_step::econ::vector_fields;
use vault_step::sofi_rv_program::{self as rv, rule, walk};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_rv.bin");

/// Rows where Core has a verdict and route validation's facts give none: `rv_late`'s setup is not before P, so mark
/// 21 reads no claim for it and states no validation bit Core's verdict (Valid) could be read from; conformance item 7
/// is Invalid there (mark 21's conformance bit), and the ladder ends the position at rung 2 before it reads route
/// validation.
const NO_VERDICT_HERE: [&str; 1] = ["rv_late"];

fn rows() -> Vec<(String, rv::Row)> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names");
    names.split(',').map(|n| (n.to_string(), rv::row(&f, n).unwrap_or_else(|e| panic!("{n}: {e}")))).collect()
}

fn core_verdict(v: &str) -> Option<bool> {
    match v {
        "valid" => Some(true),
        "invalid" => Some(false),
        _ => {
            assert!(v.starts_with("incomplete: "), "Core's verdict {v}");
            None
        }
    }
}

#[test]
fn the_rule_gives_cores_route_validation_on_every_row() {
    let rows = rows();
    let names: Vec<&str> = rows.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "rv_swap", "rv_swap_closure", "rv_sofi", "rv_other_vault", "rv_other_key", "rv_other_trader", "rv_other_claim",
            "rv_sofi_other_claim", "rv_late", "rv_parent_ref", "rv_class", "rv_class_no_setup", "rv_no_pb_other_claim",
            "rv_no_setup", "rv_setup_sig", "rv_no_lineage", "rv_no_pb", "rv_attempt1", "rv_route", "rv_route_closure",
            "rv_route_shared_setup", "rv_route_attempt1",
        ]
    );
    let (mut none_here, mut by) = (vec![], std::collections::BTreeMap::<String, usize>::new());
    for (name, r) in &rows {
        let core = core_verdict(&r.verdict);
        let got = rule(&r.input);
        eprintln!(
            "RV {name:22} core={:28} rule={got:?} val={:?} setups={:?} member={:?} item6={} core_item6={} reason={}",
            r.verdict,
            r.val,
            r.input.setups,
            r.input.member,
            rv::item6(&r.input),
            r.item6,
            r.reason
        );
        match (core, got) {
            (Some(c), Some(g)) => assert_eq!(c, g, "{name}: the rule is Core's"),
            (None, Some(_)) => panic!("{name}: a verdict where Core has none"),
            (Some(_), None) => none_here.push(name.as_str()),
            (None, None) => {}
        }
        // Item 6 is stated only where Core's item 6 holds.
        if rv::item6(&r.input) {
            assert_eq!(r.item6, "valid", "{name}: item 6 stated where Core's does not hold");
        }
        // A setup Core refuses (not fetched, not verifying, no claim accepted at its position) gives no setups' fact.
        if r.item6 == "missing" {
            assert!(r.input.setups.is_none(), "{name}: a setups' fact without every setup");
        }
        *by.entry(r.verdict.split(':').next().unwrap().to_string()).or_default() += 1;
    }
    assert_eq!(none_here, NO_VERDICT_HERE, "the rows Core decides that route validation's facts do not");
    eprintln!("RV rows {} by Core's verdict {by:?}", rows.len());
}

// ── the program (`guests/sofi_rv.py`, mark 40) ──────────────────────────────────────────────────────────────────

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 40
    fi, la, i0, i1, o0, o1 = rv_segment()
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn seg_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| rv::program_with(SEG_MAIN))
}

fn run(w: rv::Streams, io: [F128; 8]) -> Result<usize, String> {
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = lean_vm_core::cpu::execute(seg_program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok(run.cycles)
}

/// Each row with a verdict, and each with only the facts its verdict needs: an Invalid with one source of it.
fn cases(r: &rv::Row) -> Vec<(String, rv::RvIn)> {
    let x = r.input;
    let mut out = vec![("all".to_string(), x)];
    if rule(&x) == Some(false) {
        if x.val.is_some_and(|(v, _)| !v) {
            out.push(("F_val alone".into(), rv::RvIn { val: x.val, ..Default::default() }));
        }
        if x.setups.is_some_and(|s| s.validation_invalid) {
            out.push(("setups alone".into(), rv::RvIn { setups: x.setups, ..Default::default() }));
        }
        if x.member == Some(false) {
            out.push(("member alone".into(), rv::RvIn { member: x.member, ..Default::default() }));
        }
    }
    out
}

#[test]
fn the_program_states_cores_route_validation_and_refuses_a_forged_hint() {
    let (mut proved, mut refused, mut forged, mut worst) = (0, 0, 0, 0);
    for (name, r) in rows() {
        let core = core_verdict(&r.verdict);
        for (what, x) in cases(&r) {
            let tag = format!("{name}/{what}");
            let (w, res) = walk(&x, &r.fid, None);
            let io = rv::statement(&res.fact());
            match rule(&x) {
                Some(v) => {
                    assert_eq!(Some(v), core, "{tag}: the statement is Core's verdict");
                    assert_eq!(res.valid, v);
                    let cycles = run(w, io).unwrap_or_else(|e| panic!("{tag}: {e}"));
                    worst = worst.max(cycles);
                    proved += 1;
                    eprintln!("RV {tag:34} valid={} item6={} cycles={cycles}", res.valid, res.item6);
                    for f in rv::forges(&x) {
                        let (wf, rf) = walk(&x, &r.fid, Some(f));
                        assert!(run(wf, rv::statement(&rf.fact())).is_err(), "{tag}: {f:?} is refused");
                        forged += 1;
                    }
                }
                None => {
                    // No verdict: the program refuses whichever verdict the statement names.
                    for valid in [true, false] {
                        let (w, _) = walk(&x, &r.fid, None);
                        let claimed = rv::Resolved { valid, ..res.clone() };
                        assert!(run(w, rv::statement(&claimed.fact())).is_err(), "{tag}: no proof without a verdict");
                    }
                    refused += 1;
                    eprintln!("RV {tag:34} no verdict: refused (Core: {})", r.verdict);
                }
            }
        }
    }
    eprintln!("RV proved {proved}, refused without a verdict {refused}, forged hints refused {forged}, worst cycles {worst}");
    assert_eq!(refused, 5, "rv_late and the four incomplete rows");
}
