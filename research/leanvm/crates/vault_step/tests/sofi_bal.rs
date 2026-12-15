//! SoFi piece 7: trader balances (`guests/sofi_bal.py`, mark 29), run by the interpreter on Core's own operations
//! (`research/reserve_vectors/vectors/sofi_balance.bin`, which `reserve_vectors/tests/sofi_resolution_vectors.rs`
//! writes with Core's `trader_balance_changes` verdicts).
//!
//! - The reference (`sofi_bal_program::rule`) gives Core's verdict on every row: its changes (token, before, after),
//!   its Invalid, or no proof where the verdict is piece 3's or piece 4's.
//! - Every provable row runs and states the reference's F_bal; its items' digest is the exercise reader's
//!   `balances` where the row is an exercise.
//! - Every row with no proof has no run, even with hints a prover would give.
//! - A forged hint is refused by a constraint: a movement index, a stated pre's absence, a pre-balance's commit, an
//!   after's zero, a post's equality, a pre-balance's amount, each said otherwise.
use std::sync::OnceLock;

use lean_vm_core::cpu::{Fault, execute};
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::sofi_bal_program::{self as bl, Forge, Input, Outcome, Resolved, Streams};
use vault_step::sofi_exercise_program as ex;
use vault_step::sofi_object_program as obj;
use vault_step::sofi_terms_program as terms;

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_balance.bin");

const MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 29
    fi, la, i0, i1, o0, o1 = bl_segment()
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

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| bl::program_with(MAIN))
}

struct Row {
    name: String,
    input: Input,
    exercise: Option<&'static [u8]>,
    verdict: String,
    changes: Option<Vec<(D32, u64, u64)>>,
}

fn rows() -> Vec<Row> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names: Vec<String> = std::str::from_utf8(f["rows"]).expect("names").split(',').map(str::to_string).collect();
    names
        .into_iter()
        .map(|n| {
            let g = |k: &str| f.get(format!("{n}_{k}").as_str()).copied();
            let d = |k: &str| -> D32 { g(k).expect("32").try_into().expect("32") };
            let pe = g("preimage").expect("P(E)");
            let items = ex::balance_items_of(pe).expect("the reader's items");
            let market = g("market").map(|m| obj::resolve(&obj::read_bytes(0x0007, m)).expect("a market fact"));
            let escrow = g("terms").map(|t| terms::resolve(&terms::read_bytes(t), g("outcome").expect("an outcome")).expect("a terms fact"));
            let pre: Vec<obj::Resolved> =
                (0..8).filter_map(|i| g(&format!("pre{i}"))).map(|b| obj::resolve(&obj::read_bytes(0x0061, b)).expect("a pre-balance fact")).collect();
            let input = Input::from_items(d("genesis"), d("device"), &items, market, escrow, pre).expect("the items");
            let changes = g("changes").map(|c| {
                c.chunks(48)
                    .map(|x| (x[..32].try_into().expect("32"), u64::from_be_bytes(x[32..40].try_into().expect("8")), u64::from_be_bytes(x[40..].try_into().expect("8"))))
                    .collect()
            });
            Row { input, exercise: g("exercise"), verdict: String::from_utf8_lossy(g("verdict").expect("a verdict")).to_string(), changes, name: n }
        })
        .collect()
}

/// Core's verdict as the rule names it.
fn agrees(row: &Row, got: &Result<(Outcome, Vec<D32>), &'static str>) -> bool {
    let named = |v: &str, c: u8| row.verdict.starts_with(&format!("Err(Invalid({v}")) && *got == Ok((Outcome::Invalid(c), got.as_ref().map(|g| g.1.clone()).unwrap_or_default()));
    match got {
        Ok((Outcome::Changes(c), _)) => {
            let mine: Vec<(D32, u64, u64)> = c.iter().map(|c| (c.token, c.before, c.after)).collect();
            row.verdict.starts_with("Ok(") && row.changes.as_ref() == Some(&mine)
        }
        Ok((Outcome::Invalid(bl::code::WRITE_SET), _)) => named("WriteSetNotExact", bl::code::WRITE_SET),
        Ok((Outcome::Invalid(bl::code::LEAF_PRE), _)) => named("LeafPreValueMismatch", bl::code::LEAF_PRE),
        Ok((Outcome::Invalid(bl::code::LEAF_POST), _)) => named("LeafPostValueMismatch", bl::code::LEAF_POST),
        Ok((Outcome::Invalid(bl::code::CHECKED), _)) => named("CheckedArithmetic", bl::code::CHECKED),
        Ok((Outcome::Invalid(_), _)) => false,
        Err(_) => row.verdict.starts_with("Err(Incomplete(TraderPreBalance") || row.verdict.starts_with("Err(Invalid(TraderPreBalance"),
    }
}

#[derive(Debug)]
enum NoRun {
    Constraint(String),
    Other(String),
}

fn run(w: Streams, io: [F128; 8]) -> Result<(usize, usize), NoRun> {
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let r = execute(program(), &witness, [F128::new(0, 0); 2]).map_err(|e| match e.fault {
        Fault::Witness(_) => NoRun::Other(format!("{e}")),
        _ => NoRun::Constraint(format!("{e}")),
    })?;
    if !r.unconstrained_reads.is_empty() {
        return Err(NoRun::Other(format!("{} cells read before anything wrote them", r.unconstrained_reads.len())));
    }
    Ok((r.cycles, r.mem_used))
}

#[test]
fn sofi_bal_reference_gives_cores_verdict_on_every_row() {
    let all = rows();
    assert_eq!(all.len(), 13);
    for row in &all {
        let got = bl::rule(&row.input);
        eprintln!("BL {:16} rule: {:?}  Core: {}", row.name, got.as_ref().map(|g| &g.0), row.verdict.chars().take(60).collect::<String>());
        assert!(agrees(row, &got), "{}: the rule's verdict is Core's", row.name);
    }
}

#[test]
fn sofi_bal_runs_every_provable_row_and_no_other() {
    let mut refused = vec![];
    for row in rows() {
        let Ok(fact) = Resolved::new(&row.input) else {
            // No proof with P's trader, even with the hints a prover would give: another trader's pre-balance is
            // refused by a constraint; a pre-balance the evidence does not hold has no fact to hint (a made-up one
            // names a digest no proven F_obj has, which the fact's reader refuses: inventory, piece 7).
            let w = bl::walk_any(&row.input, Forge::None, false);
            let r = run(w, bl::statement(&[0; 32]));
            match row.name.as_str() {
                "bl_missing" => assert!(matches!(&r, Err(NoRun::Other(m)) if m.contains("`bl_p`")), "{}: no run ({r:?})", row.name),
                _ => assert!(matches!(r, Err(NoRun::Constraint(_))), "{}: no run ({r:?})", row.name),
            }
            refused.push(row.name.clone());
            continue;
        };
        if let Some(x) = row.exercise {
            let e = ex::resolve(x).expect("the exercise's facts");
            assert_eq!(e.balances, fact.items, "{}: the items' digest is the exercise's", row.name);
        }
        let (w, _) = bl::walk(&row.input, Forge::None).expect("hints");
        let (cycles, mem) = run(w, bl::statement(&fact.fact())).unwrap_or_else(|e| panic!("{}: {e:?}", row.name));
        eprintln!("BL {:16} cycles {cycles} memory {mem} {:?}", row.name, fact.outcome);
        // The same hints state no other fact.
        let (w, _) = bl::walk(&row.input, Forge::None).expect("hints");
        assert!(run(w, bl::statement(&[7; 32])).is_err(), "{}: another fact", row.name);
    }
    assert_eq!(refused, ["bl_missing", "bl_other_trader"]);
}

#[test]
fn sofi_bal_forged_hints_are_refused() {
    let all = rows();
    let row = |n: &str| all.iter().find(|r| r.name == n).expect("the row");
    let forges = [
        ("bl_swap", Forge::Index(0)),
        ("bl_swap", Forge::Index(1)),
        ("bl_swap", Forge::Absent(0)),
        ("bl_out_present", Forge::Absent(1)),
        ("bl_out_present", Forge::Same(0)),
        ("bl_drain", Forge::Zero(1)),
        ("bl_swap", Forge::Zero(0)),
        ("bl_swap", Forge::Post(0)),
        ("bl_out_present", Forge::Amount(0)),
        ("bl_close_present", Forge::Amount(0)),
        ("bl_release", Forge::Index(0)),
        ("bl_close", Forge::Index(1)),
    ];
    for (n, f) in forges {
        let r = row(n);
        let fact = Resolved::new(&r.input).expect("a fact");
        let (w, _) = bl::walk(&r.input, f).expect("hints");
        let got = run(w, bl::statement(&fact.fact()));
        eprintln!("BL forged {n} {f:?}: {got:?}");
        assert!(matches!(got, Err(NoRun::Constraint(_))), "{n} {f:?}: refused by a constraint");
    }
}
