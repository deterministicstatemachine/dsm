//! `Ast::without_unreachable`: a function `main` never calls, and one only such a function calls, are not lowered;
//! one called from a branch decided while compiling, a `match` arm or a loop body is kept; the program runs as before.

use crate::common::{compile, mix};
use primitives::field::{F64, F128};
use zkdsl_compiler::parse;

const SOURCE: &str = "def twice(x):\n    return x * GEN\n\n\
def by_loop(x):\n    for i in mul_range(1, GEN ** 3):\n        assert arm(i, x) == x * i\n    return x * GEN ** 3\n\n\
def arm(i, y):\n    return y * i\n\n\
def in_dead_branch(x):\n    return x * x\n\n\
def unused(x):\n    return only_from_unused(x) + 1\n\n\
def only_from_unused(x):\n    return x * x * x\n\n\
def main():\n    public = 1\n    a = twice(public[1])\n    if const(1 == 2):\n        b = in_dead_branch(a)\n    \
b = by_loop(a)\n    assert b == public[GEN]\n    return\n";

#[test]
fn functions_main_never_calls_are_not_lowered() {
    let ast = parse(SOURCE).expect("parse");
    let kept = ast.without_unreachable();
    let names = |a: &zkdsl_compiler::Ast| {
        let p = compile(a);
        let mut n: Vec<String> = p.fn_ranges.iter().map(|(name, _, _)| name.clone()).collect();
        n.sort();
        n
    };
    let (all, some) = (names(&ast), names(&kept));
    assert!(all.iter().any(|n| n == "unused") && all.iter().any(|n| n == "only_from_unused"));
    assert!(!some.iter().any(|n| n == "unused" || n == "only_from_unused"), "kept: {some:?}");
    for n in ["main", "twice", "in_dead_branch", "arm"] {
        assert!(some.iter().any(|k| k == n), "{n} dropped: {some:?}");
    }
    assert!(some.iter().any(|k| k.contains("by_loop")), "the loop dropped: {some:?}");
    // a = x g; the loop checks arm at g^0, g^1, g^2 and b = a g^3 = x g^4.
    let x = F128::from(F64::G.pow(5));
    let b = F128::from(F64::G.pow(9));
    assert_eq!(mix(SOURCE, [x, b]), {
        let p = compile(&kept);
        lean_vm_core::cpu::execute(&p, &[], [x, b]).expect("runs").rows()
    });
    assert!(compile(&kept).prog.len() <= compile(&ast).prog.len());
}
