//! A buffer at a constant g-power (`TAB = GEN ** 2`, main's first frame cells) indexed by a runtime value is
//! addressed from the index itself: one `DEREF` with the shift in its immediate, no pointer `MUL`.

use crate::common::{f128_literal, mix};
use primitives::field::{F64, F128};

fn g(k: u64) -> F128 {
    F128::from(F64::G.pow(k as u128))
}

fn source(lookups: &str, head: &str, call: &str, want: F128) -> String {
    format!(
        "TAB = GEN ** 2\n\n{head}\n    h = HeapBuf(1)\n    h[1] = v\n{lookups}    return a + b + c\n\n\
         def main():\n    t = StackBuf(8)\n    assert addr(t) == TAB\n    for i in unroll(0, 8):\n        t[i] = GEN ** (10 + i)\n    \
         public = 1\n    r = {call}\n    assert r == {}\n    return\n",
        f128_literal(want)
    )
}

#[test]
fn a_constant_base_folds_into_the_deref() {
    // w = g, v = g^2: T[w] = g^11, T[w g^4] = g^15, T[v] (an index read from the heap) = g^12.
    let want = g(11) + g(15) + g(12);
    let pi = [g(1), g(2)];
    let at_tab = source(
        "    a = TAB[w]\n    b = TAB[w * GEN ** 4]\n    c = TAB[h[1]]\n",
        "def look(w, v):",
        "look(public[1], public[GEN])",
        want,
    );
    let at_ptr = source(
        "    a = tp[w]\n    b = tp[w * GEN ** 4]\n    c = tp[h[1]]\n",
        "def look(tp, w, v):",
        "look(addr(t), public[1], public[GEN])",
        want,
    );
    let mul = verifier::layout::OP_MUL;
    let (folded, pointer) = (mix(&at_tab, pi)[mul], mix(&at_ptr, pi)[mul]);
    // The pointer form multiplies tp by w once (shared by both of its lookups) and by h[1] once.
    assert_eq!(folded + 2, pointer, "MULs at TAB {folded}, through a pointer {pointer}");
}
