"""`rs_eq_run`'s rules: its `count = q^8·r` split from hinted bits (`CoreMode.splitsC`: `q`, `r`, the selector `rv`,
`n`, `S`, `A`)."""

from fnrules import lean_def, guest_const


def _tup(x):
    return tuple(_tup(e) for e in x) if isinstance(x, (list, tuple)) else x


# as its Lean data says (`CoreMode.spRs`)
SPLITS = {'rs_eq_run': _tup(lean_def('rs_eq_run', 'Fam', 'spRs'))}


# ---- its counts (`scripts/count`)

# counted by its tree's shape in the `W` family (`ring_shared_rows`' caller's): its loop's end `q_g` is a split of its
# parameter `count_g`, which no certificate bounds
COUNT_SHAPE = {'rs_eq_run': 'W'}

# `count_g`'s exponent is decomposed into `RS_COUNT_BITS` bits, those from `RS_CHUNK_BITS` on `q`'s:
# `q < 2^(RS_COUNT_BITS - RS_CHUNK_BITS)`, and `mul_range(1, q_g)` runs `q` times
_ITERS = 2 ** (guest_const('RS_COUNT_BITS') - guest_const('RS_CHUNK_BITS')) - 1


def count_walk(C, k, n):
    """Its instructions: its body, its loop `_ITERS` times, its last chunk's dispatch at its largest arm."""
    import vscount
    if n != vscount.L('rs_eq_run'):
        return None
    lp = vscount.L('rs_eq_run_loop0')

    def call_if(f):
        assert f == lp, f
        return _ITERS * C.loop(k, f)
    return C.walk(k, n, call_if)

# its own Lean files beside its B1 proofs' `B1/` modules and its `CoreMode/Fn/<f>/` (`fnreg.own_files`): what a change to
# it alone may change, by hand
OWN = []
