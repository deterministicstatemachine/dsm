"""`verify_flock`'s rules: its counts (`scripts/count`)."""
from fnrules import guest_const


# ---- its counts (`scripts/count`)

# counted by its tree's shape in the `V` family (`verify_sub`'s): its loops' ends are its parameter `tau_g` times a
# constant, which no certificate bounds
COUNT_SHAPE = {'verify_flock': 'V'}

# `tau_g` is the BLAKE3 table's certified log height: `verify_flock` itself dispatches on `log(tau_g)` over
# `range(0, N_COLUMN_LOGS)` (its pin's `padding_weight`), so a run that returns has `tau < N_COLUMN_LOGS`.
_TAU = guest_const('N_COLUMN_LOGS') - 1
_K = guest_const('FLOCK_K_LOG') - guest_const('FLOCK_K_SKIP')
# loop 0: `mul_range(GEN, n_sampled_g)`, `n_sampled_g = tau_g·g^(K_LOG - K_SKIP - N_FIXED)`: `tau + K - N_FIXED - 1`
# iterations; loop 1: `mul_range(1, n_rounds_g)`, `n_rounds_g = tau_g·g^(K_LOG - K_SKIP)`: `tau + K` iterations
_ITERS = {0: _TAU + _K - guest_const('FLOCK_N_FIXED') - 1, 1: _TAU + _K}


def count_walk(C, k, n):
    """Its instructions: its body, loop `j` `_ITERS[j]` times."""
    import vscount
    if n != vscount.L('verify_flock'):
        return None
    lps = {vscount.L('verify_flock_loop%d' % j): m for j, m in _ITERS.items()}

    def call_if(f):
        assert f in lps, f
        return lps[f] * C.loop(k, f)
    return C.walk(k, n, call_if)

# its own Lean files beside its B1 proofs' `B1/` modules and its `CoreMode/Fn/<f>/` (`fnreg.own_files`): what a change to
# it alone may change, by hand
OWN = []
