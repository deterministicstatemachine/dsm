"""`ring_shared_rows`' rules: its counts (`scripts/count`)."""


# ---- its counts (`scripts/count`)

# counted by its tree's shape in the `W` family (`check_opening_terminal`'s): its one call, `rs_eq_run` at its
# parameter `count_g`, is counted by that callee's shape
COUNT_SHAPE = {'ring_shared_rows': 'W'}


def count_walk(C, k, n):
    """Its instructions: its body, no loop of its own."""
    import vscount
    if n != vscount.L('ring_shared_rows'):
        return None

    def call_if(f):
        raise AssertionError(f)
    return C.walk(k, n, call_if)

# its own Lean files beside its B1 proofs' `B1/` modules and its `CoreMode/Fn/<f>/` (`fnreg.own_files`): what a change to
# it alone may change, by hand
OWN = []
