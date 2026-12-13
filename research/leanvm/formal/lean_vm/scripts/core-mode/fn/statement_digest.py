"""`statement_digest`'s rules: its contract (`sigc.py`) and its constant count (`scripts/count`)."""
from fnrules import guest_const, param
from sigseed import sig, cell, num, run

# `statement_digest(seed_0, .., da_1, defer, vault)`: reads `vault` below `g^VS_ALL`, then `defer` below
# `g^DEFER_STMT_CELLS` (parameter `i` its frame cell `2 + i`), and returns the statement's two words; what it read
# stays written.
_D, _V = 2 + param('statement_digest', 'defer'), 2 + param('statement_digest', 'vault')
_ND, _NV = guest_const('DEFER_STMT_CELLS'), guest_const('VS_ALL')
CONTRACTS = {'statement_digest': sig(
    range(12), None, [12, 13],
    pre=[cell(k, [(_V, 1)]) for k in range(_NV)] + [cell(k, [(_D, 1)]) for k in range(_ND)],
    postR=[run(cell(0, [(_V, 1)]), num(0), num(_NV), 1, 0), run(cell(0, [(_D, 1)]), num(0), num(_ND), 1, 0)])}

# its constant bound in `Count/Static.lean`: order, kind, Lean name (`gen.py static`)
STATIC = {'statement_digest': (1, 'const', 'Sd')}

# its own Lean files beside its B1 proofs' `B1/` modules and its `CoreMode/Fn/<f>/` (`fnreg.own_files`): what a change to
# it alone may change, by hand
OWN = []
