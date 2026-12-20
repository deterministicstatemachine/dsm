# Research build: the SoFi refusal head check (crates/vault_step/src/sofi_refusal_program.rs), taken into the ladder's
# program (guests/sofi_ladder.py, ld_refusal). A refused copy's head cell, as the cell reader folds it into F_cell's
# refusals owed: the value's first bytes (at most two, all of them when shorter), zero past them, their count at
# byte 2, zeros. Every recognizer the ladder's cells use reads the value's class from those bytes first; a value whose
# leading bytes are no head of its cell kind's is refused by Core at that first step, whatever the cell's key:
#   fulfillment (kind 0) 00 5C; root (1) 0A or 00 7A; attempt (2) 00 5E; start (3) 00 6B; match (4) 00 69 or 00 6A;
#   verdict (5) 00 64.
# Empty values are no head's; one byte is no head's but the root's 0A; of two, the prover names the byte that differs
# (the first from 00, or the second from each head's second byte; the root's first byte is never 0A).
# ======================================================================== sofi refusal: functions


def rf_refused(kd, hd):
    # The head cell hd is no head of the kind g^kd's (kd one of the six).
    w = ss_bytes(hd)
    for k in unroll(3, 16):
        assert w[k] == 1
    gn = w[2]
    if gn == 1:
        assert w[0] == 1
        assert w[1] == 1
    elif gn == GEN:
        assert w[1] == 1
        if kd == GEN:
            assert w[0] != GEN ** 10
    else:
        assert gn == GEN ** 2
        if kd == GEN:
            assert w[0] != GEN ** 10
        d = hint_witness("ld_rfd")
        assert d * d == d
        if d == 0:
            assert w[0] != 1
        else:
            if kd == 1:
                assert w[1] != GEN ** 92
            elif kd == GEN:
                assert w[1] != GEN ** 122
            elif kd == GEN ** 2:
                assert w[1] != GEN ** 94
            elif kd == GEN ** 3:
                assert w[1] != GEN ** 107
            elif kd == GEN ** 4:
                assert (w[1] + GEN ** 105) * (w[1] + GEN ** 106) != 0
            else:
                assert kd == GEN ** 5
                assert w[1] != GEN ** 100
    return 1
