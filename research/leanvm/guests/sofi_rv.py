# Research build: SoFi route validation (piece 8 of V3's port of sofi::validation, mark 40): RouteValidation(P, G, E),
# the binary verdict sofi::validation::route_validation gives the resolution ladder, over the facts the other pieces
# state, and conformance item 6 (SetupRegistered for every leg). The reference is
# crates/vault_step/src/sofi_rv_program.rs: `rule` (checked against Core's route_validation on every row of
# research/reserve_vectors/vectors/sofi_rv.bin) and `walk` (this program's hints). This file is its program, built on
# the validation program's source (and through it ss_hash) with this file's constants and functions after it.
#
# Core's route validation is validate's conjunction folded to Valid or Invalid, an Invalid dominating anything
# missing. Its notes come from three sources, each a fact another proof states, taken here as an element and never
# read:
#   tag 1, (valid, reason): piece 4's F_val (mark 30), every note but the setups' and ParentReferenceNotInClosure;
#   tag 2, (g^legs, conformance bit, validation bit): the setups' fact (mark 21), every leg's setup_valid;
#   tag 3, (member): whether the closure carries P's parent reference (the exercise reader's to state, mark 20).
# The prover says which it takes (a bit each; an element not taken is all zeros). Invalid when a taken element says
# Invalid (F_val's valid 0, the setups' validation bit, member 0); Valid only with all three taken, F_val valid, both
# setup bits clear (the validation bit is the setups' verdict only beside a clear conformance bit) and member 1;
# otherwise no verdict, and no proof. Item 6 holds when the setups' fact is taken: it is stated only by a fetch whose
# every leg's setup is recognized under its reference. The item-5 cell (prior-attempt finality) is held at zero until
# the owner decides AttemptLive.
#
# The program states F_rv = H(key || F's identity (z, al) || verdict || item 6 || item 5 (0) || FP_in), FP_in the
# product of (z + horner(al, [tag, cells])) over the elements taken. The carry equates each element with its source's
# statement (inventory, piece 8).
# ======================================================================== sofi rv: constants
RV_START0 = RV_START0_PLACEHOLDER
RV_START1 = RV_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-rv/v1 || 0).
RV_KFACT0 = RV_KFACT0_PLACEHOLDER
RV_KFACT1 = RV_KFACT1_PLACEHOLDER
# ======================================================================== sofi rv: functions


def rv_factor(p, z, e):
    # (z + e) when the element is taken (p 1), else 1.
    return 1 + p * (z + e + 1)


def rv_segment():
    # One proof: the route's verdict over the elements taken, item 6, F_rv.
    nn = HeapBuf(5)
    vv = HeapBuf(2)
    ss = HeapBuf(3)
    mm = HeapBuf(1)
    fb = HeapBuf(10)
    kb = HeapBuf(SS_SW)
    hint_witness(nn[0:5], "rv_n")
    hint_witness(vv[0:2], "rv_v")
    hint_witness(ss[0:3], "rv_s")
    hint_witness(mm[0:1], "rv_m")
    z = nn[1]
    al = nn[GEN]
    p1 = nn[GEN ** 2]
    p2 = nn[GEN ** 3]
    p3 = nn[GEN ** 4]
    valid = vv[1]
    reason = vv[GEN]
    lg = ss[1]
    cb = ss[GEN]
    vb = ss[GEN ** 2]
    mb = mm[1]
    assert p1 * p1 == p1
    assert p2 * p2 == p2
    assert p3 * p3 == p3
    assert valid * valid == valid
    assert cb * cb == cb
    assert vb * vb == vb
    assert mb * mb == mb
    # An element not taken is zeros; F_val's reason is 0 when it is valid.
    assert (1 + p1) * valid == 0
    assert (1 + p1) * reason == 0
    assert valid * reason == 0
    assert (1 + p2) * lg == 0
    assert (1 + p2) * cb == 0
    assert (1 + p2) * vb == 0
    assert (1 + p3) * mb == 0
    # Core's fold: an Invalid from any source taken, else Valid with every source taken and valid, else no verdict.
    inv = 1 + (1 + p1 * (1 + valid)) * (1 + p2 * vb) * (1 + p3 * (1 + mb))
    ok = p1 * valid * p2 * (1 + cb) * (1 + vb) * p3 * mb
    assert inv + ok == 1
    al2 = al * al
    al3 = al2 * al
    fp = rv_factor(p1, z, 1 + al * valid + al2 * reason)
    fp = fp * rv_factor(p2, z, 2 + al * lg + al2 * cb + al3 * vb)
    fp = fp * rv_factor(p3, z, 3 + al * mb)
    for i in unroll(0, SS_SW):
        kb[GEN ** i] = SS_E0[i]
    fb[1] = 0
    fb[GEN] = RV_KFACT0
    fb[GEN ** 2] = RV_KFACT1
    fb[GEN ** 3] = z
    fb[GEN ** 4] = al
    fb[GEN ** 5] = ok
    fb[GEN ** 6] = p2
    fb[GEN ** 7] = 0
    fb[GEN ** 8] = fp
    fb[GEN ** 9] = 0
    e0, e1 = ss_hash(kb, fb, GEN ** (16 * 8))
    return 1, 1, RV_START0, RV_START1, e0, e1
