# The SoFi ladder (mark 41, research build): what discharges a conditional carry (mark 18) to owing nothing, in nodes
# of the third program that verify two children and read no bytes of their own (`vault_step::sofi_ladder_program`).
#
# The carry names in its anchor (cells 14-15) what the ladder needs beyond its own statement: P* (F_val's FP_op less
# P's legs' elements, with the exercise's parent bit), g^legs and P's legs' items, the exercise's DLV folds, trader
# balances and cores' products, Dc (the computed leg's F_terms digest, zeros without one) and F's attempts' digest.
# - The head (`ld_head`): the carry and F_val's whole run. F_val's identity F's, F_val valid, FP_op(F_val) = P* times
#   each leg's element (tag 2); the DLV folds opened (each core's relationships g^0 or g^1 and the core folding:
#   piece 4's fold element (21, vault, g^0)); the cores' products opened (P_j); Dc opened (computed terms that
#   decode, the release's outcome their query); F's attempts opened over P's legs' vaults, and whether each is zero.
# - An ingest node (`ld_ingest`): the ladder's state and one fact's whole run (F_rv, F_ws, F_obj, F_terms, F_tp,
#   F_bal) or ERA's token verdict (no fact). Each multiplies the evidence elements the fact gives piece 4 into acc,
#   and what it requires or supplies into four products: policy objects and escrow terms addresses required (by a
#   vault's side, F_ws) and supplied (by F_obj, F_terms, Dc); facts F_bal took (its list) and facts taken.
# - The discharge (`ld_disch`): the carry and the ladder's last state, the anchor the carry's; acc = F_val's FP_ev,
#   required = supplied twice over, F_rv and F_bal taken. It states the carry with owed zero when every attempt is
#   zero, else owed H(KAL || owed) (AttemptLive: never zero).
#
# The state (mark 41): 2 owed, 4 the anchor, 6 z, 7 al, 8 acc, 9 F_val's FP_ev, 10 g^branch, 11 F_val's outcome
# element, 12 P_0, 13 P_1, 14 g^cores, 15 objects required, 16 supplied, 17 F_bal's list, 18 facts taken, 19 F_rv
# taken, 20 F_bal taken, 21 every attempt zero, 22 g^legs, 23 the cells owed, 24 the balances digest, 26 G, 28 DevID,
# 30 the carry's Dv (its cells 36-37, held to signed terms taken), 32 the verdict taken (F_verdict held to Dv,
# `ld_verdict`), 33 the carry's claim (its cells 30-31, K_root's value), 35 the flags (`ld_flags`: the branch the carry
# states, 1 Realized, its root C_q's realize root, 0 Void, its void root; + g * the computed leg's verdict lost, its
# duel's label, E64's, not the release's outcome; + g^2 * a verdict lost taken; + g^8 * the refusals' kind), 36 the
# refusals taken since the last cell. The discharge requires the verdict taken whenever Dv is not zero (a
# signed escrow leg).
#
# The branch, by Core's rule (`resolve_position`, dsm/src/sofi/resolution.rs 603-637), never the prover's: the head opens
# the carry's owed digest (sofi_carry.py's `ow`) to the branch it states. Both branches take every static fact (rungs
# 1, 2, 4) and every cell the head names, final (the attempt cells on this exercise: registration, rung 0, and
# `storage_resolved`, facts.rs 520-521). A Release's verdict decides (`standing_for`, escrow.rs 410-423): on the
# release's outcome (Dv's) it permits the consumption (rung 3, Realized); on another outcome, `ld_verdict`'s lost arm, it
# is lost (rung 5, Void). A computed leg's verdict is its duel's label (`ComputedCellRead::standing_for`, computed.rs
# 1035-1064), which the carry's E64 holds (the consumer, mark 36, states it beside the terms queried at the release's
# outcome): the head reads it (`ld_clab`) and it is lost when it is not Dc's query (`ld_clost`: zero only when the five
# cells are the query's, one only when their Horner forms differ). The discharge: Realized with no verdict lost, Void
# with one.
#
# Cells (mark 42's F_cell, `Ingest::Cell`): the head names every cell Core relies on for the position, each as its
# element (53, g^kind, the pinned set's id (the carry's cells 2-3), key, seed, value id) into the cells owed (cell 23):
# K_ful(q) and K_root(q) of the trader (G, DevID, q) at the seed from the root before (cells 8-9), K_root holding the
# claim's cell-entry id (cell 30); each leg's attempt cell K^(a) at its storage seed, holding the exercise (cell 16);
# for the computed leg the start cell (K_start from Dc's K_match) and, unless it was withdrawn, the match cell, their
# ids E64's (the carry's cell 27); for the signed leg the verdict cell (K_verdict, Dv's). An ingest of F_cell (no
# refusal owed, a namespace of the six kinds') divides its element out; the discharge requires the cells owed to be one.
# The fulfillment cell's and the verdict cell's value ids are zeros in their elements and bound by tie elements
# instead: F_claim's ingest (`ld_claim`, F_claim of the carry's claim, cell 33) multiplies (z + horner(al, [55, F's
# envelope's id])) into the cells owed, F_verdict's (`ld_verdict`) (z + horner(al, [54, the verdict's id])), and the
# fulfillment or verdict cell's ingest divides (z + the tie of its value id) out besides its element.
# ======================================================================== sofi ladder: constants
LD_KANC0 = LD_KANC0_PLACEHOLDER
LD_KANC1 = LD_KANC1_PLACEHOLDER
LD_KVER0 = LD_KVER0_PLACEHOLDER
LD_KVER1 = LD_KVER1_PLACEHOLDER
LD_KKAL0 = LD_KKAL0_PLACEHOLDER
LD_KKAL1 = LD_KKAL1_PLACEHOLDER
LD_ERA0 = LD_ERA0_PLACEHOLDER
LD_ERA1 = LD_ERA1_PLACEHOLDER
LD_EMPTY0 = LD_EMPTY0_PLACEHOLDER
LD_EMPTY1 = LD_EMPTY1_PLACEHOLDER
# F_bal's list at most: a close's market fact or a release's terms fact, and 64 pre-balances.
LD_BMAX = 65
# The integers 2^i, i < 14 (a fee's bits).
LD_POW2 = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192]
# Mark 42: F_cell's key; each kind's namespace's plain BLAKE3 (fulfillment, root, attempt, start, match, verdict: two
# cells each); the key and seed tags, each with its zero byte, zero-padded to whole cells.
LD_KCE0 = LD_KCE0_PLACEHOLDER
LD_KCE1 = LD_KCE1_PLACEHOLDER
LD_NS = LD_NS_PLACEHOLDER
LD_TRK = LD_TRK_PLACEHOLDER
LD_TPS = LD_TPS_PLACEHOLDER
LD_TFK = LD_TFK_PLACEHOLDER
LD_TSC = LD_TSC_PLACEHOLDER
LD_TSA = LD_TSA_PLACEHOLDER
LD_TSS = LD_TSS_PLACEHOLDER
LD_TKS = LD_TKS_PLACEHOLDER
LD_TST = LD_TST_PLACEHOLDER
LD_TMS = LD_TMS_PLACEHOLDER
LD_TVS = LD_TVS_PLACEHOLDER
# The refusals-owed tag (F_cell's fold) and its zero byte, zero-padded to whole cells.
LD_TOW = LD_TOW_PLACEHOLDER
# ======================================================================== sofi ladder: functions


def ld_th(kb, b, nt: Const, tl: Const, dl: Const):
    # BLAKE3(tag || 0 || data): b[1..1 + nt] the tag and its zero byte (tl bytes, zero-padded), the data's dl bytes from
    # cell 1 + nt (b[0] zero, a written cell after the data's last).
    st = kb * GEN ** SK_E0
    s1 = ss_run(st, b, GEN ** 16, GEN ** tl)
    s2 = ss_run(s1, b, GEN ** (16 * (1 + nt)), GEN ** dl)
    dg = ss_final(s2)
    return dg[0], dg[1]


def ld_tie(z, al, tag: Const, v0, v1):
    # (z + horner(al, [tag, v0, v1])): a tied cell's value id (54 the verdict cell's, 55 the fulfillment cell's).
    return z + tag + al * (v0 + al * v1)


def ld_cel(z, al, kd, s0, s1, k0, k1, e0, e1, v0, v1):
    # (z + a cell's element): 53, g^kind, the set's id, the key, the seed, the value id.
    e = HeapBuf(11)
    e[1] = 53
    e[GEN] = kd
    e[GEN ** 2] = s0
    e[GEN ** 3] = s1
    e[GEN ** 4] = k0
    e[GEN ** 5] = k1
    e[GEN ** 6] = e0
    e[GEN ** 7] = e1
    e[GEN ** 8] = v0
    e[GEN ** 9] = v1
    e[GEN ** 10] = 0
    return z + ca_horner(al, e, 10)


def ld_att_cell(kb, z, al, k, an, j: Const, a, ab):
    # Leg j's attempt cell: K^(a) of its vault at its parent root (a = 0: K^(0)), the storage seed, the exercise.
    b = HeapBuf(8)
    b2 = HeapBuf(7)
    b3 = HeapBuf(8)
    b[1] = 0
    b[GEN] = LD_TSC[0]
    b[GEN ** 2] = LD_TSC[1]
    for i in unroll(0, 4):
        b[GEN ** (3 + i)] = an[GEN ** (5 + 6 * j + i)]
    b[GEN ** 7] = 0
    c0, c1 = ld_th(kb, b, 2, 22, 64)
    ky = StackBuf(2)
    if a == 0:
        ky[0] = c0
        ky[1] = c1
    else:
        b2[1] = 0
        b2[GEN] = LD_TSA[0]
        b2[GEN ** 2] = LD_TSA[1]
        b2[GEN ** 3] = c0
        b2[GEN ** 4] = c1
        b2[GEN ** 5] = ab
        b2[GEN ** 6] = 0
        d0, d1 = ld_th(kb, b2, 2, 25, 40)
        ky[0] = d0
        ky[1] = d1
    b3[1] = 0
    b3[GEN] = LD_TSS[0]
    b3[GEN ** 2] = LD_TSS[1]
    for i in unroll(0, 4):
        b3[GEN ** (3 + i)] = an[GEN ** (5 + 6 * j + i)]
    b3[GEN ** 7] = 0
    s0, s1 = ld_th(kb, b3, 2, 25, 64)
    return ld_cel(z, al, GEN ** 2, k[GEN ** 2], k[GEN ** 3], ky[0], ky[1], s0, s1, k[GEN ** 16], k[GEN ** 17])


def ld_cells(kb, k, an, a0, a1, ea2, eb2, dcb, ft, z, al):
    # The cells owed: every cell Core relies on for the position, as its element.
    br = HeapBuf(10)
    bf = HeapBuf(9)
    bs = HeapBuf(11)
    di = HeapBuf(4)
    bk = HeapBuf(6)
    eo = HeapBuf(15)
    bt = HeapBuf(7)
    bm = HeapBuf(7)
    vb = HeapBuf(11)
    bv = HeapBuf(6)
    lb = HeapBuf(6)
    db = HeapBuf(6)
    lz = StackBuf(1)
    qb = ca_be8(k[GEN ** 1])
    # K_root(q) = H(root-register-key || G || DevID || u64be(q)).
    br[1] = 0
    for i in unroll(0, 3):
        br[GEN ** (1 + i)] = LD_TRK[i]
    for i in unroll(0, 4):
        br[GEN ** (4 + i)] = k[GEN ** (4 + i)]
    br[GEN ** 8] = qb
    br[GEN ** 9] = 0
    r0, r1 = ld_th(kb, br, 3, 41, 72)
    # K_ful(q) = H(fulfillment || G || DevID || u64be(q)).
    bf[1] = 0
    bf[GEN] = LD_TFK[0]
    bf[GEN ** 2] = LD_TFK[1]
    for i in unroll(0, 4):
        bf[GEN ** (3 + i)] = k[GEN ** (4 + i)]
    bf[GEN ** 7] = qb
    bf[GEN ** 8] = 0
    f0, f1 = ld_th(kb, bf, 2, 24, 72)
    # s(q) = H(position-seed || G || DevID || u64be(q) || R_p), R_p the root before (cells 8-9).
    bs[1] = 0
    bs[GEN] = LD_TPS[0]
    bs[GEN ** 2] = LD_TPS[1]
    for i in unroll(0, 4):
        bs[GEN ** (3 + i)] = k[GEN ** (4 + i)]
    bs[GEN ** 7] = qb
    bs[GEN ** 8] = k[GEN ** 8]
    bs[GEN ** 9] = k[GEN ** 9]
    bs[GEN ** 10] = 0
    st = kb * GEN ** SK_E0
    t1 = ss_run(st, bs, GEN ** 16, GEN ** 30)
    t2 = ss_run(t1, bs, GEN ** 48, GEN ** 72)
    t3 = ss_run(t2, bs, GEN ** 128, GEN ** 32)
    sq = ss_final(t3)
    set0 = k[GEN ** 2]
    set1 = k[GEN ** 3]
    cr = ld_cel(z, al, 1, set0, set1, f0, f1, sq[0], sq[1], 0, 0)
    cr = cr * ld_cel(z, al, GEN, set0, set1, r0, r1, sq[0], sq[1], k[GEN ** 30], k[GEN ** 31])
    cr = cr * ld_att_cell(kb, z, al, k, an, 0, a0, ea2)
    cl = StackBuf(3)
    if an[GEN ** 4] == GEN ** 2:
        cl[0] = cr * ld_att_cell(kb, z, al, k, an, 1, a1, eb2)
    else:
        cl[0] = cr
    # The computed leg: K_start = H(computed-start || K_match), the start and match ids E64's (the carry's cell 27);
    # no match cell after a Withdraw (its id zero). E64's label is the duel's (hinted, held to E64): lost (`lz`) when
    # it is not Dc's query, the release's outcome.
    if dcb == 1:
        hint_witness(di[0:4], "ld_cdid")
        wd = hint_witness("ld_cwd")
        assert wd * wd == wd
        hint_witness(lb[0:5], "ld_clab")
        cz = hint_witness("ld_clost")
        assert cz * cz == cz
        if cz == 0:
            for i in unroll(0, 5):
                assert lb[GEN ** i] == ft[GEN ** (11 + i)]
        else:
            for i in unroll(0, 5):
                db[GEN ** i] = lb[GEN ** i] + ft[GEN ** (11 + i)]
            db[GEN ** 5] = 0
            assert ca_horner(al, db, 5) != 0
        lz[0] = cz
        bk[1] = 0
        bk[GEN] = LD_TKS[0]
        bk[GEN ** 2] = LD_TKS[1]
        bk[GEN ** 3] = ft[GEN ** 9]
        bk[GEN ** 4] = ft[GEN ** 10]
        bk[GEN ** 5] = 0
        ks0, ks1 = ld_th(kb, bk, 2, 29, 32)
        eo[1] = 64
        eo[GEN] = an[GEN ** 5]
        eo[GEN ** 2] = an[GEN ** 6]
        for i in unroll(0, 5):
            eo[GEN ** (3 + i)] = lb[GEN ** i]
        eo[GEN ** 8] = ks0
        eo[GEN ** 9] = ks1
        for i in unroll(0, 4):
            eo[GEN ** (10 + i)] = di[GEN ** i]
        eo[GEN ** 14] = 0
        assert k[GEN ** 27] == z + ca_horner(al, eo, 14)
        bt[1] = 0
        for i in unroll(0, 3):
            bt[GEN ** (1 + i)] = LD_TST[i]
        bt[GEN ** 4] = ks0
        bt[GEN ** 5] = ks1
        bt[GEN ** 6] = 0
        ss0, ss1 = ld_th(kb, bt, 3, 34, 32)
        cs = cl[0] * ld_cel(z, al, GEN ** 3, set0, set1, ks0, ks1, ss0, ss1, di[1], di[GEN])
        if wd == 1:
            assert di[GEN ** 2] == 0
            assert di[GEN ** 3] == 0
            cl[1] = cs
        else:
            bm[1] = 0
            for i in unroll(0, 3):
                bm[GEN ** (1 + i)] = LD_TMS[i]
            bm[GEN ** 4] = ft[GEN ** 9]
            bm[GEN ** 5] = ft[GEN ** 10]
            bm[GEN ** 6] = 0
            sm0, sm1 = ld_th(kb, bm, 3, 34, 32)
            cl[1] = cs * ld_cel(z, al, GEN ** 4, set0, set1, ft[GEN ** 9], ft[GEN ** 10], sm0, sm1, di[GEN ** 2], di[GEN ** 3])
    else:
        assert k[GEN ** 27] == 1
        cl[1] = cl[0]
        lz[0] = 0
    # The signed leg: the verdict cell K_verdict, Dv's (the carry's cells 36-37); its value id tied to F_verdict's.
    sg = hint_witness("ld_csg")
    assert sg * sg == sg
    if sg == 1:
        vb[1] = 0
        vb[GEN] = LD_KVER0
        vb[GEN ** 2] = LD_KVER1
        hint_witness(vb[3:10], "ld_cver")
        vb[GEN ** 10] = 0
        v0, v1 = ss_hash(kb, vb, GEN ** (16 * 9))
        assert v0 == k[GEN ** 36]
        assert v1 == k[GEN ** 37]
        bv[1] = 0
        bv[GEN] = LD_TVS[0]
        bv[GEN ** 2] = LD_TVS[1]
        bv[GEN ** 3] = vb[GEN ** 3]
        bv[GEN ** 4] = vb[GEN ** 4]
        bv[GEN ** 5] = 0
        sv0, sv1 = ld_th(kb, bv, 2, 27, 32)
        cl[2] = cl[1] * ld_cel(z, al, GEN ** 5, set0, set1, vb[GEN ** 3], vb[GEN ** 4], sv0, sv1, 0, 0)
    else:
        assert k[GEN ** 36] == 0
        assert k[GEN ** 37] == 0
        cl[2] = cl[1]
    return cl[2], lz[0]


def ld_head(cv, ncg, own):
    kb = HeapBuf(SS_SW)
    fv = HeapBuf(12)
    an = HeapBuf(28)
    e0 = HeapBuf(9)
    e1 = HeapBuf(9)
    fl = HeapBuf(18)
    pr = HeapBuf(6)
    ea = HeapBuf(5)
    eb = HeapBuf(5)
    ft = HeapBuf(22)
    qb = HeapBuf(6)
    es = HeapBuf(6)
    bb = HeapBuf(4)
    at = HeapBuf(8)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    xk = hint_witness("ld_carry")
    assert ncg != 1
    assert log(xk) < log(ncg)
    k = cv * xk ** VS_ALL * GEN ** EC_OFF
    assert k[GEN ** 0] == 18
    xv = hint_witness("ld_val")
    cvl = ca_child(cv, ncg, xv, 30)
    # F_val's 10 cells: 1 key, 3 z, 4 al, 5 valid, 6 reason, 7 FP_op, 8 FP_ev, 9 the outcome element, 10 g^branch.
    hint_witness(fv[1:11], "ld_fval")
    ca_open(kb, cvl, fv, 10, VA_KFACT0, VA_KFACT1)
    z = k[GEN ** 22]
    al = k[GEN ** 23]
    assert fv[GEN ** 3] == z
    assert fv[GEN ** 4] == al
    assert fv[GEN ** 5] == 1
    # The anchor's 26 cells: 1 key, 3 P*, 4 g^legs, 5-16 the legs' items, 17 folds, 19 balances, 21 products, 23 Dc,
    # 25 attempts.
    hint_witness(an[1:27], "ld_anchor")
    an[1] = 0
    an[GEN ** 27] = 0
    assert an[GEN] == LD_KANC0
    assert an[GEN ** 2] == LD_KANC1
    a0, a1 = ss_hash(kb, an, GEN ** (16 * 26))
    assert a0 == k[GEN ** 14]
    assert a1 == k[GEN ** 15]
    # L1: F_val's operation is P's and P(E)'s.
    lp = StackBuf(1)
    e0[1] = 2
    e0[GEN] = 1
    for i in unroll(0, 6):
        e0[GEN ** (2 + i)] = an[GEN ** (5 + i)]
    e0[GEN ** 8] = 0
    h0 = ca_horner(al, e0, 8)
    if an[GEN ** 4] == GEN:
        lp[0] = z + h0
    else:
        assert an[GEN ** 4] == GEN ** 2
        e1[1] = 2
        e1[GEN] = GEN
        for i in unroll(0, 6):
            e1[GEN ** (2 + i)] = an[GEN ** (11 + i)]
        e1[GEN ** 8] = 0
        h1 = ca_horner(al, e1, 8)
        lp[0] = (z + h0) * (z + h1)
    assert fv[GEN ** 7] == an[GEN ** 3] * lp[0]
    # L7: the DLV folds (per core 8 cells: vault, pre-root, post root, g^relationships, the fold's cell), each core's
    # relationships g^0 or g^1 and the core folding; the cores' products (g^j, P_j).
    nc = hint_witness("ld_nc")
    hint_witness(fl[1:17], "ld_folds")
    fl[1] = 0
    fl[GEN ** 17] = 0
    hint_witness(pr[1:5], "ld_prod")
    pr[1] = 0
    pr[GEN ** 5] = 0
    assert pr[GEN] == 1
    r0 = fl[GEN ** 7]
    assert (r0 + 1) * (r0 + GEN) == 0
    assert fl[GEN ** 8] == 1
    ea[1] = 21
    ea[GEN] = fl[GEN]
    ea[GEN ** 2] = fl[GEN ** 2]
    ea[GEN ** 3] = 1
    ea[GEN ** 4] = 0
    q0 = z + ca_horner(al, ea, 4)
    fd = StackBuf(5)
    if nc == GEN:
        d0, d1 = ss_hash(kb, fl, GEN ** 128)
        fd[0] = d0
        fd[1] = d1
        p0, p1 = ss_hash(kb, pr, GEN ** 32)
        fd[2] = p0
        fd[3] = p1
        assert pr[GEN ** 3] == 0
        assert pr[GEN ** 4] == 0
        fd[4] = q0
    else:
        assert nc == GEN ** 2
        d2, d3 = ss_hash(kb, fl, GEN ** 256)
        fd[0] = d2
        fd[1] = d3
        p2, p3 = ss_hash(kb, pr, GEN ** 64)
        fd[2] = p2
        fd[3] = p3
        assert pr[GEN ** 3] == GEN
        r1 = fl[GEN ** 15]
        assert (r1 + 1) * (r1 + GEN) == 0
        assert fl[GEN ** 16] == 1
        eb[1] = 21
        eb[GEN] = fl[GEN ** 9]
        eb[GEN ** 2] = fl[GEN ** 10]
        eb[GEN ** 3] = 1
        eb[GEN ** 4] = 0
        fd[4] = q0 * (z + ca_horner(al, eb, 4))
    assert fd[0] == an[GEN ** 17]
    assert fd[1] == an[GEN ** 18]
    assert fd[2] == an[GEN ** 21]
    assert fd[3] == an[GEN ** 22]
    # L5: Dc, the computed leg's F_terms (its 20 cells: 1 key, 3 address, 5 decodes, 6 g^(decodes + computed), 7
    # token, 9 K_match, 11 the query, 15 g^len, 16 found, 17 recipient): computed terms that decode, queried at the
    # release's outcome. It supplies the leg's terms address and is a fact F_bal may take.
    dcb = hint_witness("ld_dcb")
    assert dcb * dcb == dcb
    so = StackBuf(2)
    if dcb == 1:
        hint_witness(ft[1:21], "ld_dterms")
        ft[1] = 0
        ft[GEN ** 21] = 0
        assert ft[GEN] == TE_KFACT0
        assert ft[GEN ** 2] == TE_KFACT1
        t0, t1 = ss_hash(kb, ft, GEN ** (16 * 20))
        assert t0 == an[GEN ** 23]
        assert t1 == an[GEN ** 24]
        assert ft[GEN ** 5] == 1
        assert ft[GEN ** 6] == GEN ** 2
        assert fv[GEN ** 10] == GEN ** 2
        for i in unroll(0, 5):
            qb[GEN ** i] = ft[GEN ** (11 + i)]
        qb[GEN ** 5] = 0
        assert ca_horner(al, qb, 5) == fv[GEN ** 9]
        es[1] = 51
        es[GEN] = ft[GEN ** 3]
        es[GEN ** 2] = ft[GEN ** 4]
        es[GEN ** 3] = an[GEN ** 5]
        es[GEN ** 4] = an[GEN ** 6]
        es[GEN ** 5] = 0
        so[0] = z + ca_horner(al, es, 5)
        bb[1] = 52
        bb[GEN] = an[GEN ** 23]
        bb[GEN ** 2] = an[GEN ** 24]
        bb[GEN ** 3] = 0
        so[1] = z + ca_horner(al, bb, 3)
    else:
        assert an[GEN ** 23] == 0
        assert an[GEN ** 24] == 0
        so[0] = 1
        so[1] = 1
    # L8: F's attempts (each leg's vault, u64be attempt), ascending by vault as F's list is, over P's legs' vaults
    # (they cover the legs exactly: conformance item 4), and whether each is zero.
    av = StackBuf(2)
    hint_witness(av, "ld_att")
    sw = hint_witness("ld_aswap")
    assert sw * sw == sw
    ea0 = an[GEN ** 5]
    ea1 = an[GEN ** 6]
    ea2 = ca_be8(av[0])
    eb0 = an[GEN ** 11]
    eb1 = an[GEN ** 12]
    eb2 = ca_be8(av[1])
    at[1] = 0
    at[GEN] = ea0 + sw * (eb0 + ea0)
    at[GEN ** 2] = ea1 + sw * (eb1 + ea1)
    at[GEN ** 3] = ea2 + sw * (eb2 + ea2)
    at[GEN ** 4] = eb0 + sw * (eb0 + ea0)
    at[GEN ** 5] = eb1 + sw * (eb1 + ea1)
    at[GEN ** 6] = eb2 + sw * (eb2 + ea2)
    at[GEN ** 7] = 0
    st = kb * GEN ** SK_E0
    s1 = ss_run(st, at, GEN ** 16, GEN ** 32)
    s2 = ss_run(s1, at, GEN ** 48, GEN ** 8)
    ad = StackBuf(2)
    if an[GEN ** 4] == GEN:
        assert sw == 0
        dz = ss_final(s2)
        ad[0] = dz[0]
        ad[1] = dz[1]
    else:
        s3 = ss_run(s2, at, GEN ** 64, GEN ** 32)
        s4 = ss_run(s3, at, GEN ** 96, GEN ** 8)
        dw = ss_final(s4)
        ad[0] = dw[0]
        ad[1] = dw[1]
    assert ad[0] == an[GEN ** 25]
    assert ad[1] == an[GEN ** 26]
    az = hint_witness("ld_az")
    assert az * az == az
    if az == 1:
        assert av[0] == 0
        assert av[1] == 0
    cwd, clz = ld_cells(kb, k, an, av[0], av[1], ea2, eb2, dcb, ft, z, al)
    # The branch the carry states: its owed digest (key, branch, E, the exercise's id, F's attempts' digest, P's legs'
    # digest; sofi_carry_program::owed) opened, E and the legs' digest hinted.
    ow = HeapBuf(13)
    oh = StackBuf(5)
    hint_witness(oh, "ld_owed")
    rl = oh[0]
    assert rl * rl == rl
    ow[1] = 0
    ow[GEN] = CA_KOWED0
    ow[GEN ** 2] = CA_KOWED1
    ow[GEN ** 3] = rl
    ow[GEN ** 4] = oh[1]
    ow[GEN ** 5] = oh[2]
    ow[GEN ** 6] = k[GEN ** 16]
    ow[GEN ** 7] = k[GEN ** 17]
    ow[GEN ** 8] = an[GEN ** 25]
    ow[GEN ** 9] = an[GEN ** 26]
    ow[GEN ** 10] = oh[3]
    ow[GEN ** 11] = oh[4]
    ow[GEN ** 12] = 0
    w0, w1 = ss_hash(kb, ow, GEN ** (16 * 11))
    assert w0 == k[GEN ** 32]
    assert w1 == k[GEN ** 33]
    own[GEN ** 0] = 41
    own[GEN ** 1] = 0
    own[GEN ** 2] = k[GEN ** 32]
    own[GEN ** 3] = k[GEN ** 33]
    own[GEN ** 4] = k[GEN ** 14]
    own[GEN ** 5] = k[GEN ** 15]
    own[GEN ** 6] = z
    own[GEN ** 7] = al
    own[GEN ** 8] = k[GEN ** 26] * fd[4]
    own[GEN ** 9] = fv[GEN ** 8]
    own[GEN ** 10] = fv[GEN ** 10]
    own[GEN ** 11] = fv[GEN ** 9]
    own[GEN ** 12] = pr[GEN ** 2]
    own[GEN ** 13] = pr[GEN ** 4]
    own[GEN ** 14] = nc
    own[GEN ** 15] = 1
    own[GEN ** 16] = so[0]
    own[GEN ** 17] = 1
    own[GEN ** 18] = so[1]
    own[GEN ** 19] = 0
    own[GEN ** 20] = 0
    own[GEN ** 21] = az
    own[GEN ** 22] = an[GEN ** 4]
    own[GEN ** 23] = cwd
    own[GEN ** 24] = an[GEN ** 19]
    own[GEN ** 25] = an[GEN ** 20]
    for i in unroll(0, 4):
        own[GEN ** (26 + i)] = k[GEN ** (4 + i)]
    own[GEN ** 30] = k[GEN ** 36]
    own[GEN ** 31] = k[GEN ** 37]
    own[GEN ** 32] = 0
    own[GEN ** 33] = k[GEN ** 30]
    own[GEN ** 34] = k[GEN ** 31]
    own[GEN ** 35] = rl + GEN * clz
    own[GEN ** 36] = 0
    own[GEN ** 37] = 0
    return


def ld_bal_el(z, al, d0, d1):
    # (z + horner(al, [52, d0, d1])): a fact digest F_bal took.
    return z + 52 + al * (d0 + al * d1)


def ld_rv(kb, cv, ncg, c, u):
    # F_rv's 8 cells: 1 key, 3 z, 4 al, 5 valid, 6 item 6, 7 item 5, 8 FP_in. Valid, item 6 held, over F_val Valid,
    # the setups' bits clear and the parent bit set.
    fr = HeapBuf(10)
    x = hint_witness("ld_fact")
    cf = ca_child(cv, ncg, x, 40)
    hint_witness(fr[1:9], "ld_frv")
    ca_open(kb, cf, fr, 8, RV_KFACT0, RV_KFACT1)
    z = c[GEN ** 6]
    al = c[GEN ** 7]
    assert fr[GEN ** 3] == z
    assert fr[GEN ** 4] == al
    assert fr[GEN ** 5] == 1
    assert fr[GEN ** 6] == 1
    assert fr[GEN ** 7] == 0
    assert c[GEN ** 19] == 0
    assert fr[GEN ** 8] == (z + 1 + al) * (z + 2 + al * c[GEN ** 22]) * (z + 3 + al)
    u[1] = 1
    u[GEN] = 1
    u[GEN ** 2] = 1
    u[GEN ** 3] = 1
    u[GEN ** 4] = 1
    u[GEN ** 5] = 1
    u[GEN ** 6] = 0
    return


def ld_ws(kb, cv, ncg, c, u):
    # F_ws's 21 cells: 1 key, 3 z, 4 al, 5 g^branch, 6 FP_op, 7 FP_ev, 8 vault, 10 g^code, 11 the three slots, 17
    # token a, 19 token b, 21 the fee. Of F's branch, the side Valid, core k's (its FP_op P_k); its state and a swap's
    # market (FP_ev) and its side element (20, vault, g^code) are piece 4's evidence; the vault's slots require their
    # policy objects (a market: the market, fee and release objects that decode, with its tokens and fee) or name its
    # escrow terms (all three equal: that address for this vault). A close's market is hinted, held to the objects.
    fw = HeapBuf(23)
    se = HeapBuf(5)
    eo = HeapBuf(6)
    mk = HeapBuf(6)
    em = HeapBuf(15)
    fb = HeapBuf(14)
    om = HeapBuf(14)
    of = HeapBuf(14)
    orl = HeapBuf(14)
    x = hint_witness("ld_fact")
    cf = ca_child(cv, ncg, x, 31)
    hint_witness(fw[1:22], "ld_fws")
    ca_open(kb, cf, fw, 21, WS_KFACT0, WS_KFACT1)
    z = c[GEN ** 6]
    al = c[GEN ** 7]
    assert fw[GEN ** 3] == z
    assert fw[GEN ** 4] == al
    assert fw[GEN ** 5] == c[GEN ** 10]
    assert fw[GEN ** 10] == 1
    wk = hint_witness("ld_wk")
    assert wk * wk == wk
    if wk == 0:
        assert fw[GEN ** 6] == c[GEN ** 12]
    else:
        assert c[GEN ** 14] == GEN ** 2
        assert fw[GEN ** 6] == c[GEN ** 13]
    se[1] = 20
    se[GEN] = fw[GEN ** 8]
    se[GEN ** 2] = fw[GEN ** 9]
    se[GEN ** 3] = fw[GEN ** 10]
    se[GEN ** 4] = 0
    ms = fw[GEN ** 7] * (z + ca_horner(al, se, 4))
    esc = hint_witness("ld_wesc")
    assert esc * esc == esc
    if esc == 1:
        assert fw[GEN ** 11] == fw[GEN ** 13]
        assert fw[GEN ** 13] == fw[GEN ** 15]
        assert fw[GEN ** 12] == fw[GEN ** 14]
        assert fw[GEN ** 14] == fw[GEN ** 16]
        eo[1] = 51
        eo[GEN] = fw[GEN ** 11]
        eo[GEN ** 2] = fw[GEN ** 12]
        eo[GEN ** 3] = fw[GEN ** 8]
        eo[GEN ** 4] = fw[GEN ** 9]
        eo[GEN ** 5] = 0
        u[1] = ms
        u[GEN] = z + ca_horner(al, eo, 5)
    else:
        if fw[GEN ** 5] == 1:
            for i in unroll(0, 5):
                mk[GEN ** i] = fw[GEN ** (17 + i)]
            u[1] = ms
        else:
            hint_witness(mk[0:5], "ld_wmkt")
            em[1] = 17
            em[GEN] = fw[GEN ** 8]
            em[GEN ** 2] = fw[GEN ** 9]
            em[GEN ** 3] = 1
            for i in unroll(0, 5):
                em[GEN ** (4 + i)] = mk[GEN ** i]
            for i in unroll(9, 15):
                em[GEN ** i] = 0
            u[1] = ms * (z + ca_horner(al, em, 14))
        mk[GEN ** 5] = 0
        # The fee's 14 bits: its integer cell and g^fee (the fee object's content).
        hint_witness(fb[0:14], "ld_wfee")
        fee = 0
        gf = 1
        pw = GEN
        for i in unroll(0, 14):
            bi = fb[GEN ** i]
            assert bi * bi == bi
            fee = fee + bi * LD_POW2[i]
            gf = gf * (1 + bi * (pw + 1))
            pw = pw * pw
        assert fee == mk[GEN ** 4]
        om[1] = 50
        om[GEN] = 1
        om[GEN ** 2] = fw[GEN ** 11]
        om[GEN ** 3] = fw[GEN ** 12]
        om[GEN ** 4] = 1
        for i in unroll(0, 4):
            om[GEN ** (5 + i)] = mk[GEN ** i]
        for i in unroll(9, 14):
            om[GEN ** i] = 0
        of[1] = 50
        of[GEN] = GEN ** 2
        of[GEN ** 2] = fw[GEN ** 13]
        of[GEN ** 3] = fw[GEN ** 14]
        of[GEN ** 4] = 1
        of[GEN ** 5] = gf
        for i in unroll(6, 14):
            of[GEN ** i] = 0
        orl[1] = 50
        orl[GEN] = GEN
        orl[GEN ** 2] = fw[GEN ** 15]
        orl[GEN ** 3] = fw[GEN ** 16]
        orl[GEN ** 4] = 1
        for i in unroll(5, 14):
            orl[GEN ** i] = 0
        u[GEN] = (z + ca_horner(al, om, 13)) * (z + ca_horner(al, of, 13)) * (z + ca_horner(al, orl, 13))
    u[GEN ** 2] = 1
    u[GEN ** 3] = 1
    u[GEN ** 4] = 1
    u[GEN ** 5] = 0
    u[GEN ** 6] = 0
    return


def ld_obj(kb, cv, ncg, c, u):
    # F_obj's 14 cells: 1 key, 3 g^class, 4 the address, 6 decodes, 7 the content. A trader pre-balance (g^3) that
    # decodes is piece 4's element (19, the address, 0, G, DevID, the token, the amount); a policy object is supplied
    # as it is. Either may be a fact F_bal took.
    fo = HeapBuf(16)
    e = HeapBuf(12)
    e2 = HeapBuf(14)
    x = hint_witness("ld_fact")
    cf = ca_child(cv, ncg, x, 25)
    hint_witness(fo[1:15], "ld_fobj")
    ca_open(kb, cf, fo, 14, SO_KFACT0, SO_KFACT1)
    z = c[GEN ** 6]
    al = c[GEN ** 7]
    if fo[GEN ** 3] == GEN ** 3:
        assert fo[GEN ** 6] == 1
        am = hint_witness("ld_oam")
        assert ca_be8(am) == fo[GEN ** 13]
        e[1] = 19
        e[GEN] = fo[GEN ** 4]
        e[GEN ** 2] = fo[GEN ** 5]
        e[GEN ** 3] = 0
        for i in unroll(0, 6):
            e[GEN ** (4 + i)] = fo[GEN ** (7 + i)]
        e[GEN ** 10] = am
        e[GEN ** 11] = 0
        u[1] = z + ca_horner(al, e, 11)
        u[GEN ** 2] = 1
    else:
        e2[1] = 50
        for i in unroll(0, 12):
            e2[GEN ** (1 + i)] = fo[GEN ** (3 + i)]
        e2[GEN ** 13] = 0
        u[1] = 1
        u[GEN ** 2] = z + ca_horner(al, e2, 13)
    ob = hint_witness("ld_ob")
    assert ob * ob == ob
    if ob == 1:
        u[GEN ** 4] = ld_bal_el(z, al, cf[GEN ** 4], cf[GEN ** 5])
    else:
        u[GEN ** 4] = 1
    u[GEN] = 1
    u[GEN ** 3] = 1
    u[GEN ** 5] = 0
    u[GEN ** 6] = 0
    return


def ld_terms(kb, cv, ncg, c, u):
    # Signed escrow terms that decode (F_terms, 20 cells as the head's Dc), of a release, queried at its outcome:
    # piece 4's terms element (17, the vault, g^1, the token, K_verdict, 0, found, the recipient), and the vault's
    # terms address supplied.
    ft = HeapBuf(22)
    qb = HeapBuf(6)
    e = HeapBuf(15)
    eo = HeapBuf(6)
    x = hint_witness("ld_fact")
    cf = ca_child(cv, ncg, x, 26)
    hint_witness(ft[1:21], "ld_fte")
    ca_open(kb, cf, ft, 20, TE_KFACT0, TE_KFACT1)
    z = c[GEN ** 6]
    al = c[GEN ** 7]
    assert ft[GEN ** 5] == 1
    assert ft[GEN ** 6] == GEN
    assert c[GEN ** 10] == GEN ** 2
    for i in unroll(0, 5):
        qb[GEN ** i] = ft[GEN ** (11 + i)]
    qb[GEN ** 5] = 0
    assert ca_horner(al, qb, 5) == c[GEN ** 11]
    # Dv: the carry's verdict digest (state cells 30-31) is K_verdict and the query these terms hold.
    vb = HeapBuf(11)
    vb[1] = 0
    vb[GEN] = LD_KVER0
    vb[GEN ** 2] = LD_KVER1
    for i in unroll(0, 7):
        vb[GEN ** (3 + i)] = ft[GEN ** (9 + i)]
    vb[GEN ** 10] = 0
    v0, v1 = ss_hash(kb, vb, GEN ** (16 * 9))
    assert v0 == c[GEN ** 30]
    assert v1 == c[GEN ** 31]
    tv = StackBuf(2)
    hint_witness(tv, "ld_tv")
    e[1] = 17
    e[GEN] = tv[0]
    e[GEN ** 2] = tv[1]
    e[GEN ** 3] = GEN
    for i in unroll(0, 4):
        e[GEN ** (4 + i)] = ft[GEN ** (7 + i)]
    e[GEN ** 8] = 0
    for i in unroll(0, 5):
        e[GEN ** (9 + i)] = ft[GEN ** (16 + i)]
    e[GEN ** 14] = 0
    u[1] = z + ca_horner(al, e, 14)
    eo[1] = 51
    eo[GEN] = ft[GEN ** 3]
    eo[GEN ** 2] = ft[GEN ** 4]
    eo[GEN ** 3] = tv[0]
    eo[GEN ** 4] = tv[1]
    eo[GEN ** 5] = 0
    u[GEN ** 2] = z + ca_horner(al, eo, 5)
    tb = hint_witness("ld_tb")
    assert tb * tb == tb
    if tb == 1:
        u[GEN ** 4] = ld_bal_el(z, al, cf[GEN ** 4], cf[GEN ** 5])
    else:
        u[GEN ** 4] = 1
    u[GEN] = 1
    u[GEN ** 3] = 1
    u[GEN ** 5] = 0
    u[GEN ** 6] = 0
    return


def ld_verdict(kb, cv, ncg, c, u, lv):
    # A signed escrow leg's verdict (F_verdict's whole run, mark 43: its signatures verified, Core's verdict_authority
    # by constraint). lv = 0: its K_verdict and outcome are the carry's Dv's (state cells 30-31), so its table is the
    # signed terms' (tau derives K_verdict) and its outcome the release's (`VerdictStanding::Final`, the verdict cell
    # proven final). lv = 1, lost: its K_verdict with the release's outcome (hinted: four cells and g^len) is Dv, and its
    # outcome is not the release's (the outcomes' Horner forms differ: `VerdictStanding::Lost`, escrow.rs 413-414). It
    # gives piece 4 no element.
    fv = HeapBuf(13)
    vb = HeapBuf(11)
    db = HeapBuf(6)
    ro = StackBuf(5)
    x = hint_witness("ld_fact")
    cf = ca_child(cv, ncg, x, 43)
    hint_witness(fv[1:12], "ld_fvd")
    ca_open(kb, cf, fv, 11, VD_KFACT0, VD_KFACT1)
    vb[1] = 0
    vb[GEN] = LD_KVER0
    vb[GEN ** 2] = LD_KVER1
    vb[GEN ** 3] = fv[GEN ** 5]
    vb[GEN ** 4] = fv[GEN ** 6]
    if lv == 0:
        for i in unroll(0, 5):
            vb[GEN ** (5 + i)] = fv[GEN ** (7 + i)]
    else:
        hint_witness(ro, "ld_vro")
        for i in unroll(0, 5):
            vb[GEN ** (5 + i)] = ro[i]
            db[GEN ** i] = fv[GEN ** (7 + i)] + ro[i]
        db[GEN ** 5] = 0
        assert ca_horner(c[GEN ** 7], db, 5) != 0
    vb[GEN ** 10] = 0
    v0, v1 = ss_hash(kb, vb, GEN ** (16 * 9))
    assert v0 == c[GEN ** 30]
    assert v1 == c[GEN ** 31]
    for i in unroll(0, 5):
        u[GEN ** i] = 1
    u[GEN ** 5] = 0
    u[GEN ** 6] = 0
    # The verdict cell's tie (returned): (z + horner(al, [54, the verdict's entry id])), which the verdict cell's
    # ingest divides out with its value id.
    return ld_tie(c[GEN ** 6], c[GEN ** 7], 54, fv[GEN ** 3], fv[GEN ** 4])


def ld_claim(kb, cv, ncg, c, u):
    # F_claim (mark 16, 43 cells: 3 the claim's cell-entry id, 42 F's envelope's cell-entry id): the carry's claim
    # (state cells 33-34, the carry's K_root value); returns the fulfillment cell's tie (z + horner(al, [55, F's
    # envelope's id])), which the fulfillment cell's ingest divides out with its value id. It gives piece 4 nothing.
    fc = HeapBuf(45)
    x = hint_witness("ld_fact")
    cf = ca_child(cv, ncg, x, 16)
    hint_witness(fc[1:44], "ld_fcl")
    ca_open(kb, cf, fc, 43, SC_KFACT0, SC_KFACT1)
    assert fc[GEN ** 3] == c[GEN ** 33]
    assert fc[GEN ** 4] == c[GEN ** 34]
    for i in unroll(0, 5):
        u[GEN ** i] = 1
    u[GEN ** 5] = 0
    u[GEN ** 6] = 0
    return ld_tie(c[GEN ** 6], c[GEN ** 7], 55, fc[GEN ** 42], fc[GEN ** 43])


def ld_tp(kb, cv, ncg, c, u):
    # A token's policy (F_tp, 5 cells: 1 key, 3 the commit, 5 g^transferable): piece 4's token element (18, the
    # vault, the token, g^0 permitted or g^2 not transferable).
    fp = HeapBuf(7)
    e = HeapBuf(7)
    x = hint_witness("ld_fact")
    cf = ca_child(cv, ncg, x, 27)
    hint_witness(fp[1:6], "ld_ftp")
    ca_open(kb, cf, fp, 5, TP_KFACT0, TP_KFACT1)
    z = c[GEN ** 6]
    al = c[GEN ** 7]
    pv = StackBuf(2)
    hint_witness(pv, "ld_pv")
    gc = StackBuf(1)
    if fp[GEN ** 5] == GEN:
        gc[0] = 1
    else:
        assert fp[GEN ** 5] == 1
        gc[0] = GEN ** 2
    e[1] = 18
    e[GEN] = pv[0]
    e[GEN ** 2] = pv[1]
    e[GEN ** 3] = fp[GEN ** 3]
    e[GEN ** 4] = fp[GEN ** 4]
    e[GEN ** 5] = gc[0]
    e[GEN ** 6] = 0
    u[1] = z + ca_horner(al, e, 6)
    for i in unroll(1, 5):
        u[GEN ** i] = 1
    u[GEN ** 5] = 0
    u[GEN ** 6] = 0
    return


def ld_era(c, u):
    # ERA, the built-in token: permitted with no policy fact (piece 4's token element, g^0).
    e = HeapBuf(7)
    z = c[GEN ** 6]
    al = c[GEN ** 7]
    ev = StackBuf(2)
    hint_witness(ev, "ld_ev")
    e[1] = 18
    e[GEN] = ev[0]
    e[GEN ** 2] = ev[1]
    e[GEN ** 3] = LD_ERA0
    e[GEN ** 4] = LD_ERA1
    e[GEN ** 5] = 1
    e[GEN ** 6] = 0
    u[1] = z + ca_horner(al, e, 6)
    for i in unroll(1, 5):
        u[GEN ** i] = 1
    u[GEN ** 5] = 0
    u[GEN ** 6] = 0
    return


def ld_bal(kb, cv, ncg, c, u):
    # F_bal (14 cells: 1 key, 3 G, 5 DevID, 7 the items' digest, 9 the facts' digest, 11 valid, 12 reason, 13 the
    # changes): of P's trader over the exercise's balances, valid; its facts' list (n digests, n < LD_BMAX, the
    # prover's monotone mask) opened to its digest and required.
    fb = HeapBuf(16)
    lb = HeapBuf(2 * LD_BMAX + 2)
    bm = HeapBuf(LD_BMAX)
    x = hint_witness("ld_fact")
    cf = ca_child(cv, ncg, x, 29)
    hint_witness(fb[1:15], "ld_fbal")
    ca_open(kb, cf, fb, 14, BL_KFACT0, BL_KFACT1)
    z = c[GEN ** 6]
    al = c[GEN ** 7]
    for i in unroll(0, 4):
        assert fb[GEN ** (3 + i)] == c[GEN ** (26 + i)]
    assert fb[GEN ** 7] == c[GEN ** 24]
    assert fb[GEN ** 8] == c[GEN ** 25]
    assert fb[GEN ** 11] == 1
    assert c[GEN ** 20] == 0
    hint_witness(lb[1 : 2 * LD_BMAX + 1], "ld_bl")
    lb[1] = 0
    lb[GEN ** (2 * LD_BMAX + 1)] = 0
    hint_witness(bm[0:LD_BMAX], "ld_bm")
    r = 1
    gn = 1
    for j in unroll(0, LD_BMAX):
        m = bm[GEN ** j]
        assert m * m == m
        if const(j != 0):
            assert m * (1 + bm[GEN ** (j - 1)]) == 0
        l0 = lb[GEN ** (1 + 2 * j)]
        l1 = lb[GEN ** (2 + 2 * j)]
        assert (1 + m) * l0 == 0
        assert (1 + m) * l1 == 0
        r = r * (1 + m * (ld_bal_el(z, al, l0, l1) + 1))
        gn = gn * (1 + m * (GEN + 1))
    dg = StackBuf(2)
    if gn == 1:
        dg[0] = LD_EMPTY0
        dg[1] = LD_EMPTY1
    else:
        g2 = gn * gn
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        h0, h1 = ss_hash(kb, lb, g16 * g16)
        dg[0] = h0
        dg[1] = h1
    assert dg[0] == fb[GEN ** 9]
    assert dg[1] == fb[GEN ** 10]
    u[1] = 1
    u[GEN] = 1
    u[GEN ** 2] = 1
    u[GEN ** 3] = r
    u[GEN ** 4] = 1
    u[GEN ** 5] = 0
    u[GEN ** 6] = 1
    return


def ld_flags(v, kd):
    # Cell 35 packs four values (the economic statement's cells are shared with V2): the branch bit (1 Realized),
    # g * the computed leg's verdict lost bit, g^2 * the signed verdict lost bit, g^8 * g^kind of the refusals taken
    # (zero for none). Hinted (ld_flg: the three bits and whether a kind is held) and held to v, the kind zero or kd
    # (kd = g^k, k < 6, from the caller). 1, g, g^2, g^8..g^13 are distinct powers of a generator, independent over
    # GF(2), so the four are v's.
    fl = HeapBuf(4)
    hint_witness(fl[0:4], "ld_flg")
    for i in unroll(0, 4):
        assert fl[GEN ** i] * fl[GEN ** i] == fl[GEN ** i]
    assert v == fl[1] + GEN * fl[GEN] + GEN ** 2 * fl[GEN ** 2] + GEN ** 8 * kd * fl[GEN ** 3]
    return fl[1], fl[GEN], fl[GEN ** 2], fl[GEN ** 3]


def ld_cell(kb, cv, ncg, c, u):
    # F_cell (mark 42; 14 cells: 1 key, 3 the set's id, 5 the namespace's BLAKE3, 7 the key, 9 the seed, 11 the value
    # id, 13 the refusals owed): the refusals owed are the refusals taken since the last cell (state cells 36-37, F_cell's
    # fold; zero for none), each of this cell's kind (cell 35's g^8 term zero or g^kind); the namespace the kind's; its
    # element (the value id zeros for a tied kind, the fulfillment cell's or the verdict cell's) and, for a tied kind, the
    # tie of its value id are divided out of the cells owed (returned: 1 / ((z + element) (z + tie)), and what clears cell 35's kind term).
    fc = HeapBuf(16)
    x = hint_witness("ld_fact")
    cf = ca_child(cv, ncg, x, 42)
    hint_witness(fc[1:15], "ld_fce")
    ca_open(kb, cf, fc, 14, LD_KCE0, LD_KCE1)
    assert fc[GEN ** 13] == c[GEN ** 36]
    assert fc[GEN ** 14] == c[GEN ** 37]
    z = c[GEN ** 6]
    al = c[GEN ** 7]
    kd = hint_witness("ld_cek")
    fr, fcl, flo, fb = ld_flags(c[GEN ** 35], kd)
    vs = StackBuf(3)
    if kd == 1:
        assert fc[GEN ** 5] == LD_NS[0]
        assert fc[GEN ** 6] == LD_NS[1]
        vs[0] = 0
        vs[1] = 0
        vs[2] = ld_tie(z, al, 55, fc[GEN ** 11], fc[GEN ** 12])
    elif kd == GEN:
        assert fc[GEN ** 5] == LD_NS[2]
        assert fc[GEN ** 6] == LD_NS[3]
        vs[0] = fc[GEN ** 11]
        vs[1] = fc[GEN ** 12]
        vs[2] = 1
    elif kd == GEN ** 2:
        assert fc[GEN ** 5] == LD_NS[4]
        assert fc[GEN ** 6] == LD_NS[5]
        vs[0] = fc[GEN ** 11]
        vs[1] = fc[GEN ** 12]
        vs[2] = 1
    elif kd == GEN ** 3:
        assert fc[GEN ** 5] == LD_NS[6]
        assert fc[GEN ** 6] == LD_NS[7]
        vs[0] = fc[GEN ** 11]
        vs[1] = fc[GEN ** 12]
        vs[2] = 1
    elif kd == GEN ** 4:
        assert fc[GEN ** 5] == LD_NS[8]
        assert fc[GEN ** 6] == LD_NS[9]
        vs[0] = fc[GEN ** 11]
        vs[1] = fc[GEN ** 12]
        vs[2] = 1
    else:
        assert kd == GEN ** 5
        assert fc[GEN ** 5] == LD_NS[10]
        assert fc[GEN ** 6] == LD_NS[11]
        vs[0] = 0
        vs[1] = 0
        vs[2] = ld_tie(z, al, 54, fc[GEN ** 11], fc[GEN ** 12])
    ce = ld_cel(z, al, kd, fc[GEN ** 3], fc[GEN ** 4], fc[GEN ** 7], fc[GEN ** 8], fc[GEN ** 9], fc[GEN ** 10], vs[0], vs[1])
    for i in unroll(0, 5):
        u[GEN ** i] = 1
    u[GEN ** 5] = 0
    u[GEN ** 6] = 0
    return 1 / (ce * vs[2]), fb * kd


def ld_refusal(kb, c, u):
    # One refused copy F_cell owes (no child): its value's entry id and head cell (hinted), the head no head of the
    # kind g^kind's (hinted; rf_refused), every refusal since the last cell of that kind (cell 35's g^8 term zero or
    # g^kind). Returns the refusals taken after it, F_cell's fold H(refused-owed || 0 || before || id || head) (state
    # cells 36-37), and what sets cell 35's g^8 term to g^kind; the cell's ingest holds them to F_cell's. It gives piece 4 nothing and the cells owed
    # nothing.
    kd = hint_witness("ld_rfk")
    assert log(kd) < 6
    fr, fcl, flo, fb = ld_flags(c[GEN ** 35], kd)
    rd = HeapBuf(3)
    hint_witness(rd[0:3], "ld_rid")
    rf_refused(kd, rd[GEN ** 2])
    b = HeapBuf(10)
    b[1] = 0
    for i in unroll(0, 3):
        b[GEN ** (1 + i)] = LD_TOW[i]
    b[GEN ** 4] = c[GEN ** 36]
    b[GEN ** 5] = c[GEN ** 37]
    b[GEN ** 6] = rd[1]
    b[GEN ** 7] = rd[GEN]
    b[GEN ** 8] = rd[GEN ** 2]
    b[GEN ** 9] = 0
    o0, o1 = ld_th(kb, b, 3, 45, 80)
    for i in unroll(0, 5):
        u[GEN ** i] = 1
    u[GEN ** 5] = 0
    u[GEN ** 6] = 0
    return o0, o1, (fb + 1) * kd


def ld_ingest(cv, ncg, own):
    kb = HeapBuf(SS_SW)
    u = HeapBuf(7)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    xp = hint_witness("ld_prev")
    assert ncg != 1
    assert log(xp) < log(ncg)
    c = cv * xp ** VS_ALL * GEN ** EC_OFF
    assert c[GEN ** 0] == 41
    irv = hint_witness("ld_irv")
    assert irv * irv == irv
    iws = hint_witness("ld_iws")
    assert iws * iws == iws
    assert iws * irv == 0
    iob = hint_witness("ld_iob")
    assert iob * iob == iob
    assert iob * (irv + iws) == 0
    ite = hint_witness("ld_ite")
    assert ite * ite == ite
    assert ite * (irv + iws + iob) == 0
    itp = hint_witness("ld_itp")
    assert itp * itp == itp
    assert itp * (irv + iws + iob + ite) == 0
    iera = hint_witness("ld_iera")
    assert iera * iera == iera
    assert iera * (irv + iws + iob + ite + itp) == 0
    ibal = hint_witness("ld_ibal")
    assert ibal * ibal == ibal
    assert ibal * (irv + iws + iob + ite + itp + iera) == 0
    ice = hint_witness("ld_ice")
    assert ice * ice == ice
    assert ice * (irv + iws + iob + ite + itp + iera + ibal) == 0
    ivd = hint_witness("ld_ivd")
    assert ivd * ivd == ivd
    assert ivd * (irv + iws + iob + ite + itp + iera + ibal) == 0
    assert ivd * ice == 0
    icl = hint_witness("ld_icl")
    assert icl * icl == icl
    assert icl * (irv + iws + iob + ite + itp + iera + ibal) == 0
    assert icl * (ice + ivd) == 0
    irf = hint_witness("ld_irf")
    assert irf * irf == irf
    assert irf * (irv + iws + iob + ite + itp + iera + ibal) == 0
    assert irf * (ice + ivd + icl) == 0
    assert irv + iws + iob + ite + itp + iera + ibal + ice + ivd + icl + irf == 1
    # A verdict's arm only: whether it is lost (another outcome than the release's), into cell 35's g^2 term.
    lw = StackBuf(1)
    if ivd == 1:
        lv = hint_witness("ld_vlost")
        assert lv * lv == lv
        lw[0] = lv
    else:
        lw[0] = 0
    # What the fact multiplies in: 0 acc, 1 objects required, 2 supplied, 3 F_bal's list, 4 facts taken; 5 F_rv
    # taken, 6 F_bal taken.
    # dv: what the cells owed (cell 23) are multiplied by: 1 / ((z + its element) (z + tie)) for F_cell, a tie for
    # F_verdict and F_claim, else 1.
    # rq: a refusal's fold (the refusal arm only) and what it or a cell adds to cell 35's g^8 term.
    dv = StackBuf(1)
    rq = StackBuf(3)
    if irv == 1:
        ld_rv(kb, cv, ncg, c, u)
        dv[0] = 1
    elif iws == 1:
        ld_ws(kb, cv, ncg, c, u)
        dv[0] = 1
    elif iob == 1:
        ld_obj(kb, cv, ncg, c, u)
        dv[0] = 1
    elif ite == 1:
        ld_terms(kb, cv, ncg, c, u)
        dv[0] = 1
    elif itp == 1:
        ld_tp(kb, cv, ncg, c, u)
        dv[0] = 1
    elif iera == 1:
        ld_era(c, u)
        dv[0] = 1
    elif ibal == 1:
        ld_bal(kb, cv, ncg, c, u)
        dv[0] = 1
    elif ivd == 1:
        dv[0] = ld_verdict(kb, cv, ncg, c, u, lw[0])
    elif icl == 1:
        dv[0] = ld_claim(kb, cv, ncg, c, u)
    elif irf == 1:
        r0, r1, r2 = ld_refusal(kb, c, u)
        rq[0] = r0
        rq[1] = r1
        rq[2] = r2
        dv[0] = 1
    else:
        d0, d1 = ld_cell(kb, cv, ncg, c, u)
        dv[0] = d0
        rq[2] = d1
    own[GEN ** 0] = 41
    own[GEN ** 1] = 0
    for i in unroll(2, 8):
        own[GEN ** i] = c[GEN ** i]
    own[GEN ** 8] = c[GEN ** 8] * u[1]
    for i in unroll(9, 15):
        own[GEN ** i] = c[GEN ** i]
    own[GEN ** 15] = c[GEN ** 15] * u[GEN]
    own[GEN ** 16] = c[GEN ** 16] * u[GEN ** 2]
    own[GEN ** 17] = c[GEN ** 17] * u[GEN ** 3]
    own[GEN ** 18] = c[GEN ** 18] * u[GEN ** 4]
    own[GEN ** 19] = c[GEN ** 19] + u[GEN ** 5]
    own[GEN ** 20] = c[GEN ** 20] + u[GEN ** 6]
    own[GEN ** 21] = c[GEN ** 21]
    own[GEN ** 22] = c[GEN ** 22]
    own[GEN ** 23] = c[GEN ** 23] * dv[0]
    for i in unroll(24, 32):
        own[GEN ** i] = c[GEN ** i]
    own[GEN ** 32] = c[GEN ** 32] + ivd
    for i in unroll(33, 35):
        own[GEN ** i] = c[GEN ** i]
    # Cell 35 (the flags, see ld_flags): a verdict lost XORs its g^2 term; a refusal sets its g^8 term to its kind, a
    # cell clears it. The refusals taken after this node (state cells 36-37): folded by a refusal, cleared by a cell,
    # else kept.
    if irf == 1:
        own[GEN ** 35] = c[GEN ** 35] + GEN ** 8 * rq[2]
        own[GEN ** 36] = rq[0]
        own[GEN ** 37] = rq[1]
    elif ice == 1:
        own[GEN ** 35] = c[GEN ** 35] + GEN ** 8 * rq[2]
        own[GEN ** 36] = 0
        own[GEN ** 37] = 0
    else:
        own[GEN ** 35] = c[GEN ** 35] + GEN ** 2 * lw[0]
        own[GEN ** 36] = c[GEN ** 36]
        own[GEN ** 37] = c[GEN ** 37]
    return


def ld_disch(cv, ncg, own):
    # The carry owing nothing (or AttemptLive's H(KAL || owed)) from the carry and the ladder's last state.
    kb = HeapBuf(SS_SW)
    kl = HeapBuf(6)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    xk = hint_witness("ld_dcarry")
    assert ncg != 1
    assert log(xk) < log(ncg)
    k = cv * xk ** VS_ALL * GEN ** EC_OFF
    assert k[GEN ** 0] == 18
    xl = hint_witness("ld_dlad")
    assert log(xl) < log(ncg)
    l = cv * xl ** VS_ALL * GEN ** EC_OFF
    assert l[GEN ** 0] == 41
    assert l[GEN ** 2] == k[GEN ** 32]
    assert l[GEN ** 3] == k[GEN ** 33]
    assert l[GEN ** 4] == k[GEN ** 14]
    assert l[GEN ** 5] == k[GEN ** 15]
    assert l[GEN ** 8] == l[GEN ** 9]
    assert l[GEN ** 15] == l[GEN ** 16]
    assert l[GEN ** 17] == l[GEN ** 18]
    assert l[GEN ** 19] == 1
    assert l[GEN ** 20] == 1
    assert l[GEN ** 23] == 1
    # A signed escrow leg (Dv not zero): its verdict taken, once.
    assert l[GEN ** 30] == k[GEN ** 36]
    assert l[GEN ** 31] == k[GEN ** 37]
    assert (l[GEN ** 32] + 1) * l[GEN ** 30] == 0
    assert (l[GEN ** 32] + 1) * l[GEN ** 31] == 0
    # The branch, by Core's rule: Realized (rung 3) with no verdict lost, signed (36) or computed (37); Void (rung 5),
    # its own path, with one lost.
    dk = hint_witness("ld_drk")
    assert log(dk) < 6
    fr, fcl, flo, fb = ld_flags(l[GEN ** 35], dk)
    if fr == 1:
        assert flo == 0
        assert fcl == 0
    else:
        assert fr == 0
        assert (flo + 1) * (fcl + 1) == 0
    ow = StackBuf(2)
    if l[GEN ** 21] == 1:
        ow[0] = 0
        ow[1] = 0
    else:
        assert l[GEN ** 21] == 0
        kl[1] = 0
        kl[GEN] = LD_KKAL0
        kl[GEN ** 2] = LD_KKAL1
        kl[GEN ** 3] = k[GEN ** 32]
        kl[GEN ** 4] = k[GEN ** 33]
        kl[GEN ** 5] = 0
        o0, o1 = ss_hash(kb, kl, GEN ** 64)
        ow[0] = o0
        ow[1] = o1
    for i in unroll(0, 32):
        own[GEN ** i] = k[GEN ** i]
    own[GEN ** 32] = ow[0]
    own[GEN ** 33] = ow[1]
    for i in unroll(34, EC_CELLS):
        own[GEN ** i] = k[GEN ** i]
    return
