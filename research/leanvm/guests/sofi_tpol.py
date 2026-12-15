# Research build: a token's policy as SoFi validation reads it (validation.rs vault_tokens_permitted): the
# TokenPolicyV3 bytes held under a token's commit, re-hashed under TAG_DSM_POLICY (domain_hash_bytes), parsed as Core's
# parse_token_policy parses them, and asked check_market_leg_permitted's one question, whether the token is
# transferable. The reference is crates/vault_step/src/sofi_tpol_program.rs; this file is its program. It runs the
# successor read's own policy arms (guests/succ_seg.py: ss_phead, ss_prule, ss_pkey, ss_ptext, ss_text, ss_key,
# unchanged) on a state of the successor read's layout (SS_STW cells, SQ_*) over the policy alone, with its own
# dispatch, its own copies of the two arms that end a policy (the allowlist's head, a piece of the allowlist's ids),
# and its own end: where the successor read's ss_polfin asserts transferable (a transfer's rule), this one states it.
#
# The read's bytes M, one hinted copy of cells (src): SS_M_OFF bytes the read does not take, then the policy's bytes.
# The first segment begins from a constant (TP_START, no state's digest): the commit the policy must re-hash to and the
# policy's end are hinted there, the end within 1 MiB of the policy's first byte. The end is checked by the head
# (TokenPolicyV3's one field runs exactly to it) and the commit where the policy ends (its digest under TAG_DSM_POLICY),
# so a run whose hints name another end or another commit has no proof. The commit is the signer keys' fingerprint
# challenge (ss_key, at SQ_PC) as in the successor read: it is fixed by the bytes the fingerprints are of.
#
# Bytes that do not parse have no proof (no run gets past the arm whose rule they break). Core's verdict on them,
# TokenPolicyDoesNotParse, needs a vault of an accepted lineage whose token's policy does not parse, which no creation
# admits (sofi_tpol_program.rs). A policy that parses proves, transferable or not.
#
# The fact (F_tp): H(cells: H(DSM/economic-proof/sofi-token-policy/v1 || 0), the commit the bytes hash to, g^t, t the
# transferable flag). That the commit is the token's (Core's NonVerifyingObject otherwise, Incomplete) and that t is
# 1 (TokenNotTransferable otherwise) are the fact's reader's.
# ======================================================================== sofi token policy: constants
TP_KIND = 39
TP_DW = 2 + SS_STW + SS_SW
TP_STATE0 = TP_STATE0_PLACEHOLDER
TP_STATE1 = TP_STATE1_PLACEHOLDER
TP_START0 = TP_START0_PLACEHOLDER
TP_START1 = TP_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-token-policy/v1 || 0).
TP_KFACT0 = TP_KFACT0_PLACEHOLDER
TP_KFACT1 = TP_KFACT1_PLACEHOLDER
# ======================================================================== sofi token policy: functions


def tp_polfin(src, s, pend):
    # The policy is read to its end: its stream takes its bytes up to the end, and its digest is the commit the first
    # segment named. Answers the stream and the transferable flag (1 or g).
    pl = ss_flush(s[GEN ** SQ_POL], src, s[GEN ** SQ_POLF], pend)
    d = ss_final(pl)
    assert d[0] == s[GEN ** SQ_PC]
    assert d[1] == s[GEN ** (SQ_PC + 1)]
    burn, move, allow = ss_flags(s[GEN ** SQ_FLG])
    return pl, move


def tp_piece(src, kb, s, t):
    # A piece of the allowlist's ids (the one run of the policy no byte of which the parse reads): the prover's count
    # of its bytes, one at least and no more than are left. When it ends the run, the policy has ended.
    p = s[1]
    run = s[GEN ** SQ_RUN]
    rk = s[GEN ** SQ_RK]
    assert s[GEN ** SQ_AT] == GEN ** SA_RUN
    assert rk == GEN ** SR_IDS
    tk = hint_witness("ss_take")
    ss_le(GEN, tk)
    ss_le(tk, run)
    r2 = run / tk
    p2 = p * tk
    if r2 == 1:
        pl, mv = tp_polfin(src, s, p2)
        ss_ctl(t, p2, GEN ** SA_SIGLEN, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], 1, 1)
        ss_strs(t, s[GEN ** SQ_TIPF], s[GEN ** SQ_ODF], 1, s[GEN ** SQ_TIP], s[GEN ** SQ_OD], pl)
        t[GEN ** SQ_RES] = mv
        ss_keep(s, t, SQ_RES, SQ_RES + 1, 0, 0)
    else:
        ss_ctl(t, p2, GEN ** SA_RUN, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], r2, rk)
        ss_same(s, t)
        ss_keep(s, t, 0, 0, 0, 0)
    return 1


def tp_pallow(src, kb, s, t):
    # The allowlist, as ss_pallow reads it: its kind (0 none, its count 0; 1 inline, its count not 0) and count (u16,
    # big-endian); the allowlist flag set exactly when ids are carried; the ids (32 bytes each) end the blob. Their
    # run begins, or, none, the policy has ended.
    p = s[1]
    pend = s[GEN ** SQ_PEND]
    assert s[GEN ** SQ_AT] == GEN ** SA_PALLOW
    o, jn, em = ss_take(src, p, GEN ** 3, 1)
    w = ss_bytes(o[1])
    assert log(w[0]) < 2
    gc = ss_u16(w, 1)
    burn, move, allow = ss_flags(s[GEN ** SQ_FLG])
    if w[0] == 1:
        assert gc == 1
        assert allow == 1
    else:
        assert gc != 1
        assert allow == GEN
    g2 = gc * gc
    g4 = g2 * g2
    g8 = g4 * g4
    g16 = g8 * g8
    g32 = g16 * g16
    p2 = p * GEN ** 3
    assert p2 * g32 == pend
    if gc == 1:
        pl, mv = tp_polfin(src, s, p2)
        ss_ctl(t, p2, GEN ** SA_SIGLEN, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], 1, 1)
        ss_strs(t, s[GEN ** SQ_TIPF], s[GEN ** SQ_ODF], 1, s[GEN ** SQ_TIP], s[GEN ** SQ_OD], pl)
        t[GEN ** SQ_RES] = mv
        ss_keep(s, t, SQ_RES, SQ_RES + 1, 0, 0)
    else:
        ss_ctl(t, p2, GEN ** SA_RUN, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], g32, GEN ** SR_IDS)
        ss_same(s, t)
        ss_keep(s, t, 0, 0, 0, 0)
    return 1


def tp_steps(src, kb, sts, n):
    # n steps from the state at sts, each writing the next SS_STW cells on. The arms are the successor read's policy
    # arms, numbered as there (23 .. 33).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        s = sts * i32 * i16 * i4 * ig
        t = s * GEN ** SS_STW
        opx = hint_witness("tp_op")
        op = opx / GEN ** 23
        assert log(op) < 11
        done = match(log(op), range(0, 1), lambda k: tp_piece(src, kb, s, t), range(1, 2), lambda k: ss_text(src, kb, s, t), range(2, 3), lambda k: ss_key(src, kb, s, t), range(3, 4), lambda k: ss_phead(src, kb, s, t), range(4, 5), lambda k: ss_prule(src, kb, s, t), range(5, 6), lambda k: ss_pkey(src, kb, s, t), range(6, 10), lambda k: ss_ptext(src, kb, s, t, k - 6), range(10, 11), lambda k: tp_pallow(src, kb, s, t))
    return 1


def tp_digest(kb, s):
    # The digest of the state s: its cells (the three stream pointers as zero) and the policy stream's cells.
    b = HeapBuf(TP_DW + 2)
    b[1] = 0
    b[GEN] = TP_STATE0
    b[GEN ** 2] = TP_STATE1
    for i in unroll(0, SS_STW):
        if const(((i + 256 - SQ_TIP) // 256) * (1 - (i + 256 - SQ_POL - 1) // 256) == 1):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    sk = s[GEN ** SQ_POL]
    bk = b * GEN ** (3 + SS_STW)
    for xi in mul_range(1, GEN ** SS_SW):
        bk[xi] = sk[xi]
    b[GEN ** (TP_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * TP_DW))
    return d0, d1


def tp_start(kb, s):
    # The state before the policy's first byte: its head next, the policy's stream taking its bytes from there, no
    # other stream taking any; the commit and the end hinted.
    pc = StackBuf(2)
    hint_witness(pc, "tp_commit")
    pend = hint_witness("tp_pend")
    ss_le(GEN ** (SS_M_OFF + 1), pend)
    ss_le(pend, GEN ** SS_M_END)
    for i in unroll(0, SS_STW):
        if const(i == 0):
            s[GEN ** i] = GEN ** SS_M_OFF
        elif const(i == SQ_AT):
            s[GEN ** i] = GEN ** SA_PHEAD
        elif const(i == SQ_OPE):
            s[GEN ** i] = pend
        elif const(i == SQ_POLF):
            s[GEN ** i] = GEN ** SS_M_OFF
        elif const(i == SQ_PEND):
            s[GEN ** i] = pend
        elif const(i // SQ_TIP == 0):
            s[GEN ** i] = 1
        elif const(i == SQ_TIP):
            s[GEN ** i] = kb * GEN ** SK_E0
        elif const(i == SQ_OD):
            s[GEN ** i] = kb * GEN ** SK_E0
        elif const(i == SQ_POL):
            s[GEN ** i] = kb * GEN ** SK_POL0
        elif const(i == SQ_KIND):
            s[GEN ** i] = TP_KIND
        elif const(i == SQ_PC):
            s[GEN ** i] = pc[0]
        elif const(i == SQ_PC + 1):
            s[GEN ** i] = pc[1]
        elif const(((i + 256 - SQ_FLG) // 256) * (1 - (i + 256 - SQ_ACC) // 256) == 1):
            s[GEN ** i] = 1
        else:
            s[GEN ** i] = 0
    return


def tp_segment():
    # One segment proof's work: the read from the state the previous segment's digest names (or the policy's start)
    # over M's bytes from that state's position, and the digest of the state it ends at or, the last, F_tp.
    fi = hint_witness("tp_first")
    la = hint_witness("tp_last")
    c0 = hint_witness("tp_c0")
    nch = hint_witness("tp_nch")
    n = hint_witness("tp_steps")
    assert fi * fi == fi
    assert la * la == la
    assert log(nch) < 65536
    assert log(n) < 4096
    q2 = nch * nch
    q4 = q2 * q2
    q8 = q4 * q4
    buf = HeapBuf(q8 * q8)
    n2 = n * n
    n4 = n2 * n2
    n8 = n4 * n4
    n16 = n8 * n8
    n32 = n16 * n16
    nst = n32 * n16 * n4 * n
    sts = HeapBuf(nst * GEN ** SS_STW)
    raw = HeapBuf(SS_STW)
    sw = HeapBuf(SS_SW)
    fs = HeapBuf(SS_STW)
    fb = HeapBuf(8)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = ss_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "tp_src")
    src = buf / c0
    if fi == 1:
        tp_start(kb, sts)
        io[0] = TP_START0
        io[1] = TP_START1
    else:
        hint_witness(raw[0:SS_STW], "tp_s0")
        hint_witness(sw[0:SS_SW], "tp_sw")
        for i in unroll(0, SS_STW):
            if const(i == SQ_POL):
                sts[GEN ** i] = sw
            elif const(((i + 256 - SQ_TIP) // 256) * (1 - (i + 256 - SQ_OD - 1) // 256) == 1):
                sts[GEN ** i] = kb * GEN ** SK_E0
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = tp_digest(kb, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = tp_steps(src, kb, sts, n)
    f = sts * nst
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        # The policy's end: F_tp.
        assert f[GEN ** SQ_AT] == GEN ** SA_SIGLEN
        assert x1 == f[GEN ** SQ_PEND]
        fb[1] = 0
        fb[GEN] = TP_KFACT0
        fb[GEN ** 2] = TP_KFACT1
        fb[GEN ** 3] = f[GEN ** SQ_PC]
        fb[GEN ** 4] = f[GEN ** (SQ_PC + 1)]
        fb[GEN ** 5] = f[GEN ** SQ_RES]
        fb[GEN ** 6] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 5))
        oo[0] = e0
        oo[1] = e1
    else:
        # The policy's stream, while it takes bytes, takes them to the segment's end, and from there in the next.
        fr = f[GEN ** SQ_POLF]
        st = f[GEN ** SQ_POL]
        if fr == 1:
            fs[GEN ** SQ_POLF] = 1
            fs[GEN ** SQ_POL] = st
        else:
            nf = ss_flush(st, src, fr, x1)
            fs[GEN ** SQ_POLF] = x1
            fs[GEN ** SQ_POL] = nf
        for i in unroll(0, SS_STW):
            if const((i + 256 - SQ_POLF) // 256 * (1 - (i + 256 - SQ_POLF - 1) // 256) + (i + 256 - SQ_POL) // 256 * (1 - (i + 256 - SQ_POL - 1) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        o0, o1 = tp_digest(kb, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]
