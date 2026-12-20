# Research build: F_verdict, an escrow verdict at its verdict cell, as Core recognizes it (escrow.rs verdict_occupying:
# EscrowVerdict::decode, then verdict_authority 180-215), read as a stream in segments, each SPX256f signature verified
# in the proof that holds its bytes. The reference is crates/vault_step/src/sofi_verdict_program.rs (resolve, checked
# against Core's verdict_occupying on every row of research/reserve_vectors/vectors/sofi_verdict.bin and the signed
# releases of sofi_release_trader.bin); this file is its program, built from the escrow-terms program's source (its
# label, order and signer checks te_label, te_lt, te_signers, te_hdr, te_one, te_unpack; its tau and K_verdict streams'
# starts TE_T0, TE_K0) and the release segment program's SPX256f check, with this file's constants and functions after.
#
# The read's bytes M: the cell-entry tag and its zero byte (26 bytes), then the verdict, every integer big-endian:
#   00 64 00 01, Y (32), n (u32, 1 to 16), n table entries, the outcome (u32 length 1 to 64, its bytes), the signature
#   count (u32), per signature its signer (00 02 00 00 00 40, the 64-byte key) and its signature (u32 length 49,856,
#   the only length SPX256f verifies, then its bytes).
#   A table entry: its label (u32 length 1 to 64, its bytes, strictly above the last entry's label in byte order, a
#   prefix first), its signer count (u32, 1 to 4), its signers (each 00 02 00 00 00 40 and a 64-byte key, strictly
#   ascending).
# What authority needs, each by constraint: Y and the table derive K_verdict (tau = H(outcome-table || u8(n) || per
# entry u32be(|o|) || o || u8(|signers|) || signers), run from the bytes the entry steps take; K_verdict =
# H(verdict-cell || Y || tau)); the outcome is the label of a table entry (the prover names it, as a query held from
# the head: the entry's label equals it and the outcome's bytes do); the signatures' signers are exactly that entry's,
# in order (their count is the entry's, signature j's signer is the entry's signer j); each signature verifies over
# m = H(statement || K_verdict || u32be(|o|) || o) under its signer's key. A verdict that does not prove its authority
# has no run: no refusal is stated.
#
# Two streams run: the verdict's cell-entry id H(DSM/storage/cell-entry/v1 || 0 || verdict) over the whole verdict, lazy
# (each signature's bytes taken from the cells its check wrote), and tau over the table's bytes as the entries are read.
#
# The fact (F_verdict, 11 cells): its key, the entry id, K_verdict, the outcome (four cells, zero-padded to 64 bytes,
# and g^length: F_terms' query form). The cell reader binds the cell's value id to the entry id; the ladder holds
# K_verdict and the outcome to the carry's Dv (sofi_ladder.py ld_verdict), which the signed terms' arm holds to
# F_terms: the table the signers came from is the terms' (tau derives K_verdict).
# ======================================================================== sofi verdict: constants
# The state between two steps, VD_STW cells (a stride of 64).
VD_P = 0
VD_AT = 1
VD_RUN = 2
VD_IF = 3
VD_ID = 4
VD_TAU = 5
VD_YK = 6
VD_Q = 8
VD_QLEN = 12
VD_PREV = 13
VD_PLEN = 17
VD_FOUND = 18
VD_NS = 19
VD_SK = 20
VD_M = 36
VD_J = 38
VD_STW = 39
# What the next step reads (g^code).
VT_HEAD = 0
VT_ENT = 1
VT_OUT = 2
VT_SIG = 3
VT_DONE = 4
VD_M_OFF = 26
VD_SIG = 49856
# The constants block: a plain BLAKE3's stream, the entry id's, tau's start, K_verdict's start, the statement's start.
VX_E0 = 0
VX_I0 = 48
VX_T0 = 96
VX_K0 = 144
VX_S0 = 192
VD_KB = 240
VD_I0 = VD_I0_PLACEHOLDER
VD_S0 = VD_S0_PLACEHOLDER
VD_DW = 2 + VD_STW + 2 * SS_SW
VD_STATE0 = VD_STATE0_PLACEHOLDER
VD_STATE1 = VD_STATE1_PLACEHOLDER
VD_START0 = VD_START0_PLACEHOLDER
VD_START1 = VD_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-verdict/v1 || 0).
VD_KFACT0 = VD_KFACT0_PLACEHOLDER
VD_KFACT1 = VD_KFACT1_PLACEHOLDER
# ======================================================================== sofi verdict: functions


def vd_consts():
    kb = HeapBuf(VD_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (VX_E0 + i)] = SS_E0[i]
        kb[GEN ** (VX_I0 + i)] = VD_I0[i]
        kb[GEN ** (VX_T0 + i)] = TE_T0[i]
        kb[GEN ** (VX_K0 + i)] = TE_K0[i]
        kb[GEN ** (VX_S0 + i)] = VD_S0[i]
    return kb


@inline
def vd_copy(s, t, a: Const, b: Const):
    for i in unroll(a, b):
        t[GEN ** i] = s[GEN ** i]
    return


def vd_keys(src, t, x1, n: Const):
    # The n signers' keys from x1 (each after its six-byte head) into the state's key cells, zeros after.
    for j in unroll(0, n):
        k = as_take(src, x1 * GEN ** (70 * j + 6), GEN ** 4)
        for c in unroll(0, 4):
            t[GEN ** (VD_SK + 4 * j + c)] = k[GEN ** c]
    for j in unroll(n, 4):
        for c in unroll(0, 4):
            t[GEN ** (VD_SK + 4 * j + c)] = 0
    return 1


def vd_head(src, kb, s, t):
    # The envelope 00 64 00 01, Y, the table's count n (1 to 16; tau begins with u8(n)); the prover's outcome.
    qb = HeapBuf(4)
    nb = HeapBuf(3)
    p = s[1]
    assert s[GEN ** VD_AT] == GEN ** VT_HEAD
    w = as_at(src, p)
    assert w[0] == 1
    assert w[1] == GEN ** 100
    assert w[2] == 1
    assert w[3] == GEN
    yk = as_take(src, p * GEN ** 4, GEN ** 2)
    wn = as_at(src, p * GEN ** 36)
    te_one(wn)
    gn = wn[3]
    assert gn != 1
    assert log(gn) < 17
    hint_witness(qb[0:4], "vd_q")
    ql = hint_witness("vd_ql")
    assert log(ql) < 65
    nb[1] = 0
    nb[GEN] = wn[19]
    nb[GEN ** 2] = 0
    tau = ss_run(kb * GEN ** VX_T0, nb, GEN ** 16, GEN)
    t[1] = p * GEN ** 40
    t[GEN ** VD_AT] = GEN ** VT_ENT
    t[GEN ** VD_RUN] = gn
    vd_copy(s, t, VD_IF, VD_TAU)
    t[GEN ** VD_TAU] = tau
    t[GEN ** VD_YK] = yk[1]
    t[GEN ** (VD_YK + 1)] = yk[GEN]
    for c in unroll(0, 4):
        t[GEN ** (VD_Q + c)] = qb[GEN ** c]
    t[GEN ** VD_QLEN] = ql
    for c in unroll(0, 4):
        t[GEN ** (VD_PREV + c)] = 0
    t[GEN ** VD_PLEN] = 1
    t[GEN ** VD_FOUND] = 0
    t[GEN ** VD_NS] = 1
    for i in unroll(VD_SK, VD_M + 2):
        t[GEN ** i] = 0
    t[GEN ** VD_J] = 1
    return 1


def vd_entry(src, kb, s, t):
    # One table entry: its label (1 to 64 bytes, above the last), its signers (1 to 4, SPX256f's, ascending); tau
    # after it. When the prover says it is the outcome's: the label is the query and its signers are kept. After the
    # last entry, K_verdict.
    lab = HeapBuf(4)
    gn = HeapBuf(64)
    pn = HeapBuf(64)
    gq = HeapBuf(64)
    pq = HeapBuf(64)
    nb = HeapBuf(3)
    kbuf = HeapBuf(6)
    p = s[1]
    assert s[GEN ** VD_AT] == GEN ** VT_ENT
    wl = as_at(src, p)
    te_one(wl)
    gl = wl[3]
    assert gl != 1
    assert log(gl) < 65
    xl = p * GEN ** 4
    te_label(src, xl, gl, lab, gn, pn)
    for c in unroll(0, 4):
        te_unpack(s[GEN ** (VD_PREV + c)], gq, pq, 16 * c)
    te_lt(gq, pq, gn, pn, s[GEN ** VD_PLEN], gl)
    xs = xl * gl
    ws = as_at(src, xs)
    te_one(ws)
    gs = ws[3]
    assert gs != 1
    assert log(gs) < 5
    x1 = xs * GEN ** 4
    xe = match(log(gs / GEN), range(0, 4), lambda n: te_signers(src, x1, n + 1))
    e = hint_witness("vd_eq")
    assert e * e == e
    if e == 1:
        assert s[GEN ** VD_FOUND] == 0
        assert gl == s[GEN ** VD_QLEN]
        for c in unroll(0, 4):
            assert lab[GEN ** c] == s[GEN ** (VD_Q + c)]
        t[GEN ** VD_FOUND] = 1
        t[GEN ** VD_NS] = gs
        r = match(log(gs / GEN), range(0, 4), lambda n: vd_keys(src, t, x1, n + 1))
    else:
        vd_copy(s, t, VD_FOUND, VD_M)
    nb[1] = 0
    nb[GEN] = ws[19]
    nb[GEN ** 2] = 0
    t1 = ss_run(s[GEN ** VD_TAU], src, p, GEN ** 4 * gl)
    t2 = ss_run(t1, nb, GEN ** 16, GEN)
    t3 = ss_run(t2, src, x1, xe / x1)
    left = s[GEN ** VD_RUN] / GEN
    t[1] = xe
    vd_copy(s, t, VD_IF, VD_TAU)
    vd_copy(s, t, VD_Q, VD_PREV)
    for c in unroll(0, 4):
        t[GEN ** (VD_PREV + c)] = lab[GEN ** c]
    t[GEN ** VD_PLEN] = gl
    vd_copy(s, t, VD_M, VD_STW)
    if left == 1:
        td = ss_final(t3)
        kbuf[1] = 0
        kbuf[GEN] = s[GEN ** VD_YK]
        kbuf[GEN ** 2] = s[GEN ** (VD_YK + 1)]
        kbuf[GEN ** 3] = td[0]
        kbuf[GEN ** 4] = td[1]
        kbuf[GEN ** 5] = 0
        kv = ss_final(ss_run(kb * GEN ** VX_K0, kbuf, GEN ** 16, GEN ** 64))
        t[GEN ** VD_AT] = GEN ** VT_OUT
        t[GEN ** VD_RUN] = 1
        t[GEN ** VD_TAU] = kb * GEN ** VX_T0
        t[GEN ** VD_YK] = kv[0]
        t[GEN ** (VD_YK + 1)] = kv[1]
    else:
        t[GEN ** VD_AT] = GEN ** VT_ENT
        t[GEN ** VD_RUN] = left
        t[GEN ** VD_TAU] = t3
        t[GEN ** VD_YK] = s[GEN ** VD_YK]
        t[GEN ** (VD_YK + 1)] = s[GEN ** (VD_YK + 1)]
    return 1


def vd_out(src, kb, s, t):
    # The outcome: the query an entry had (so a label of the table), its bytes the query's; m over K_verdict and it;
    # the signature count, the outcome entry's signer count.
    lab = HeapBuf(4)
    gn = HeapBuf(64)
    pn = HeapBuf(64)
    kbuf = HeapBuf(4)
    p = s[1]
    assert s[GEN ** VD_AT] == GEN ** VT_OUT
    assert s[GEN ** VD_FOUND] == 1
    wl = as_at(src, p)
    te_one(wl)
    gl = wl[3]
    assert gl == s[GEN ** VD_QLEN]
    te_label(src, p * GEN ** 4, gl, lab, gn, pn)
    for c in unroll(0, 4):
        assert lab[GEN ** c] == s[GEN ** (VD_Q + c)]
    kbuf[1] = 0
    kbuf[GEN] = s[GEN ** VD_YK]
    kbuf[GEN ** 2] = s[GEN ** (VD_YK + 1)]
    kbuf[GEN ** 3] = 0
    m1 = ss_run(kb * GEN ** VX_S0, kbuf, GEN ** 16, GEN ** 32)
    m2 = ss_run(m1, src, p, GEN ** 4 * gl)
    md = ss_final(m2)
    xc = p * GEN ** 4 * gl
    wc = as_at(src, xc)
    te_one(wc)
    assert wc[3] == s[GEN ** VD_NS]
    t[1] = xc * GEN ** 4
    t[GEN ** VD_AT] = GEN ** VT_SIG
    t[GEN ** VD_RUN] = s[GEN ** VD_NS]
    vd_copy(s, t, VD_IF, VD_M)
    t[GEN ** VD_M] = md[0]
    t[GEN ** (VD_M + 1)] = md[1]
    t[GEN ** VD_J] = 1
    return 1


def vd_sig(src, kb, s, t):
    # Signature j: its signer the outcome entry's signer j (SPX256f's head, the key), its length 49,856; verified over
    # m under that key where its bytes are, the entry id taking the bytes before it from M's cells and its bytes from
    # the cells the check wrote.
    p = s[1]
    assert s[GEN ** VD_AT] == GEN ** VT_SIG
    w = as_at(src, p)
    te_hdr(w)
    key = as_take(src, p * GEN ** 6, GEN ** 4)
    j = s[GEN ** VD_J]
    kp = s * GEN ** VD_SK * j ** 4
    for c in unroll(0, 4):
        assert key[GEN ** c] == kp[GEN ** c]
    ws = as_at(src, p * GEN ** 70)
    assert ws[0] == 1
    assert ws[1] == 1
    assert ws[2] == GEN ** 194
    assert ws[3] == GEN ** 192
    x = p * GEN ** 74
    i1 = ss_flush(s[GEN ** VD_ID], src, s[GEN ** VD_IF], x)
    so = bs_sigbuf()
    sx_verify(key[1], key[GEN], key[GEN ** 2], key[GEN ** 3], s[GEN ** VD_M], s[GEN ** (VD_M + 1)], so / GEN)
    i2 = ss_run(i1, so / GEN ** 4, GEN ** 64, GEN ** VD_SIG)
    p2 = x * GEN ** VD_SIG
    left = s[GEN ** VD_RUN] / GEN
    t[1] = p2
    if left == 1:
        t[GEN ** VD_AT] = GEN ** VT_DONE
        t[GEN ** VD_RUN] = 1
    else:
        t[GEN ** VD_AT] = GEN ** VT_SIG
        t[GEN ** VD_RUN] = left
    t[GEN ** VD_IF] = p2
    t[GEN ** VD_ID] = i2
    vd_copy(s, t, VD_TAU, VD_J)
    t[GEN ** VD_J] = j * GEN
    return 1


def vd_steps(src, kb, sts, n):
    # n steps from the state at sts, each writing the next VD_STW cells on (a stride of 64).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        s = sts * i32 * i32
        t = s * GEN ** 64
        op = hint_witness("vd_op")
        assert log(op) < 4
        done = match(log(op), range(0, 1), lambda k: vd_head(src, kb, s, t), range(1, 2), lambda k: vd_entry(src, kb, s, t), range(2, 3), lambda k: vd_out(src, kb, s, t), range(3, 4), lambda k: vd_sig(src, kb, s, t))
    return 1


def vd_digest(kb, s):
    # The digest of the state s: its cells (the two stream pointers as zero) and the two streams' cells.
    b = HeapBuf(VD_DW + 2)
    b[1] = 0
    b[GEN] = VD_STATE0
    b[GEN ** 2] = VD_STATE1
    for i in unroll(0, VD_STW):
        if const(i == VD_ID):
            b[GEN ** (3 + i)] = 0
        elif const(i == VD_TAU):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    sk = s[GEN ** VD_ID]
    bk = b * GEN ** (3 + VD_STW)
    for xi in mul_range(1, GEN ** SS_SW):
        bk[xi] = sk[xi]
    sa = s[GEN ** VD_TAU]
    ba = b * GEN ** (3 + VD_STW + SS_SW)
    for xi in mul_range(1, GEN ** SS_SW):
        ba[xi] = sa[xi]
    b[GEN ** (VD_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * VD_DW))
    return d0, d1


def vd_segment():
    # One segment proof's work: the read from the state the previous segment's digest names (or the verdict's start)
    # over M's bytes from that state's position, and the digest of the state it ends at or, the last, F_verdict.
    fi = hint_witness("vd_first")
    la = hint_witness("vd_last")
    c0 = hint_witness("vd_c0")
    nch = hint_witness("vd_nch")
    n = hint_witness("vd_steps")
    assert fi * fi == fi
    assert la * la == la
    assert log(nch) < 65536
    assert log(n) < 256
    q2 = nch * nch
    q4 = q2 * q2
    q8 = q4 * q4
    buf = HeapBuf(q8 * q8)
    n2 = n * n
    n4 = n2 * n2
    n8 = n4 * n4
    n16 = n8 * n8
    n32 = n16 * n16
    n64 = n32 * n32
    sts = HeapBuf(n64 * GEN ** 64)
    raw = HeapBuf(VD_STW)
    sw = HeapBuf(SS_SW)
    tw = HeapBuf(SS_SW)
    fs = HeapBuf(VD_STW)
    fb = HeapBuf(13)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = vd_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "vd_src")
    src = buf / c0
    if fi == 1:
        for i in unroll(0, VD_STW):
            if const(i == VD_P):
                sts[GEN ** i] = GEN ** VD_M_OFF
            elif const(i == VD_AT):
                sts[GEN ** i] = GEN ** VT_HEAD
            elif const(i == VD_RUN):
                sts[GEN ** i] = 1
            elif const(i == VD_IF):
                sts[GEN ** i] = GEN ** VD_M_OFF
            elif const(i == VD_ID):
                sts[GEN ** i] = kb * GEN ** VX_I0
            elif const(i == VD_TAU):
                sts[GEN ** i] = kb * GEN ** VX_T0
            elif const(i == VD_PLEN):
                sts[GEN ** i] = 1
            elif const(i == VD_NS):
                sts[GEN ** i] = 1
            elif const(i == VD_QLEN):
                sts[GEN ** i] = 1
            elif const(i == VD_J):
                sts[GEN ** i] = 1
            else:
                sts[GEN ** i] = 0
        io[0] = VD_START0
        io[1] = VD_START1
    else:
        hint_witness(raw[0:VD_STW], "vd_s0")
        hint_witness(sw[0:SS_SW], "vd_sw")
        hint_witness(tw[0:SS_SW], "vd_tw")
        for i in unroll(0, VD_STW):
            if const(i == VD_ID):
                sts[GEN ** i] = sw
            elif const(i == VD_TAU):
                sts[GEN ** i] = tw
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = vd_digest(kb, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = vd_steps(src, kb, sts, n)
    f = sts * n64
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        # The verdict's end, after its last signature: its entry id, and the fact.
        assert f[GEN ** VD_AT] == GEN ** VT_DONE
        idd = ss_flush(f[GEN ** VD_ID], src, f[GEN ** VD_IF], x1)
        vid = ss_final(idd)
        fb[1] = 0
        fb[GEN] = VD_KFACT0
        fb[GEN ** 2] = VD_KFACT1
        fb[GEN ** 3] = vid[0]
        fb[GEN ** 4] = vid[1]
        fb[GEN ** 5] = f[GEN ** VD_YK]
        fb[GEN ** 6] = f[GEN ** (VD_YK + 1)]
        for c in unroll(0, 4):
            fb[GEN ** (7 + c)] = f[GEN ** (VD_Q + c)]
        fb[GEN ** 11] = f[GEN ** VD_QLEN]
        fb[GEN ** 12] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 11))
        oo[0] = e0
        oo[1] = e1
    else:
        # The entry id's stream takes M's bytes to the segment's end, and from there in the next.
        fr = f[GEN ** VD_IF]
        st = f[GEN ** VD_ID]
        nf = ss_flush(st, src, fr, x1)
        fs[GEN ** VD_IF] = x1
        fs[GEN ** VD_ID] = nf
        for i in unroll(0, VD_STW):
            if const(((i + 256 - VD_IF) // 256) * (1 - (i + 256 - VD_ID - 1) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        o0, o1 = vd_digest(kb, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]
