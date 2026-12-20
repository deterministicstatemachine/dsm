# Research build: F_refusal, a value refused by Core's recognizer at a cell kind the SoFi ladder reads, refused at the
# value's leading bytes (its class): no head the kind's recognizer reads on begins it. The reference is
# crates/vault_step/src/sofi_refusal_program.rs (refused, checked against Core's recognizers on every probe of
# research/reserve_vectors/vectors/sofi_refusal.bin and on every cell Core read for T's and U's positions).
#
# The heads, by kind g^k (k = 0 fulfillment, 1 root, 2 attempt, 3 start, 4 match, 5 verdict): 00 5C; 0A or 00 7A;
# 00 5E; 00 6B; 00 69 or 00 6A; 00 64. An empty value is no head's; a one-byte value is the root's 0A only.
#
# The read's bytes M: the cell-entry tag and its zero byte (26 bytes), then the value (0 to 1,114,112 bytes), read in
# segments, the value's cell-entry id H(DSM/storage/cell-entry/v1 || 0 || value) streamed over it. The first segment
# takes the value's length and kind (hinted) and checks the leading bytes; the last ends the stream at the value's end.
#
# The fact (F_refusal, 6 cells): its key, the kind's namespace's plain BLAKE3, the value's entry id. The ladder
# (sofi_ladder.py ld_refusal) folds the id into the refusals the next cell owes, of that kind.
# ======================================================================== sofi refusal: constants
# The state between two segments, RF_STW cells: the position, the id stream, the value's end, g^kind.
RF_P = 0
RF_ID = 1
RF_PE = 2
RF_GK = 3
RF_STW = 4
RF_M_OFF = 26
RF_DW = 2 + RF_STW + SS_SW
# The constants block: a plain BLAKE3's stream, the entry id's.
RX_E0 = 0
RX_I0 = 48
RF_KB = 96
RF_I0 = RF_I0_PLACEHOLDER
RF_STATE0 = RF_STATE0_PLACEHOLDER
RF_STATE1 = RF_STATE1_PLACEHOLDER
RF_START0 = RF_START0_PLACEHOLDER
RF_START1 = RF_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-refusal/v1 || 0); each kind's namespace's plain BLAKE3 (two cells each).
RF_KFACT0 = RF_KFACT0_PLACEHOLDER
RF_KFACT1 = RF_KFACT1_PLACEHOLDER
RF_NS = RF_NS_PLACEHOLDER
# ======================================================================== sofi refusal: functions


def rf_consts():
    kb = HeapBuf(RF_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (RX_E0 + i)] = SS_E0[i]
        kb[GEN ** (RX_I0 + i)] = RF_I0[i]
    return kb


def rf_head(src, gk, ln):
    # The value's leading bytes are no head of the kind g^k's (its length g^ln; bytes past the value are not read).
    w = as_at(src, GEN ** RF_M_OFF)
    if ln == 1:
        # Empty: no head's.
        assert gk != 0
    elif ln == GEN:
        # One byte: no head's but the root's 0A.
        if gk == GEN:
            assert w[0] != GEN ** 10
        else:
            assert gk != 0
    else:
        d = hint_witness("rf_d")
        assert d * d == d
        if gk == 1:
            if d == 0:
                assert w[0] != 1
            else:
                assert w[1] != GEN ** 92
        elif gk == GEN:
            assert w[0] != GEN ** 10
            if d == 0:
                assert w[0] != 1
            else:
                assert w[1] != GEN ** 122
        elif gk == GEN ** 2:
            if d == 0:
                assert w[0] != 1
            else:
                assert w[1] != GEN ** 94
        elif gk == GEN ** 3:
            if d == 0:
                assert w[0] != 1
            else:
                assert w[1] != GEN ** 107
        elif gk == GEN ** 4:
            if d == 0:
                assert w[0] != 1
            else:
                assert (w[1] + GEN ** 105) * (w[1] + GEN ** 106) != 0
        else:
            assert gk == GEN ** 5
            if d == 0:
                assert w[0] != 1
            else:
                assert w[1] != GEN ** 100
    return 1


def rf_ns(gk, f):
    # The kind g^k's namespace's plain BLAKE3 into f[3], f[4].
    if gk == 1:
        f[GEN ** 3] = RF_NS[0]
        f[GEN ** 4] = RF_NS[1]
    elif gk == GEN:
        f[GEN ** 3] = RF_NS[2]
        f[GEN ** 4] = RF_NS[3]
    elif gk == GEN ** 2:
        f[GEN ** 3] = RF_NS[4]
        f[GEN ** 4] = RF_NS[5]
    elif gk == GEN ** 3:
        f[GEN ** 3] = RF_NS[6]
        f[GEN ** 4] = RF_NS[7]
    elif gk == GEN ** 4:
        f[GEN ** 3] = RF_NS[8]
        f[GEN ** 4] = RF_NS[9]
    else:
        assert gk == GEN ** 5
        f[GEN ** 3] = RF_NS[10]
        f[GEN ** 4] = RF_NS[11]
    return 1


def rf_digest(kb, s):
    # The digest of the state s: its cells (the stream pointer as zero) and the id stream's cells.
    b = HeapBuf(RF_DW + 2)
    b[1] = 0
    b[GEN] = RF_STATE0
    b[GEN ** 2] = RF_STATE1
    b[GEN ** 3] = s[GEN ** RF_P]
    b[GEN ** 4] = 0
    b[GEN ** 5] = s[GEN ** RF_PE]
    b[GEN ** 6] = s[GEN ** RF_GK]
    sk = s[GEN ** RF_ID]
    bk = b * GEN ** (3 + RF_STW)
    for xi in mul_range(1, GEN ** SS_SW):
        bk[xi] = sk[xi]
    b[GEN ** (RF_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * RF_DW))
    return d0, d1


def rf_segment():
    # One segment proof's work: from the state the previous segment's digest names (or, the first, the value's head
    # checked), the id stream over M's bytes to this segment's end, and the digest of the state it ends at or, the
    # last, F_refusal.
    fi = hint_witness("rf_first")
    la = hint_witness("rf_last")
    c0 = hint_witness("rf_c0")
    nch = hint_witness("rf_nch")
    assert fi * fi == fi
    assert la * la == la
    assert log(nch) < 65536
    q2 = nch * nch
    q4 = q2 * q2
    q8 = q4 * q4
    buf = HeapBuf(q8 * q8)
    st = HeapBuf(RF_STW)
    sw = HeapBuf(SS_SW)
    raw = HeapBuf(RF_STW)
    fs = HeapBuf(RF_STW)
    fb = HeapBuf(8)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = rf_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "rf_src")
    src = buf / c0
    if fi == 1:
        # The value's length g^(2048 h + l), h at most 544, l below 2048: at most 1,116,159 bytes (a cell holds at
        # most 1,114,112; a longer value is never a copy whose refusal a cell owes).
        lh = hint_witness("rf_lh")
        ll = hint_witness("rf_ll")
        gk = hint_witness("rf_gk")
        assert log(lh) < 545
        assert log(ll) < 2048
        h2 = lh * lh
        h4 = h2 * h2
        h8 = h4 * h4
        h16 = h8 * h8
        h32 = h16 * h16
        h64 = h32 * h32
        h128 = h64 * h64
        h256 = h128 * h128
        h512 = h256 * h256
        h1024 = h512 * h512
        ln = h1024 * h1024 * ll
        assert log(gk) < 6
        rf_head(src, gk, ln)
        st[GEN ** RF_P] = GEN ** RF_M_OFF
        st[GEN ** RF_ID] = kb * GEN ** RX_I0
        st[GEN ** RF_PE] = GEN ** RF_M_OFF * ln
        st[GEN ** RF_GK] = gk
        io[0] = RF_START0
        io[1] = RF_START1
    else:
        hint_witness(raw[0:RF_STW], "rf_s0")
        hint_witness(sw[0:SS_SW], "rf_sw")
        st[GEN ** RF_P] = raw[GEN ** RF_P]
        st[GEN ** RF_ID] = sw
        st[GEN ** RF_PE] = raw[GEN ** RF_PE]
        st[GEN ** RF_GK] = raw[GEN ** RF_GK]
        d0, d1 = rf_digest(kb, st)
        io[0] = d0
        io[1] = d1
    p0 = st[GEN ** RF_P]
    pe = st[GEN ** RF_PE]
    if la == 1:
        # The value's end: its entry id, and the fact.
        idd = ss_flush(st[GEN ** RF_ID], src, p0, pe)
        vid = ss_final(idd)
        fb[1] = 0
        fb[GEN] = RF_KFACT0
        fb[GEN ** 2] = RF_KFACT1
        rf_ns(st[GEN ** RF_GK], fb)
        fb[GEN ** 5] = vid[0]
        fb[GEN ** 6] = vid[1]
        fb[GEN ** 7] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 6))
        oo[0] = e0
        oo[1] = e1
    else:
        # The id stream takes M's bytes to the segment's end (before the value's), and from there in the next.
        # x1 = p0 g^dx, 0 < dx <= 16384; pe = x1 g^(2048 a + b), not x1 (a at most 544, b below 2048).
        dx = hint_witness("rf_dx")
        assert log(dx) < 16385
        assert dx != 1
        x1 = p0 * dx
        ra = hint_witness("rf_ra")
        rb = hint_witness("rf_rb")
        assert log(ra) < 545
        assert log(rb) < 2048
        a2 = ra * ra
        a4 = a2 * a2
        a8 = a4 * a4
        a16 = a8 * a8
        a32 = a16 * a16
        a64 = a32 * a32
        a128 = a64 * a64
        a256 = a128 * a128
        a512 = a256 * a256
        a1024 = a512 * a512
        rest = a1024 * a1024 * rb
        assert rest != 1
        assert x1 * rest == pe
        nf = ss_flush(st[GEN ** RF_ID], src, p0, x1)
        fs[GEN ** RF_P] = x1
        fs[GEN ** RF_ID] = nf
        fs[GEN ** RF_PE] = pe
        fs[GEN ** RF_GK] = st[GEN ** RF_GK]
        o0, o1 = rf_digest(kb, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]
