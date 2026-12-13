# Research build: successor evidence read as a stream (DSM no-walk acceptance). The reference is
# crates/vault_step/src/successor_stream.rs; this file is its program, built by
# crates/vault_step/src/successor_seg_program.rs from this file's constants and functions, the SPX256f program's,
# and the stream functions of guests/bundle_seg.py (read, not changed: the bundle's program is built without this
# file).
#
# This file holds a stream's run feed and its digest (ss_run, ss_final), and no decode.
#
# Coordinates (under 2^21). The evidence's address hashes M = tag || 0 || evidence, a 39-byte prefix and at most
# 1,048,576 bytes of evidence, so a position is a byte of M under 2^21, carried as g^x, and the cells a stream
# reads are the cells of one array; byte y of it is byte y mod 16 of its cell y div 16.
#
# A stream's state, SS_SW cells (successor_seg_program.rs, stream_cells), the bundle's with SS_SLOTS slots:
#   0..4                the block not yet compressed, its bytes past r zero
#   4                   g^r, its bytes (0..64; 64 once a whole block waits for a byte after it)
#   5                   g^b, the blocks compressed in the current chunk (0..15)
#   6, 7                the current chunk's chaining value after them
#   8                   g^n, the chunks completed
#   9..9 + SS_SLOTS     n's bits, low first
#   SS_SL0..SS_SW       the subtree slots: slot l (2 cells) holds the subtree of 2^l chunks bit l names, zero when the
#                       bit is zero
#
# The run feed (ss_run). A stream takes the L bytes [x, x + L) of the cells, L and x values of the run. BLAKE3
# compresses a block once a byte follows it, so with r bytes waiting, nb = (r + L - 1) >> 6 blocks are compressed
# and the rest wait. No block compressed: the bytes join the waiting block (ss_wait, the only place a byte is
# realigned, at most 64 bytes of it). Otherwise:
#   1. the first 64 - r bytes fill the waiting block (ss_wait), which is compressed from the state's own cells;
#   2. every later whole block is read where it lies: the BLAKE3 instruction's shifted read of five cells of the
#      array, its message zero, the shift (x + 64 - r) mod 16 a value in the instruction's metadata. Blocks up to
#      the current chunk's end and blocks after the last whole chunk are straight-line code chosen by their count
#      (ss_part); a whole chunk is one iteration of 16 instructions with constant flags (ss_chunk);
#   3. the chunks completed are pushed on the subtree stack level by level (ss_stack): at each level the slot (when
#      its bit is set) and the level's nodes pair up in order, each pair one parent, and the node left over is the
#      level's new slot. Only the parents BLAKE3 itself computes are hashed: one a chunk, amortized;
#   4. the last (r + L - 1) mod 64 + 1 bytes wait (ss_wait), at least one.
# Every count is derived from the state's r, b, n and from L: the hints are digits, each range-checked, of values
# those fix, and the digits rebuild the values.
#
# What ss_run checks of what it is given: r <= 64, b < 16, n < 2^SS_SLOTS, 1 <= L <= 2^21, x under 2^21, and that
# the chunks after the run have a slot each (n + M < 2^SS_SLOTS). What it keeps and does not check: that the bits
# are n's, that the chaining value and the slots are the stream's, and that a state's cells are a stream's at all.
# A state is the start state or the state a run returned, and a segment's caller binds the one to the other. Nor
# does it know the array's length: the caller's x + L is within the bytes the array holds, and the array has a
# written cell after its last byte's (a range that ends in the array's last cell reads the cell after it, and uses
# no byte of it).

# ======================================================================== successor segments: constants
SS_SLOTS = SS_SLOTS_PLACEHOLDER
SS_SL0 = 9 + SS_SLOTS
SS_SW = 9 + 3 * SS_SLOTS
# The chunks a stream's slots hold are under 2^SS_SLOTS. A chunk's counter is read from the first window table
# (TAB[g^n], n < 4096), so SS_SLOTS is at most 12.
SS_NMAX = 2 ** SS_SLOTS
# A whole block's flags by its place in its chunk: CHUNK_START (1) at 0, CHUNK_END (2) at 15.
SS_FL = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]

# ======================================================================== successor segments: functions


def ss_mdpos(k: Const):
    # The metadata of a whole block at place k of its chunk, less its counter: 64 bytes and its flags.
    return const((64 + SS_FL[k] * TWO_32) * Y_TOWER)


@inline
def ss_cell(x):
    # A position x = 16 c + s under 2^21: g^s and g^c. A hinted digit is at most 16 bits, so c = 2 c1 + c0; each
    # digit is range-checked and the three rebuild x.
    ds = StackBuf(1)
    hint_decompose_digits_exponent(ds, x, 21, 1, 4, 0)
    sg = ds[0]
    d0 = StackBuf(1)
    hint_decompose_digits_exponent(d0, x, 21, 1, 1, 4)
    c0 = d0[0]
    d1 = StackBuf(1)
    hint_decompose_digits_exponent(d1, x, 21, 1, 16, 5)
    c1 = d1[0]
    assert log(sg) < 16
    assert log(c0) < 2
    assert log(c1) < 65536
    cg = c1 * c1 * c0
    assert bs_p16(cg) * sg == x
    return sg, cg


def ss_take(src, x, ln, rho):
    # bs_take_ro at these coordinates, for a range of at most 64 bytes: the bytes [x - rho, x + L) of the cells
    # src as cells from byte x - rho (ln = g^L, 1 <= L <= 64, rho < 16): the cells, their count g^J (J <= 5), and
    # g^(e - 1), e the bytes of the range the last cell holds. At a whole-cell offset the cells are src's own;
    # at another, cell J of src from the range's first is read too. x - rho = 16 c + s.
    sg, cg = ss_cell(x / rho)
    # J cells, J - 1 = (rho + L - 1) >> 4; the last holds e of the range's bytes, 1 <= e <= 16.
    u1 = rho * ln / GEN
    dj = StackBuf(1)
    hint_decompose_digits_exponent(dj, u1, 7, 1, 3, 4)
    jm = dj[0]
    assert log(jm) < 5
    em = u1 / bs_p16(jm)
    assert log(em) < 16
    jn = jm * GEN
    o = HeapBuf(jn)
    oc = match(log(sg), range(0, 16), lambda s: bs_realign_ro(src * cg, o, jn, s))
    return oc, jn, em


def ss_wait(wp, r, src, x, hg):
    # A waiting block: the four cells whose bytes below r are those of the cells wp (wp's bytes from r on zero),
    # whose bytes r .. r + h are the bytes [x, x + h) of the cells src, and whose other bytes are zero. r < 64,
    # h >= 1 (hg = g^h), r + h <= 64. Every byte taken from src is range-checked once.
    nw = HeapBuf(4)
    a = HeapBuf(8)
    # r = 16 rc + rho: the block's whole cells, and the bytes of its partial cell.
    dr = StackBuf(1)
    hint_decompose_digits_exponent(dr, r, 7, 1, 4, 0)
    rho = dr[0]
    dq = StackBuf(1)
    hint_decompose_digits_exponent(dq, r, 7, 1, 3, 4)
    rc = dq[0]
    assert log(rho) < 16
    assert log(rc) < 4
    assert bs_p16(rc) * rho == r
    assert log(r * hg) < 65
    o, jn, em = ss_take(src, x, hg, rho)
    jm = jn / GEN
    for ig in mul_range(1, rc):
        a[ig] = wp[ig]
    ar = a * rc
    pbc = wp[rc]
    if jn == GEN:
        ar[1] = bs_merge(pbc, bs_merge(o[1], 0, em * GEN), rho)
    else:
        ar[1] = bs_merge(pbc, o[1], rho)
        for jg in mul_range(GEN, jm):
            ar[jg] = o[jg]
        ar[jm] = bs_merge(o[jm], 0, em * GEN)
    # Zero cells to the block's end: rc + J <= 4.
    az = ar * jn
    zg = GEN ** 4 / (rc * jn)
    assert log(zg) < 5
    for ig in mul_range(1, zg):
        az[ig] = 0
    for i in unroll(0, 4):
        nw[GEN ** i] = a[GEN ** i]
    return nw


def ss_part(wp, c0, c1, mb, fs, fe, k: Const):
    # The chaining value c after k < 16 whole blocks of one chunk read where they lie: block j is the 64 bytes of
    # the cells wp + 4 j .. from the shift's byte on, its message zero. mb is the counter and the shift's selector;
    # fs (0 or 1) puts CHUNK_START on the first block, fe CHUNK_END on the last. k = 0: c itself.
    o = StackBuf(2)
    if const(k == 0):
        o[0] = c0
        o[1] = c1
    else:
        # The frame's cells are sized for 15 blocks: 61 cells read, a zero after the last read, two zero cells the
        # message.
        m = StackBuf(64)
        for j in unroll(0, 4 * k + 1):
            m[j] = wp[GEN ** j]
        m[4 * k + 1] = 0
        m[62] = 0
        m[63] = 0
        cv = StackBuf(32)
        cv[0] = c0
        cv[1] = c1
        md = const(64 * Y_TOWER) + mb
        for j in unroll(0, k):
            mdj = md
            if const(j == 0):
                mdj = mdj + fs * const(TWO_32 * Y_TOWER)
            if const(j == k - 1):
                mdj = mdj + fe * const(2 * TWO_32 * Y_TOWER)
            blake3(m[62:64], m[62:64], cv[2 * j : 2 * j + 2], mdj, cv[2 * j + 2 : 2 * j + 4], x=m[4 * j + 2 : 4 * j + 4], y=m[4 * j + 4 : 4 * j + 6], w=m[4 * j : 4 * j + 2])
        o[0] = cv[2 * k]
        o[1] = cv[2 * k + 1]
    return o[0], o[1]


@inline
def ss_chunk(wp, mb):
    # The chaining value of one whole chunk read where it lies: its 1,024 bytes are the bytes of the cells from wp
    # from the shift's byte on, each block the instruction's shifted read of five cells, its message zero, the
    # flags constant (CHUNK_START on the first block, CHUNK_END on the last). mb is the counter and the selector.
    m = StackBuf(67)
    for k in unroll(0, 65):
        m[k] = wp[GEN ** k]
    m[65] = 0
    m[66] = 0
    cv = StackBuf(34)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    mds = const((64 + TWO_32) * Y_TOWER) + mb
    mdm = const(64 * Y_TOWER) + mb
    mde = const((64 + 2 * TWO_32) * Y_TOWER) + mb
    blake3(m[65:67], m[65:67], cv[0:2], mds, cv[2:4], x=m[2:4], y=m[4:6], w=m[0:2])
    for k in unroll(1, 15):
        blake3(m[65:67], m[65:67], cv[2 * k : 2 * k + 2], mdm, cv[2 * k + 2 : 2 * k + 4], x=m[4 * k + 2 : 4 * k + 4], y=m[4 * k + 4 : 4 * k + 6], w=m[4 * k : 4 * k + 2])
    blake3(m[65:67], m[65:67], cv[30:32], mde, cv[32:34], x=m[62:64], y=m[64:66], w=m[60:62])
    o = StackBuf(2)
    o[0] = cv[32]
    o[1] = cv[33]
    return o


def ss_stack(st, ns, pb, mg, stride):
    # The subtree stack of the state st after M >= 1 more chunks (mg = g^M), written to the state ns: its bits and
    # its slots. The chunks' chaining values are the nodes of level 0, node j at the cells 2 + 2 j of pb; level
    # l's cells are pb's from l * stride (stride = g^(2 M + 4)), its first two the level's slot.
    # At each level the slot (when its bit is set) and then the level's nodes are paired in order: each pair's
    # parent is a node of the next level, and a node left over is the level's new slot, its bit set.
    cnt = mg
    pl = pb
    for l in unroll(0, SS_SLOTS):
        b = st[GEN ** (9 + l)]
        pl[1] = st[GEN ** (SS_SL0 + 2 * l)]
        pl[GEN] = st[GEN ** (SS_SL0 + 2 * l + 1)]
        # The sequence begins at the slot when its bit is set, at the first node when not: len = cnt + b.
        base = pl * (GEN ** 2 + b * (GEN ** 2 + 1))
        lg = cnt * (1 + b * (GEN + 1))
        # len = 2 p + left.
        dp = StackBuf(1)
        hint_decompose_digits_exponent(dp, lg, 12, 1, 11, 1)
        pg = dp[0]
        assert log(pg) < 2048
        lf = lg / (pg * pg)
        assert log(lf) < 2
        nxt = pl * stride
        for ig in mul_range(1, pg):
            i2 = ig * ig
            pr = base * i2 * i2
            pm = StackBuf(4)
            pm[0] = pr[1]
            pm[1] = pr[GEN]
            pm[2] = pr[GEN ** 2]
            pm[3] = pr[GEN ** 3]
            iv = StackBuf(2)
            iv[0] = B3_IV0
            iv[1] = B3_IV1
            up = StackBuf(2)
            blake3(pm[0:2], pm[2:4], iv, BS_MD_PARENT, up)
            nd = nxt * i2
            nd[GEN ** 2] = up[0]
            nd[GEN ** 3] = up[1]
        # The node left over, at 2 p of the sequence.
        ns[GEN ** (9 + l)] = (lf + 1) / (GEN + 1)
        if lf == GEN:
            lo = base * bs_p4(pg)
            ns[GEN ** (SS_SL0 + 2 * l)] = lo[1]
            ns[GEN ** (SS_SL0 + 2 * l + 1)] = lo[GEN]
        else:
            ns[GEN ** (SS_SL0 + 2 * l)] = 0
            ns[GEN ** (SS_SL0 + 2 * l + 1)] = 0
        cnt = pg
        pl = nxt
    # No pair at the top level: the stream has a slot for every subtree.
    assert cnt == 1
    return


def ss_long(st, ns, src, x, ln, nbg, rm):
    # ss_run where nb >= 1 blocks are compressed (nbg = g^nb), rm = g^(the bytes left waiting, less one).
    r = st[GEN ** 4]
    pos0 = st[GEN ** 5]
    n0 = st[GEN ** 8]
    assert log(pos0) < 16
    assert log(n0) < SS_NMAX
    # The waiting block is filled by the range's first h = 64 - r bytes; the whole blocks after it begin at
    # x1 = x + h = 16 c + s.
    hg = GEN ** 64 / r
    x1 = x * hg
    sg, cg = ss_cell(x1)
    bw = src * cg
    # The waiting block is at place b of its chunk. When it ends the chunk (b = 15) the blocks after it begin one.
    ps = StackBuf(2)
    if pos0 == GEN ** 15:
        ps[0] = 1
        ps[1] = GEN
    else:
        ps[0] = pos0 * GEN
        ps[1] = 1
    p1g = ps[0]
    ld0 = ps[1]
    # The a = nb - 1 blocks after it, the first at place p1: a + p1 = 16 qq + po.
    ag = nbg / GEN
    vg = ag * p1g
    dv = StackBuf(1)
    hint_decompose_digits_exponent(dv, vg, 22, 1, 12, 4)
    qqg = dv[0]
    dw = StackBuf(1)
    hint_decompose_digits_exponent(dw, vg, 22, 1, 4, 0)
    pog = dw[0]
    assert log(pog) < 16
    assert log(qqg) < 4096
    assert bs_p16(qqg) * pog == vg
    # pre blocks to the current chunk's end (e = 1 when they reach it), q whole chunks, post blocks after them.
    cs = StackBuf(4)
    if p1g == 1:
        cs[0] = 1
        cs[1] = 0
        cs[2] = qqg
        cs[3] = pog
    else:
        if qqg == 1:
            cs[0] = ag
            cs[1] = 0
            cs[2] = 1
            cs[3] = 1
        else:
            cs[0] = GEN ** 16 / p1g
            cs[1] = 1
            cs[2] = qqg / GEN
            cs[3] = pog
    preg = cs[0]
    e = cs[1]
    qg = cs[2]
    postg = cs[3]
    # The chunks completed: one by the waiting block or by the pre blocks (never both), and the whole ones.
    leadg = ld0 * (1 + e * (GEN + 1))
    mg = leadg * qg
    stride = mg * mg * GEN ** 4
    sz = stride
    for l in unroll(1, SS_SLOTS):
        sz = sz * stride
    pb = HeapBuf(sz)
    zb = HeapBuf(4)
    for i in unroll(0, 4):
        zb[GEN ** i] = 0
    ws = StackBuf(1)
    if r == GEN ** 64:
        ws[0] = st
    else:
        ws[0] = ss_wait(st, r, src, x, hg)
    wb = ws[0]
    mdx = match(log(sg), range(0, 16), lambda s: bs_selv(s))
    mp0 = match(log(pos0), range(0, 16), lambda k: ss_mdpos(k))
    # Block 0: the waiting block, from the state's own cells.
    m0 = StackBuf(4)
    for i in unroll(0, 4):
        m0[i] = wb[GEN ** i]
    cv0 = StackBuf(2)
    cv0[0] = st[GEN ** 6]
    cv0[1] = st[GEN ** 7]
    nx0 = StackBuf(2)
    blake3(m0[0:2], m0[2:4], cv0, mp0 + TAB[n0], nx0)
    ca = StackBuf(2)
    if pos0 == GEN ** 15:
        pb[GEN ** 2] = nx0[0]
        pb[GEN ** 3] = nx0[1]
        ca[0] = B3_IV0
        ca[1] = B3_IV1
    else:
        ca[0] = nx0[0]
        ca[1] = nx0[1]
    # The pre blocks, in the chunk n0 + ld0.
    n1g = n0 * ld0
    mb1 = TAB[n1g] + mdx
    ca0 = ca[0]
    ca1 = ca[1]
    c0, c1 = match(log(preg), range(0, 16), lambda k: ss_part(bw, ca0, ca1, mb1, 0, e, k))
    cb = StackBuf(2)
    if e == 1:
        pb[GEN ** 2] = c0
        pb[GEN ** 3] = c1
        cb[0] = B3_IV0
        cb[1] = B3_IV1
    else:
        cb[0] = c0
        cb[1] = c1
    # The whole chunks, from the chunk n0 + lead.
    n2g = n0 * leadg
    bw2 = bw * bs_p4(preg)
    for xi in mul_range(1, qg):
        o = ss_chunk(bw2 * bs_p64(xi), TAB[n2g * xi] + mdx)
        j1 = leadg * xi
        nd = pb * j1 * j1
        nd[GEN ** 2] = o[0]
        nd[GEN ** 3] = o[1]
    # The post blocks, in the chunk n0 + lead + q, which they begin.
    n3g = n2g * qg
    bw3 = bw2 * bs_p64(qg)
    mb3 = TAB[n3g] + mdx
    cb0 = cb[0]
    cb1 = cb[1]
    f0, f1 = match(log(postg), range(0, 16), lambda k: ss_part(bw3, cb0, cb1, mb3, 1, 0, k))
    # The bytes left waiting: the range's last rm + 1.
    rn = rm * GEN
    w2 = ss_wait(zb, 1, src, x * ln / rn, rn)
    for i in unroll(0, 4):
        ns[GEN ** i] = w2[GEN ** i]
    ns[GEN ** 4] = rn
    ns[GEN ** 5] = pog
    ns[GEN ** 6] = f0
    ns[GEN ** 7] = f1
    ns[GEN ** 8] = n3g
    if mg == 1:
        for i in unroll(9, SS_SW):
            ns[GEN ** i] = st[GEN ** i]
    else:
        ss_stack(st, ns, pb, mg, stride)
    return


def ss_run(st, src, x, ln):
    # The stream st after the bytes [x, x + L) of the cells src, ln = g^L, L >= 1: a new state.
    ns = HeapBuf(SS_SW)
    r = st[GEN ** 4]
    assert log(r) < 65
    # 1 <= L <= 2^21: a run takes a byte at least, and no more than the coordinates hold.
    assert log(ln / GEN) < 2097152
    # T = r + L bytes from the waiting block's start: nb = (T - 1) >> 6 blocks are compressed, T - 64 nb wait.
    t1 = r * ln / GEN
    dn = StackBuf(1)
    hint_decompose_digits_exponent(dn, t1, 22, 1, 16, 6)
    nbg = dn[0]
    assert log(nbg) < 65536
    rm = t1 / bs_p64(nbg)
    assert log(rm) < 64
    if nbg == 1:
        # No block is compressed: the bytes join the waiting block.
        w = ss_wait(st, r, src, x, ln)
        for i in unroll(0, 4):
            ns[GEN ** i] = w[GEN ** i]
        ns[GEN ** 4] = r * ln
        for i in unroll(5, SS_SW):
            ns[GEN ** i] = st[GEN ** i]
    else:
        ss_long(st, ns, src, x, ln, nbg, rm)
    return ns


def ss_final(st):
    # The stream's digest (bs_final at SS_SLOTS slots): its waiting block, the chunk's last (CHUNK_END; CHUNK_START
    # when the chunk has no other; ROOT when no chunk precedes it), then the slots whose bits are set, lowest
    # first, ROOT on the highest.
    r = st[GEN ** 4]
    bk = st[GEN ** 5]
    n = st[GEN ** 8]
    fl = HeapBuf(2)
    if bk == 1:
        fl[1] = 1
    else:
        fl[1] = 0
    if n == 1:
        fl[GEN] = 8
    else:
        fl[GEN] = 0
    md = (TAB[r] + (2 + fl[1] + fl[GEN]) * TWO_32) * Y_TOWER + TAB[n]
    pb = StackBuf(4)
    for i in unroll(0, 4):
        pb[i] = st[GEN ** i]
    cv = StackBuf(2)
    cv[0] = st[GEN ** 6]
    cv[1] = st[GEN ** 7]
    c = StackBuf(2)
    blake3(pb[0:2], pb[2:4], cv, md, c)
    # above[l]: some bit above l is set.
    above = StackBuf(SS_SLOTS)
    above[SS_SLOTS - 1] = 0
    for i in unroll(1, SS_SLOTS):
        hb = st[GEN ** (9 + SS_SLOTS - i)]
        above[SS_SLOTS - 1 - i] = above[SS_SLOTS - i] + hb + above[SS_SLOTS - i] * hb
    c0 = c[0]
    c1 = c[1]
    for l in unroll(0, SS_SLOTS):
        b = st[GEN ** (9 + l)]
        rt = b * (1 + above[l])
        pm = StackBuf(4)
        pm[0] = st[GEN ** (SS_SL0 + 2 * l)]
        pm[1] = st[GEN ** (SS_SL0 + 2 * l + 1)]
        pm[2] = c0
        pm[3] = c1
        iv = StackBuf(2)
        iv[0] = B3_IV0
        iv[1] = B3_IV1
        pr = StackBuf(2)
        blake3(pm[0:2], pm[2:4], iv, BS_MD_PARENT + rt * const(8 * TWO_32 * Y_TOWER), pr)
        c0 = c0 + b * (pr[0] + c0)
        c1 = c1 + b * (pr[1] + c1)
    o = StackBuf(2)
    o[0] = c0
    o[1] = c1
    return o
