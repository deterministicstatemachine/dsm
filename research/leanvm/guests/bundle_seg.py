# Research build: BLAKE3 streams over bytes held in cells, with their state explicit, so a proof can stop anywhere
# and the next go on. The successor evidence's segments (guests/succ_seg.py) and the facts node's leaves
# (guests/econ_final.py) take these functions in; the reference stream is crates/vault_step/src/bundle_stream.rs
# (`Stream`). The file keeps its first consumer's name: until 2026-12-13 it also held the acceptance bundle's decode,
# which no proof of the narrowed carry takes, and which is gone from it.
#
# Streams. A stream absorbs any byte range of any cell array at any alignment (bs_absorb): the range's cells are
# realigned to the stream's own cells (bs_realign, one arm per alignment, every byte range-checked once), its first
# cell merged with the stream's partial cell and its last cell cut at the range's end (bs_merge), and every whole block
# compressed except a last one no byte follows (BLAKE3's own rule: a block is compressed once a byte follows it).
#
# Signatures. A stream takes a signature's bytes from the very cells the SPX256f check writes the signature it
# verifies to (memory is written once, so the check holds only for the bytes the stream hashes). No byte of a
# signature is realigned: the check's cells start at the signature's first byte, and a stream reads them at its own
# alignment through the BLAKE3 instruction's shift (bs_feed_sig).
#
# A stream's state, BS_SW cells (crates/vault_step/src/bundle_seg_program.rs, stream_cells):
#   0..4    the block not yet compressed, its bytes past r zero
#   4       g^r, its bytes (0..64; 64 once a whole block waits for a byte after it)
#   5       g^b, the blocks compressed in the current chunk (0..15)
#   6, 7    the current chunk's chaining value after them
#   8       g^n, the chunks completed
#   9..19   n's bits, low first
#   19..39  the subtree slots: slot l (2 cells) holds the subtree of 2^l chunks bit l names, zero when the bit is zero
from snark_lib import *

Y_TOWER = 18446744073709551616
TWO_32 = 4294967296
B3_IV0 = B3_IV0_PLACEHOLDER
B3_IV1 = B3_IV1_PLACEHOLDER
BS_SW = 39
BS_SLOTS = 10
# A parent's metadata: 64 bytes, PARENT (4).
BS_MD_PARENT = (64 + 4 * TWO_32) * Y_TOWER
# A BLAKE3 instruction's shift s, in its metadata: (s XOR 7) << 8 in the block-length word.
BS_SHSEL = [1792, 1536, 1280, 1024, 768, 512, 256, 0, 3840, 3584, 3328, 3072, 2816, 2560, 2304, 2048]


# ======================================================================== bundle segments: functions

@inline
def bs_p4(x):
    y = x * x
    return y * y


@inline
def bs_p16(x):
    y = x * x
    y = y * y
    y = y * y
    return y * y


@inline
def bs_p64(x):
    y = x * x
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    return y * y


@inline
def bs_limbs(v):
    # The two limbs of a cell, proven: hinted, each in the base field, rebuilding it.
    l = StackBuf(2)
    hint_f128_limbs(l, v)
    assert_in_k(l[0], l[1])
    assert l[0] + Y_TOWER * l[1] == v
    return l


@inline
def bs_piece(u, start: Const, nbits: Const):
    # The nbits bits of the cell u from bit `start`, inside one limb, as a pattern from bit 0: windows of 12 bits and
    # one shorter, each range-checked.
    w = StackBuf(6)
    if const(nbits // 12 != 0):
        hint_windows_exponent(w, u, start, 12, nbits // 12, 0)
    if const(nbits % 12 != 0):
        hint_windows_exponent(w, u, start + 12 * (nbits // 12), nbits % 12, 1, nbits // 12)
    acc = 0
    for i in unroll(0, nbits // 12):
        wi = w[i]
        assert log(wi) < 4096
        acc = acc + TAB[wi] * GEN ** (12 * i)
    if const(nbits % 12 != 0):
        # The pieces are whole bytes, so a short window is 4 or 8 bits.
        wl = w[nbits // 12]
        if const(nbits % 12 == 4):
            assert log(wl) < 16
        if const(nbits % 12 == 8):
            assert log(wl) < 256
        acc = acc + TAB[wl] * GEN ** (12 * (nbits // 12))
    return acc


@inline
def bs_piece5(u, start: Const, nbits: Const):
    # bs_piece over the tables at TAB: the same windows, each range-checked as there, the window i read from T_i, which
    # holds its pattern at bit 12 i. A window past bit 36 (a piece of 56 bits) is read from T_3 and shifted.
    w = StackBuf(6)
    if const(nbits // 12 != 0):
        hint_windows_exponent(w, u, start, 12, nbits // 12, 0)
    if const(nbits % 12 != 0):
        hint_windows_exponent(w, u, start + 12 * (nbits // 12), nbits % 12, 1, nbits // 12)
    acc = 0
    for i in unroll(0, nbits // 12):
        wi = w[i]
        assert log(wi) < 4096
        if const(i // 4 == 0):
            acc = acc + TAB[wi * GEN ** (4096 * i)]
        else:
            acc = acc + TAB[wi * GEN ** 12288] * GEN ** (12 * (i - 3))
    if const(nbits % 12 != 0):
        wl = w[nbits // 12]
        if const(nbits % 12 == 4):
            assert log(wl) < 16
        if const(nbits % 12 == 8):
            assert log(wl) < 256
        if const(nbits // 48 == 0):
            acc = acc + TAB[wl * GEN ** (4096 * (nbits // 12))]
        else:
            acc = acc + TAB[wl * GEN ** 12288] * GEN ** (12 * (nbits // 12 - 3))
    return acc


@inline
def bs_split5(u, k: Const):
    # bs_split over the tables at TAB, the same four pieces (F, ML, MH, T: bytes 0..k, k..8, 8..8+k, 8+k..16, each from bit
    # 0), and two sums of them: a = ML + Y T and b = F + Y MH, with b + x^(8k) a = u checked (every byte range-checked
    # once, in the pieces). A realigned cell is a sum of these and the next cell's (bs_rkg).
    f = bs_piece5(u, 0, 8 * k)
    ml = bs_piece5(u, 8 * k, 64 - 8 * k)
    mh = bs_piece5(u, 64, 8 * k)
    t = bs_piece5(u, 64 + 8 * k, 64 - 8 * k)
    a = ml + Y_TOWER * t
    b = f + Y_TOWER * mh
    assert b + a * GEN ** (8 * k) == u
    return f, ml, mh, t, a, b


@inline
def bs_split(u, k: Const):
    # The cell u, 0 < k < 8, in three pieces at bytes k and k + 8: F its first k bytes, M the next 8, T the last 8 - k,
    # each from bit 0. Every byte is range-checked once, and the pieces rebuild u.
    f = bs_piece(u, 0, 8 * k)
    ml = bs_piece(u, 8 * k, 64 - 8 * k)
    mh = bs_piece(u, 64, 8 * k)
    t = bs_piece(u, 64 + 8 * k, 64 - 8 * k)
    assert f + ml * GEN ** (8 * k) + Y_TOWER * (mh + t * GEN ** (8 * k)) == u
    m = ml + mh * GEN ** (64 - 8 * k)
    return f, m, t


def bs_rk(src, dst, jn, k: Const, high: Const):
    # dst[j] for g^j < jn: the 16 bytes from byte 8 * high + k of src cell j, 0 < k < 8. Each src cell is split once;
    # its M and T pass to the next iteration through cm and ct.
    cm = HeapBuf(jn * GEN)
    ct = HeapBuf(jn * GEN)
    f0, m0, t0 = bs_split(src[1], k)
    cm[1] = m0
    ct[1] = t0
    for jg in mul_range(1, jn):
        f1, m1, t1 = bs_split(src[jg * GEN], k)
        lo = ct[jg] + f1 * GEN ** (64 - 8 * k)
        if const(high == 0):
            dst[jg] = cm[jg] + Y_TOWER * lo
        else:
            dst[jg] = lo + Y_TOWER * m1
        cm[jg * GEN] = m1
        ct[jg * GEN] = t1
    return


def bs_rkg(src, dst, jq, k: Const, high: Const, g: Const):
    # bs_rk over the tables at TAB, g cells an iteration: dst[j] for j < g Q (jq = g^Q), the 16 bytes from byte
    # 8 * high + k of src cell j, 0 < k < 8. Each src cell (0..g Q) is split once (bs_split5); with c = 64 - 8k,
    # high 0: dst[j] = (ML_j + Y T_j) + x^c (MH_j + Y F_j+1) = a_j + x^c (MH_j + Y F_j+1);
    # high 1: dst[j] = (T_j + Y ML_j+1) + x^c (F_j+1 + Y MH_j+1) = (T_j + Y ML_j+1) + x^c b_j+1.
    # The loop's own work (its frame, counter, carried pieces and pointers) is paid once for g cells.
    cm = HeapBuf(jq * GEN)
    ct = HeapBuf(jq * GEN)
    sp = HeapBuf(jq * GEN)
    dp = HeapBuf(jq * GEN)
    f0, ml0, mh0, t0, a0, b0 = bs_split5(src[1], k)
    if const(high == 0):
        cm[1] = a0
        ct[1] = mh0
    else:
        cm[1] = t0
        ct[1] = 0
    sp[1] = src
    dp[1] = dst
    for xi in mul_range(1, jq):
        sb = sp[xi]
        db = dp[xi]
        c1 = cm[xi]
        c2 = ct[xi]
        for u in unroll(0, g):
            f1, ml1, mh1, t1, a1, b1 = bs_split5(sb[GEN ** (u + 1)], k)
            if const(high == 0):
                db[GEN ** u] = c1 + GEN ** (64 - 8 * k) * (c2 + Y_TOWER * f1)
                c1 = a1
                c2 = mh1
            else:
                db[GEN ** u] = c1 + Y_TOWER * ml1 + GEN ** (64 - 8 * k) * b1
                c1 = t1
        cm[xi * GEN] = c1
        ct[xi * GEN] = c2
        sp[xi * GEN] = sb * GEN ** g
        dp[xi * GEN] = db * GEN ** g
    return


def bs_realign_g(src, dst, jn, jq, s: Const, g: Const):
    # bs_realign for jn = g^(g Q) cells (jq = g^Q), g an iteration, the tables at TAB: dst[j] for j < g Q, the 16 bytes
    # from byte s of src cell j (src cells 0..g Q read).
    if const(s == 0):
        for jg in mul_range(1, jn):
            dst[jg] = src[jg]
    if const(s == 8):
        for jg in mul_range(1, jn):
            a = bs_limbs(src[jg])
            b = bs_limbs(src[jg * GEN])
            dst[jg] = a[1] + Y_TOWER * b[0]
    if const(s % 8 != 0):
        # Windows in T_0..T_3 (TAB).
        bs_rkg(src, dst, jq, s % 8, s // 8, g)
    return 1


def bs_realign(src, dst, jn, s: Const):
    # dst[j] for g^j < jn: the 16 bytes from byte s of src cell j (src cells 0..J read).
    if const(s == 0):
        for jg in mul_range(1, jn):
            dst[jg] = src[jg]
    if const(s == 8):
        for jg in mul_range(1, jn):
            a = bs_limbs(src[jg])
            b = bs_limbs(src[jg * GEN])
            dst[jg] = a[1] + Y_TOWER * b[0]
    if const(s % 8 != 0):
        bs_rk(src, dst, jn, s % 8, s // 8)
    return 1


@inline
def bs_bytes(u):
    # The 16 bytes of the cell u as patterns, each range-checked, rebuilding it.
    d = StackBuf(16)
    hint_windows_exponent(d, u, 0, 8, 16, 0)
    p = StackBuf(16)
    lo = 0
    hi = 0
    for k in unroll(0, 16):
        dk = d[k]
        assert log(dk) < 256
        p[k] = TAB[dk]
        if const(k // 8 == 0):
            lo = lo + p[k] * GEN ** (8 * k)
        else:
            hi = hi + p[k] * GEN ** (8 * (k - 8))
    assert lo + Y_TOWER * hi == u
    return p


@inline
def bs_prefix(p: StackBuf(16), t: Const):
    # The cell of the first t bytes whose patterns p holds, the rest zero.
    lo = 0
    hi = 0
    for k in unroll(0, t):
        if const(k // 8 == 0):
            lo = lo + p[k] * GEN ** (8 * k)
        else:
            hi = hi + p[k] * GEN ** (8 * (k - 8))
    return lo + Y_TOWER * hi


def bs_merge(a, b, tg):
    # The cell of a's bytes below t and b's from t on, tg = g^t, t <= 16. The bytes of a + b are taken once: a's
    # first t bytes are b's plus theirs.
    assert log(tg) < 17
    p = bs_bytes(a + b)
    v = match(log(tg), range(0, 17), lambda t: bs_prefix(p, t))
    return b + v


def bs_realign_ro(src, dst, jn, s: Const):
    # For a reader only: the cells of bs_realign. At s 0 they are src's own cells, so src is returned and nothing is
    # copied; otherwise dst, realigned.
    r = StackBuf(1)
    if const(s == 0):
        r[0] = src
    else:
        bs_realign(src, dst, jn, s)
        r[0] = dst
    return r[0]


def bs_take_ro(src, x, ln, rho):
    # bs_take for a reader that only reads the cells (the stream's feed): the same checks, and at a whole-cell offset
    # the source cells themselves rather than a copy of them.
    xp = x / rho
    ds = StackBuf(1)
    hint_decompose_digits_exponent(ds, xp, 20, 1, 4, 0)
    sg = ds[0]
    dc = StackBuf(1)
    hint_decompose_digits_exponent(dc, xp, 20, 1, 16, 4)
    cg = dc[0]
    assert log(sg) < 16
    assert log(cg) < 65536
    assert bs_p16(cg) * sg == xp
    u1 = rho * ln / GEN
    dj = StackBuf(1)
    hint_decompose_digits_exponent(dj, u1, 20, 1, 16, 4)
    jm = dj[0]
    assert log(jm) < 65536
    em = u1 / bs_p16(jm)
    assert log(em) < 16
    jn = jm * GEN
    o = HeapBuf(jn)
    oc = match(log(sg), range(0, 16), lambda s: bs_realign_ro(src * cg, o, jn, s))
    return oc, jn, em


def bs_take(src, x, ln, rho):
    # The bytes [x - rho, x + L) of the cells src as cells from byte x - rho (ln = g^L, L >= 1, rho < 16 the bytes of
    # the partial cell of a stream they go to): o, its count g^J, and g^(e - 1), e the bytes of the range its last
    # cell holds. Every byte read is range-checked once, so one realignment serves every stream at rho.
    # x - rho = 16 c + s.
    xp = x / rho
    ds = StackBuf(1)
    hint_decompose_digits_exponent(ds, xp, 20, 1, 4, 0)
    sg = ds[0]
    dc = StackBuf(1)
    hint_decompose_digits_exponent(dc, xp, 20, 1, 16, 4)
    cg = dc[0]
    assert log(sg) < 16
    assert log(cg) < 65536
    assert bs_p16(cg) * sg == xp
    # J cells, J - 1 = (rho + L - 1) >> 4; the last holds e of the range's bytes, 1 <= e <= 16.
    u1 = rho * ln / GEN
    dj = StackBuf(1)
    hint_decompose_digits_exponent(dj, u1, 20, 1, 16, 4)
    jm = dj[0]
    assert log(jm) < 65536
    em = u1 / bs_p16(jm)
    assert log(em) < 16
    jn = jm * GEN
    o = HeapBuf(jn)
    done = match(log(sg), range(0, 16), lambda s: bs_realign(src * cg, o, jn, s))
    return o, jn, em


def bs_copy16(dst, src, n):
    # dst[j] = src[j] for g^j < n, N = 16 Q + R cells: Q iterations of 16 (the loop's frame and counter paid once
    # for 16 cells), then R single cells.
    dq = StackBuf(1)
    hint_decompose_digits_exponent(dq, n, 20, 1, 16, 4)
    qg = dq[0]
    dr = StackBuf(1)
    hint_decompose_digits_exponent(dr, n, 20, 1, 4, 0)
    rg = dr[0]
    assert log(qg) < 65536
    assert log(rg) < 16
    base = bs_p16(qg)
    assert base * rg == n
    for xi in mul_range(1, qg):
        x16 = bs_p16(xi)
        sb = src * x16
        db = dst * x16
        for u in unroll(0, 16):
            db[GEN ** u] = sb[GEN ** u]
    sr = src * base
    dt = dst * base
    for jg in mul_range(1, rg):
        dt[jg] = sr[jg]
    return 1


def bs_feed(st, o, jn, em, ln, rho):
    # The stream st, rho the bytes of its partial cell, after the L bytes (ln = g^L) of the cells o from take: its
    # partial cell's bytes first, then o's from rho on, its last cell cut after the range's e bytes. A new state.
    ns = HeapBuf(BS_SW)
    # r = 16 rc + rho: the stream's whole cells waiting, and the bytes of its partial cell.
    r = st[GEN ** 4]
    dr = StackBuf(1)
    hint_decompose_digits_exponent(dr, r, 7, 1, 4, 4)
    rc = dr[0]
    assert log(rho) < 16
    assert log(rc) < 5
    assert bs_p16(rc) * rho == r
    jm = jn / GEN
    # T = r + L bytes from the block's start: nb = (T - 1) >> 6 blocks compressed, r' = T - 64 nb wait after them.
    t1 = r * ln / GEN
    dn = StackBuf(1)
    hint_decompose_digits_exponent(dn, t1, 20, 1, 14, 6)
    nbg = dn[0]
    assert log(nbg) < 16384
    rm = t1 / bs_p64(nbg)
    assert log(rm) < 64
    # The chunks completed: m = (b + nb) >> 4, b the blocks the current chunk has.
    bc0 = st[GEN ** 5] * nbg
    dm = StackBuf(1)
    hint_decompose_digits_exponent(dm, bc0, 20, 1, 12, 4)
    mg = dm[0]
    assert log(mg) < 4096
    bm = bc0 / bs_p16(mg)
    assert log(bm) < 16
    # The cells: the blocks (a: the waiting whole cells, the range's, zeros to the last block's end), each block's
    # chaining value (cvs), place in its chunk (bp) and chunk (bc), the chunks completed (ch), and the subtree stack
    # after each (stk: 30 cells, n's bits and the slots).
    nb1 = nbg * GEN
    a = HeapBuf(bs_p4(nb1))
    cvs = HeapBuf(nb1 * nb1)
    bp = HeapBuf(nb1)
    bc = HeapBuf(nb1)
    ch = HeapBuf(mg * mg * GEN ** 2)
    m1 = mg * GEN
    m2 = m1 * m1
    m4 = m2 * m2
    m8 = m4 * m4
    stk = HeapBuf(m8 * m8 * m8 * m4 * m2)
    for ig in mul_range(1, rc):
        a[ig] = st[ig]
    ar = a * rc
    pbc = st[rc]
    if jn == GEN:
        ar[1] = bs_merge(pbc, bs_merge(o[1], 0, em * GEN), rho)
    else:
        ar[1] = bs_merge(pbc, o[1], rho)
        bs_copy16(ar * GEN, o * GEN, jm / GEN)
        ar[jm] = bs_merge(o[jm], 0, em * GEN)
    az = ar * jn
    zg = bs_p4(nb1) / (rc * jn)
    assert log(zg) < 4
    for ig in mul_range(1, zg):
        az[ig] = 0
    # The blocks.
    cvs[1] = st[GEN ** 6]
    cvs[GEN] = st[GEN ** 7]
    bp[1] = st[GEN ** 5]
    bc[1] = st[GEN ** 8]
    n0 = st[GEN ** 8]
    for ig in mul_range(1, nbg):
        i2 = ig * ig
        blk = a * i2 * i2
        pos = bp[ig]
        chk = bc[ig]
        fl = HeapBuf(2)
        if pos == 1:
            fl[1] = 1
        else:
            fl[1] = 0
        if pos == GEN ** 15:
            fl[GEN] = 2
        else:
            fl[GEN] = 0
        md = (64 + (fl[1] + fl[GEN]) * TWO_32) * Y_TOWER + TAB[chk]
        cv = StackBuf(2)
        cv[0] = cvs[i2]
        cv[1] = cvs[i2 * GEN]
        mc = StackBuf(4)
        mc[0] = blk[1]
        mc[1] = blk[GEN]
        mc[2] = blk[GEN ** 2]
        mc[3] = blk[GEN ** 3]
        nx = StackBuf(2)
        blake3(mc[0:2], mc[2:4], cv, md, nx)
        if pos == GEN ** 15:
            cvs[i2 * GEN ** 2] = B3_IV0
            cvs[i2 * GEN ** 3] = B3_IV1
            bp[ig * GEN] = 1
            bc[ig * GEN] = chk * GEN
            q = chk / n0
            q2 = q * q
            ch[q2] = nx[0]
            ch[q2 * GEN] = nx[1]
        else:
            cvs[i2 * GEN ** 2] = nx[0]
            cvs[i2 * GEN ** 3] = nx[1]
            bp[ig * GEN] = pos * GEN
            bc[ig * GEN] = chk
    assert bc[nbg] == n0 * mg
    # The chunks pushed: bit by bit from the lowest, a chunk merges with each slot whose bit is set until the first
    # clear bit, where it is placed. Every level hashes its parent; the bits choose.
    for l in unroll(0, 30):
        stk[GEN ** l] = st[GEN ** (9 + l)]
    for qg in mul_range(1, mg):
        q2 = qg * qg
        q4 = q2 * q2
        q8 = q4 * q4
        q16 = q8 * q8
        sv = stk * q16 * q8 * q4 * q2
        nv = sv * GEN ** 30
        c0 = ch[q2]
        c1 = ch[q2 * GEN]
        f = 1
        for l in unroll(0, BS_SLOTS):
            b = sv[GEN ** l]
            s0 = sv[GEN ** (10 + 2 * l)]
            s1 = sv[GEN ** (11 + 2 * l)]
            pm = StackBuf(4)
            pm[0] = s0
            pm[1] = s1
            pm[2] = c0
            pm[3] = c1
            iv = StackBuf(2)
            iv[0] = B3_IV0
            iv[1] = B3_IV1
            pr = StackBuf(2)
            blake3(pm[0:2], pm[2:4], iv, BS_MD_PARENT, pr)
            fb = f * b
            pl = f + fb
            nv[GEN ** l] = b + f
            nv[GEN ** (10 + 2 * l)] = (1 + f) * s0 + pl * c0
            nv[GEN ** (11 + 2 * l)] = (1 + f) * s1 + pl * c1
            c0 = c0 + fb * (pr[0] + c0)
            c1 = c1 + fb * (pr[1] + c1)
            f = fb
        assert f == 0
    # The new state.
    lb = a * bs_p4(nbg)
    for i in unroll(0, 4):
        ns[GEN ** i] = lb[GEN ** i]
    ns[GEN ** 4] = rm * GEN
    ns[GEN ** 5] = bp[nbg]
    n2 = nbg * nbg
    ns[GEN ** 6] = cvs[n2]
    ns[GEN ** 7] = cvs[n2 * GEN]
    ns[GEN ** 8] = bc[nbg]
    mq2 = mg * mg
    mq4 = mq2 * mq2
    mq8 = mq4 * mq4
    mv = stk * mq8 * mq8 * mq8 * mq4 * mq2
    for l in unroll(0, 30):
        ns[GEN ** (9 + l)] = mv[GEN ** l]
    return ns


def bs_absorb(st, src, x, ln):
    # The stream st after the bytes [x, x + L) of the cells src, ln = g^L, L >= 1: a new state.
    r = st[GEN ** 4]
    dr = StackBuf(1)
    hint_decompose_digits_exponent(dr, r, 7, 1, 4, 0)
    rho = dr[0]
    assert log(rho) < 16
    o, jn, em = bs_take_ro(src, x, ln, rho)
    ns = bs_feed(st, o, jn, em, ln, rho)
    return ns


def bs_selv(s: Const):
    # The metadata's selector of shift s.
    return const(BS_SHSEL[s] * Y_TOWER)


def bs_sigbuf():
    # The cells a signature's check writes it to: o, 3,116 cells from the signature's first byte, with the four cells
    # before them and the two after them zero (what a stream reads around them, and the check's own zeros).
    bg = HeapBuf(3122)
    for i in unroll(0, 4):
        bg[GEN ** i] = 0
    bg[GEN ** 3120] = 0
    bg[GEN ** 3121] = 0
    return bg * GEN ** 4


def bs_feed_sig(st, o):
    # The stream st after the 49,856 bytes of the signature in the cells o (bs_sigbuf): a new state, as bs_feed's.
    # With r bytes waiting, z = ceil(r / 16) and s = 16 z - r, byte s + b of the cells B = o / g^z is zero for b < r
    # and the signature's byte b - r from there, so block i of the stream's next bytes is its waiting bytes (block 0
    # only) XOR the 64 bytes of B's cells 4 i .. 4 i + 4 from byte s: the instruction's shift, no byte realigned.
    # The bytes left waiting are the signature's last, taken as cells by bs_take.
    ns = HeapBuf(BS_SW)
    r = st[GEN ** 4]
    # r + 15 = 16 z + l, s = 15 - l.
    u = r * GEN ** 15
    dz = StackBuf(1)
    hint_decompose_digits_exponent(dz, u, 7, 1, 3, 4)
    zg = dz[0]
    dl = StackBuf(1)
    hint_decompose_digits_exponent(dl, u, 7, 1, 4, 0)
    lg = dl[0]
    assert log(lg) < 16
    # z <= 4: at most 64 bytes wait, so a block reads no cell before the four zero cells.
    assert log(zg) < 5
    assert bs_p16(zg) * lg == u
    sg = GEN ** 15 / lg
    assert log(sg) < 16
    bw = o / zg
    # T = r + 49,856 bytes from the block's start: nb = (T - 1) >> 6 blocks compressed, r' = T - 64 nb wait.
    t1 = r * GEN ** 49855
    dn = StackBuf(1)
    hint_decompose_digits_exponent(dn, t1, 20, 1, 14, 6)
    nbg = dn[0]
    assert log(nbg) < 16384
    rm = t1 / bs_p64(nbg)
    assert log(rm) < 64
    # The chunks completed: m = (b + nb) >> 4, b the blocks the current chunk has.
    bc0 = st[GEN ** 5] * nbg
    dm = StackBuf(1)
    hint_decompose_digits_exponent(dm, bc0, 20, 1, 12, 4)
    mg = dm[0]
    assert log(mg) < 4096
    bm = bc0 / bs_p16(mg)
    assert log(bm) < 16
    nb1 = nbg * GEN
    cvs = HeapBuf(nb1 * nb1)
    bp = HeapBuf(nb1)
    bc = HeapBuf(nb1)
    ch = HeapBuf(mg * mg * GEN ** 2)
    m1 = mg * GEN
    m2 = m1 * m1
    m4 = m2 * m2
    m8 = m4 * m4
    stk = HeapBuf(m8 * m8 * m8 * m4 * m2)
    lb = HeapBuf(4)
    mdx = match(log(sg), range(0, 16), lambda s: bs_selv(s))
    n0 = st[GEN ** 8]
    # Block 0: its message is the waiting block (its bytes past r zero).
    pos0 = st[GEN ** 5]
    f0 = HeapBuf(2)
    if pos0 == 1:
        f0[1] = 1
    else:
        f0[1] = 0
    if pos0 == GEN ** 15:
        f0[GEN] = 2
    else:
        f0[GEN] = 0
    md0 = (64 + (f0[1] + f0[GEN]) * TWO_32) * Y_TOWER + TAB[n0] + mdx
    cv0 = StackBuf(2)
    cv0[0] = st[GEN ** 6]
    cv0[1] = st[GEN ** 7]
    w0 = StackBuf(2)
    w0[0] = bw[1]
    w0[1] = bw[GEN]
    x0 = StackBuf(2)
    x0[0] = bw[GEN ** 2]
    x0[1] = bw[GEN ** 3]
    y0 = StackBuf(2)
    y0[0] = bw[GEN ** 4]
    y0[1] = 0
    m0 = StackBuf(4)
    for i in unroll(0, 4):
        m0[i] = st[GEN ** i]
    nx0 = StackBuf(2)
    blake3(m0[0:2], m0[2:4], cv0, md0, nx0, x=x0, y=y0, w=w0)
    if pos0 == GEN ** 15:
        cvs[GEN ** 2] = B3_IV0
        cvs[GEN ** 3] = B3_IV1
        bp[GEN] = 1
        bc[GEN] = n0 * GEN
        ch[1] = nx0[0]
        ch[GEN] = nx0[1]
    else:
        cvs[GEN ** 2] = nx0[0]
        cvs[GEN ** 3] = nx0[1]
        bp[GEN] = pos0 * GEN
        bc[GEN] = n0
    # Blocks 1 on: the message is zero, the block is the shifted cells alone.
    for jg in mul_range(1, nbg / GEN):
        ig = jg * GEN
        i2 = ig * ig
        blk = bw * i2 * i2
        pos = bp[ig]
        chk = bc[ig]
        fl = HeapBuf(2)
        if pos == 1:
            fl[1] = 1
        else:
            fl[1] = 0
        if pos == GEN ** 15:
            fl[GEN] = 2
        else:
            fl[GEN] = 0
        md = (64 + (fl[1] + fl[GEN]) * TWO_32) * Y_TOWER + TAB[chk] + mdx
        cv = StackBuf(2)
        cv[0] = cvs[i2]
        cv[1] = cvs[i2 * GEN]
        wb = StackBuf(2)
        wb[0] = blk[1]
        wb[1] = blk[GEN]
        xb = StackBuf(2)
        xb[0] = blk[GEN ** 2]
        xb[1] = blk[GEN ** 3]
        yz = StackBuf(3)
        yz[0] = blk[GEN ** 4]
        yz[1] = 0
        yz[2] = 0
        nx = StackBuf(2)
        blake3(yz[1:3], yz[1:3], cv, md, nx, x=xb, y=yz[0:2], w=wb)
        if pos == GEN ** 15:
            cvs[i2 * GEN ** 2] = B3_IV0
            cvs[i2 * GEN ** 3] = B3_IV1
            bp[ig * GEN] = 1
            bc[ig * GEN] = chk * GEN
            q = chk / n0
            q2 = q * q
            ch[q2] = nx[0]
            ch[q2 * GEN] = nx[1]
        else:
            cvs[i2 * GEN ** 2] = nx[0]
            cvs[i2 * GEN ** 3] = nx[1]
            bp[ig * GEN] = pos * GEN
            bc[ig * GEN] = chk
    assert bc[nbg] == n0 * mg
    # The chunks pushed, as bs_feed's.
    for l in unroll(0, 30):
        stk[GEN ** l] = st[GEN ** (9 + l)]
    for qg in mul_range(1, mg):
        q2 = qg * qg
        q4 = q2 * q2
        q8 = q4 * q4
        q16 = q8 * q8
        sv = stk * q16 * q8 * q4 * q2
        nv = sv * GEN ** 30
        c0 = ch[q2]
        c1 = ch[q2 * GEN]
        f = 1
        for l in unroll(0, BS_SLOTS):
            b = sv[GEN ** l]
            s0 = sv[GEN ** (10 + 2 * l)]
            s1 = sv[GEN ** (11 + 2 * l)]
            pm = StackBuf(4)
            pm[0] = s0
            pm[1] = s1
            pm[2] = c0
            pm[3] = c1
            iv = StackBuf(2)
            iv[0] = B3_IV0
            iv[1] = B3_IV1
            pr = StackBuf(2)
            blake3(pm[0:2], pm[2:4], iv, BS_MD_PARENT, pr)
            fb = f * b
            pl = f + fb
            nv[GEN ** l] = b + f
            nv[GEN ** (10 + 2 * l)] = (1 + f) * s0 + pl * c0
            nv[GEN ** (11 + 2 * l)] = (1 + f) * s1 + pl * c1
            c0 = c0 + fb * (pr[0] + c0)
            c1 = c1 + fb * (pr[1] + c1)
            f = fb
        assert f == 0
    # The bytes left waiting: the signature's last r', as cells from its byte 49,856 - r', the last cut after its
    # bytes, zero cells after it.
    rn = rm * GEN
    tl, tn, te = bs_take(o, GEN ** 49856 / rn, rn, 1)
    tm = tn / GEN
    for jg in mul_range(1, tm):
        lb[jg] = tl[jg]
    lb[tm] = bs_merge(tl[tm], 0, te * GEN)
    lz = lb * tn
    zn = GEN ** 4 / tn
    assert log(zn) < 4
    for jg in mul_range(1, zn):
        lz[jg] = 0
    for i in unroll(0, 4):
        ns[GEN ** i] = lb[GEN ** i]
    ns[GEN ** 4] = rn
    ns[GEN ** 5] = bp[nbg]
    n2 = nbg * nbg
    ns[GEN ** 6] = cvs[n2]
    ns[GEN ** 7] = cvs[n2 * GEN]
    ns[GEN ** 8] = bc[nbg]
    mq2 = mg * mg
    mq4 = mq2 * mq2
    mq8 = mq4 * mq4
    mv = stk * mq8 * mq8 * mq8 * mq4 * mq2
    for l in unroll(0, 30):
        ns[GEN ** (9 + l)] = mv[GEN ** l]
    return ns


def bs_final(st):
    # The stream's digest: its waiting block, the chunk's last (CHUNK_END; CHUNK_START when the chunk has no other;
    # ROOT when no chunk precedes it), then the slots whose bits are set, lowest first, ROOT on the highest.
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
    above = StackBuf(BS_SLOTS)
    above[BS_SLOTS - 1] = 0
    for i in unroll(1, BS_SLOTS):
        hb = st[GEN ** (9 + BS_SLOTS - i)]
        above[BS_SLOTS - 1 - i] = above[BS_SLOTS - i] + hb + above[BS_SLOTS - i] * hb
    c0 = c[0]
    c1 = c[1]
    for l in unroll(0, BS_SLOTS):
        b = st[GEN ** (9 + l)]
        rt = b * (1 + above[l])
        pm = StackBuf(4)
        pm[0] = st[GEN ** (19 + 2 * l)]
        pm[1] = st[GEN ** (20 + 2 * l)]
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


# ================================================================== main
