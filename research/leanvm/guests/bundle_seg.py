# Research build: the acceptance bundle's facts, decoded as Core decodes it, across segment proofs (DSM no-walk credit,
# step 5). The reference is crates/vault_step/src/bundle_stream.rs; this file is its program.
#
# Coordinates (under 2^20: a bundle is under 1 MiB). The bundle's address hashes M = tag || 0 || bundle, the tag and its zero byte 32 bytes, so bundle byte
# j is byte 32 + j of M and M's cells are the bundle's at cell alignment. A position is a byte of M, carried as g^x.
# The cells a segment reads are M's cells from its first, given as one array; byte y of M is byte y mod 16 of the
# array's cell y div 16 (counted from the segment's first cell).
#
# Streams. Every hash the decode computes over bundle bytes is a BLAKE3 stream with its state explicit, so a segment
# can stop anywhere and the next go on: the address, the receipt's commitment, a signature's digest, an EK step's
# address. A stream absorbs any byte range of any cell array at any alignment (bs_absorb): the range's cells are
# realigned to the stream's own cells (bs_realign, one arm per alignment, every byte range-checked once), its first
# cell merged with the stream's partial cell and its last cell cut at the range's end (bs_merge), and every whole block
# compressed except a last one no byte follows (BLAKE3's own rule: a block is compressed once a byte follows it).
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
# A parent's metadata: 64 bytes, PARENT (4); its root's: PARENT | ROOT (12).
BS_MD_PARENT = (64 + 4 * TWO_32) * Y_TOWER
BS_MD_ROOT = (64 + 12 * TWO_32) * Y_TOWER


# ======================================================================== bundle segments: functions

def bs_table():
    # T[g^w] = w as a bit pattern, w < 4096: a byte or a 12-bit window, by its range check.
    t = HeapBuf(4096)
    for w in unroll(0, 4096):
        t[GEN ** w] = w
    return t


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
def bs_piece(tab, u, start: Const, nbits: Const):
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
        acc = acc + tab[wi] * GEN ** (12 * i)
    if const(nbits % 12 != 0):
        # The pieces are whole bytes, so a short window is 4 or 8 bits.
        wl = w[nbits // 12]
        if const(nbits % 12 == 4):
            assert log(wl) < 16
        if const(nbits % 12 == 8):
            assert log(wl) < 256
        acc = acc + tab[wl] * GEN ** (12 * (nbits // 12))
    return acc


@inline
def bs_split(tab, u, k: Const):
    # The cell u, 0 < k < 8, in three pieces at bytes k and k + 8: F its first k bytes, M the next 8, T the last 8 - k,
    # each from bit 0. Every byte is range-checked once, and the pieces rebuild u.
    f = bs_piece(tab, u, 0, 8 * k)
    ml = bs_piece(tab, u, 8 * k, 64 - 8 * k)
    mh = bs_piece(tab, u, 64, 8 * k)
    t = bs_piece(tab, u, 64 + 8 * k, 64 - 8 * k)
    assert f + ml * GEN ** (8 * k) + Y_TOWER * (mh + t * GEN ** (8 * k)) == u
    m = ml + mh * GEN ** (64 - 8 * k)
    return f, m, t


def bs_rk(tab, src, dst, jn, k: Const, high: Const):
    # dst[j] for g^j < jn: the 16 bytes from byte 8 * high + k of src cell j, 0 < k < 8. Each src cell is split once;
    # its M and T pass to the next iteration through cm and ct.
    cm = HeapBuf(jn * GEN)
    ct = HeapBuf(jn * GEN)
    f0, m0, t0 = bs_split(tab, src[1], k)
    cm[1] = m0
    ct[1] = t0
    for jg in mul_range(1, jn):
        f1, m1, t1 = bs_split(tab, src[jg * GEN], k)
        lo = ct[jg] + f1 * GEN ** (64 - 8 * k)
        if const(high == 0):
            dst[jg] = cm[jg] + Y_TOWER * lo
        else:
            dst[jg] = lo + Y_TOWER * m1
        cm[jg * GEN] = m1
        ct[jg * GEN] = t1
    return


def bs_realign(tab, src, dst, jn, s: Const):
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
        bs_rk(tab, src, dst, jn, s % 8, s // 8)
    return 1


@inline
def bs_bytes(tab, u):
    # The 16 bytes of the cell u as patterns, each range-checked, rebuilding it.
    d = StackBuf(16)
    hint_windows_exponent(d, u, 0, 8, 16, 0)
    p = StackBuf(16)
    lo = 0
    hi = 0
    for k in unroll(0, 16):
        dk = d[k]
        assert log(dk) < 256
        p[k] = tab[dk]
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


def bs_merge(tab, a, b, tg):
    # The cell of a's bytes below t and b's from t on, tg = g^t, t <= 16. The bytes of a + b are taken once: a's
    # first t bytes are b's plus theirs.
    assert log(tg) < 17
    p = bs_bytes(tab, a + b)
    v = match(log(tg), range(0, 17), lambda t: bs_prefix(p, t))
    return b + v


def bs_take(tab, src, x, ln, rho):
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
    done = match(log(sg), range(0, 16), lambda s: bs_realign(tab, src * cg, o, jn, s))
    return o, jn, em


def bs_feed(tab, st, o, jn, em, ln, rho):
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
        ar[1] = bs_merge(tab, pbc, bs_merge(tab, o[1], 0, em * GEN), rho)
    else:
        ar[1] = bs_merge(tab, pbc, o[1], rho)
        for jg in mul_range(GEN, jm):
            ar[jg] = o[jg]
        ar[jm] = bs_merge(tab, o[jm], 0, em * GEN)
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
        md = (64 + (fl[1] + fl[GEN]) * TWO_32) * Y_TOWER + tab[chk]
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


def bs_absorb(tab, st, src, x, ln):
    # The stream st after the bytes [x, x + L) of the cells src, ln = g^L, L >= 1: a new state.
    r = st[GEN ** 4]
    dr = StackBuf(1)
    hint_decompose_digits_exponent(dr, r, 7, 1, 4, 0)
    rho = dr[0]
    assert log(rho) < 16
    o, jn, em = bs_take(tab, src, x, ln, rho)
    ns = bs_feed(tab, st, o, jn, em, ln, rho)
    return ns


def bs_final(tab, st):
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
    md = (tab[r] + (2 + fl[1] + fl[GEN]) * TWO_32) * Y_TOWER + tab[n]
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
