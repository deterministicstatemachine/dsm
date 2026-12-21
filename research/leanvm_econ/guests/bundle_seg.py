# Research build: the byte realignment and cell helpers the BLAKE3 streams of the successor evidence's read
# (guests/succ_seg.py), the release's (guests/rel_seg.py) and the merge (guests/econ_final.py) take in: a range of
# bytes held in cells moved to cells of their own alignment (bs_realign, bs_realign_ro, one arm per alignment, every
# byte range-checked once), a cell's bytes (bs_bytes), a cell's prefix (bs_prefix) and merge (bs_merge), the cells a
# signature's check writes it to (bs_sigbuf). The file keeps its first consumer's name: until 2026-12-13 it also held
# the acceptance bundle's decode, and until 2026-12-21 the bundle's own stream feed (bs_absorb, bs_feed, bs_final),
# which no proof takes.
from snark_lib import *

Y_TOWER = 18446744073709551616
TWO_32 = 4294967296
B3_IV0 = B3_IV0_PLACEHOLDER
B3_IV1 = B3_IV1_PLACEHOLDER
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


# ================================================================== main
