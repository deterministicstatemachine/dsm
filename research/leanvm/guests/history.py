# A register's authenticated history: one append, proven (owner, 2026-12-11). The reference is
# crates/vault_step/src/history.rs; the leaf, node and root are its own.
#
# An entry is eleven cells: the network, genesis and device (two cells each), the position cell, the claim and the
# root after (two cells each). Its leaf is BLAKE3(tag || 0 || the entry's cells), three compressions of one chunk.
# A node is one compression of (left || right) flagged PARENT; the MMR's root is one of (bag || count || 0) flagged
# PARENT | ROOT.
#
# The position's binary digits are hinted and pinned Boolean, and rebuild the position cell (sixteen hex digits, the
# k-th times g^(4k)), so the digits are the position's own.
#
# The fixed tree's height follows the positions it holds (`history::height`): 32 levels while every position is
# below 2^32, 64 (every u64, Core's economic position) from position 2^32 on. A history below 2^32 has the root it
# always had; the append at 2^32 widens the tree, the root before standing under 32 empty subtrees.
from snark_lib import *

Y_TOWER = 18446744073709551616
TWO_32 = 4294967296
B3_IV0 = B3_IV0_PLACEHOLDER
B3_IV1 = B3_IV1_PLACEHOLDER
# The tag and its zero byte: one cell.
HX_TAG = HX_TAG_PLACEHOLDER
# Which accumulator: 0 the MMR, 1 the fixed tree.
HX_KIND = HX_KIND_PLACEHOLDER
HX_DEPTH = 32
# The fixed tree's height from position 2^32 on: every u64.
HX_TOP = 64
# The fixed tree's empty subtree of each height 0 .. 64, two cells each.
HX_EMPTY = HX_EMPTY_PLACEHOLDER
HX_MD_START = (64 + TWO_32) * Y_TOWER
HX_MD_MID = 64 * Y_TOWER
HX_MD_LAST = (64 + 10 * TWO_32) * Y_TOWER
HX_MD_NODE = (64 + 4 * TWO_32) * Y_TOWER
HX_MD_TOP = (64 + 12 * TWO_32) * Y_TOWER

# ======================================================================== history: functions


def hx_compress(a0, a1, b0, b1, md):
    # One compression from the IV of the 64 bytes (a0, a1, b0, b1).
    m = StackBuf(4)
    m[0] = a0
    m[1] = a1
    m[2] = b0
    m[3] = b1
    cv = StackBuf(2)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    o = StackBuf(2)
    blake3(m[0:2], m[2:4], cv, md, o)
    return o[0], o[1]


def hx_node(l0, l1, r0, r1):
    a, b = hx_compress(l0, l1, r0, r1, HX_MD_NODE)
    return a, b


def hx_leaf(e):
    # BLAKE3(tag || 0 || e's eleven cells): 192 bytes, three blocks of one chunk.
    m = StackBuf(12)
    m[0] = HX_TAG
    for i in unroll(0, 11):
        m[1 + i] = e[GEN ** i]
    c0 = StackBuf(2)
    c0[0] = B3_IV0
    c0[1] = B3_IV1
    c1 = StackBuf(2)
    blake3(m[0:2], m[2:4], c0, HX_MD_START, c1)
    c2 = StackBuf(2)
    blake3(m[4:6], m[6:8], c1, HX_MD_MID, c2)
    c3 = StackBuf(2)
    blake3(m[8:10], m[10:12], c2, HX_MD_LAST, c3)
    return c3[0], c3[1]


def hx_bits(q):
    # q's 32 binary digits, low first, each pinned Boolean; they rebuild q's position cell.
    b = HeapBuf(32)
    hint_witness(b[0:32], "hx_bits")
    for l in unroll(0, 32):
        b[GEN ** l] = b[GEN ** l] * b[GEN ** l]
    p = 0
    for k in unroll(0, 8):
        p = p + (b[GEN ** (4 * k)] + b[GEN ** (4 * k + 1)] * 2 + b[GEN ** (4 * k + 2)] * 4 + b[GEN ** (4 * k + 3)] * 8) * GEN ** (4 * k)
    assert p == q
    return b


def hx_fixed(e, h0, h1):
    # Position q's leaf, empty under the root before (h0, h1); the same siblings give the root after. Below 2^32 the
    # tree has 32 levels, from 2^32 on 64: the prover says which, and each reading pins it (`hx_fixed32` rebuilds q
    # from 32 digits, `hx_fixed64` requires a digit at or above 2^32).
    hi = hint_witness("hx_hi")
    assert hi * hi == hi
    r = StackBuf(2)
    if hi == 0:
        a, b = hx_fixed32(e, h0, h1)
        r[0] = a
        r[1] = b
    else:
        a, b = hx_fixed64(e, h0, h1)
        r[0] = a
        r[1] = b
    return r[0], r[1]


def hx_bits64(q):
    # q's 64 binary digits, low first, each pinned Boolean; they rebuild q's position cell, and one at or above 2^32
    # is set.
    b = HeapBuf(64)
    hint_witness(b[0:64], "hx_bits64")
    for l in unroll(0, 64):
        b[GEN ** l] = b[GEN ** l] * b[GEN ** l]
    lo = 0
    for k in unroll(0, 8):
        lo = lo + (b[GEN ** (4 * k)] + b[GEN ** (4 * k + 1)] * 2 + b[GEN ** (4 * k + 2)] * 4 + b[GEN ** (4 * k + 3)] * 8) * GEN ** (4 * k)
    up = 0
    for k in unroll(8, 16):
        up = up + (b[GEN ** (4 * k)] + b[GEN ** (4 * k + 1)] * 2 + b[GEN ** (4 * k + 2)] * 4 + b[GEN ** (4 * k + 3)] * 8) * GEN ** (4 * k)
    assert up != 0
    assert lo + up == q
    return b


def hx_fixed64(e, h0, h1):
    # Position q >= 2^32 in the tree of 64 levels. The root before is of 64 levels too, but at q = 2^32, where it is
    # the 32-level tree over positions below 2^32: widened, that root under the empty subtrees of heights 32 .. 63.
    q = e[GEN ** 6]
    b = hx_bits64(q)
    s = HeapBuf(2 * HX_TOP)
    hint_witness(s[0 : 2 * HX_TOP], "hx_sib")
    tg = StackBuf(2)
    if q == GEN ** 32:
        w = StackBuf(2 * HX_DEPTH + 2)
        w[0] = h0
        w[1] = h1
        for l in unroll(0, HX_TOP - HX_DEPTH):
            t0, t1 = hx_node(w[2 * l], w[2 * l + 1], HX_EMPTY[2 * (HX_DEPTH + l)], HX_EMPTY[2 * (HX_DEPTH + l) + 1])
            w[2 * l + 2] = t0
            w[2 * l + 3] = t1
        tg[0] = w[2 * HX_DEPTH]
        tg[1] = w[2 * HX_DEPTH + 1]
    else:
        tg[0] = h0
        tg[1] = h1
    o = StackBuf(2 * HX_TOP + 2)
    n = StackBuf(2 * HX_TOP + 2)
    o[0] = 0
    o[1] = 0
    t0, t1 = hx_leaf(e)
    n[0] = t0
    n[1] = t1
    for l in unroll(0, HX_TOP):
        bl = b[GEN ** l]
        s0 = s[GEN ** (2 * l)]
        s1 = s[GEN ** (2 * l + 1)]
        x0 = o[2 * l] + s0
        x1 = o[2 * l + 1] + s1
        t0, t1 = hx_node(o[2 * l] + bl * x0, o[2 * l + 1] + bl * x1, s0 + bl * x0, s1 + bl * x1)
        o[2 * l + 2] = t0
        o[2 * l + 3] = t1
        y0 = n[2 * l] + s0
        y1 = n[2 * l + 1] + s1
        t0, t1 = hx_node(n[2 * l] + bl * y0, n[2 * l + 1] + bl * y1, s0 + bl * y0, s1 + bl * y1)
        n[2 * l + 2] = t0
        n[2 * l + 3] = t1
    assert o[2 * HX_TOP] == tg[0]
    assert o[2 * HX_TOP + 1] == tg[1]
    return n[2 * HX_TOP], n[2 * HX_TOP + 1]


def hx_fixed32(e, h0, h1):
    # Position q < 2^32's leaf, empty under the root before (h0, h1); the same 32 siblings give the root after.
    b = hx_bits(e[GEN ** 6])
    s = HeapBuf(64)
    hint_witness(s[0:64], "hx_sib")
    o = StackBuf(2 * HX_DEPTH + 2)
    n = StackBuf(2 * HX_DEPTH + 2)
    o[0] = 0
    o[1] = 0
    t0, t1 = hx_leaf(e)
    n[0] = t0
    n[1] = t1
    for l in unroll(0, HX_DEPTH):
        bl = b[GEN ** l]
        s0 = s[GEN ** (2 * l)]
        s1 = s[GEN ** (2 * l + 1)]
        x0 = o[2 * l] + s0
        x1 = o[2 * l + 1] + s1
        t0, t1 = hx_node(o[2 * l] + bl * x0, o[2 * l + 1] + bl * x1, s0 + bl * x0, s1 + bl * x1)
        o[2 * l + 2] = t0
        o[2 * l + 3] = t1
        y0 = n[2 * l] + s0
        y1 = n[2 * l + 1] + s1
        t0, t1 = hx_node(n[2 * l] + bl * y0, n[2 * l + 1] + bl * y1, s0 + bl * y0, s1 + bl * y1)
        n[2 * l + 2] = t0
        n[2 * l + 3] = t1
    assert o[2 * HX_DEPTH] == h0
    assert o[2 * HX_DEPTH + 1] == h1
    return n[2 * HX_DEPTH], n[2 * HX_DEPTH + 1]


# ======================================================================== history: benchmark


def hx_mmr(e, h0, h1):
    # Position q appended to the MMR over positions 1 .. q - 1 whose root is (h0, h1). With c the digits of q and t
    # its lowest set digit: below t, q - 1 has a peak at every height, each merged into the carry (the new leaf);
    # at t the carry is a new peak; above t the peaks are q's set digits, the same before and after. Both bags are
    # made low to high, each higher peak the left child; the hinted peaks are the ones before, lowest first.
    c = hx_bits(e[GEN ** 6])
    bl = StackBuf(33)
    cy = StackBuf(66)
    ob = StackBuf(66)
    ost = StackBuf(33)
    nb = StackBuf(66)
    nst = StackBuf(33)
    d = StackBuf(32)
    bl[0] = 1
    t0, t1 = hx_leaf(e)
    cy[0] = t0
    cy[1] = t1
    ob[0] = 0
    ob[1] = 0
    ost[0] = 0
    nb[0] = 0
    nb[1] = 0
    nst[0] = 0
    for l in unroll(0, 32):
        if bl[l] == 1:
            if c[GEN ** l] == 1:
                # t: no peak before; the carry is the new peak, the lowest of the new bag.
                d[l] = 0
                bl[l + 1] = 0
                ob[2 * l + 2] = ob[2 * l]
                ob[2 * l + 3] = ob[2 * l + 1]
                ost[l + 1] = ost[l]
                cy[2 * l + 2] = cy[2 * l]
                cy[2 * l + 3] = cy[2 * l + 1]
                nb[2 * l + 2] = cy[2 * l]
                nb[2 * l + 3] = cy[2 * l + 1]
                nst[l + 1] = 1
            else:
                # Below t: the peak before is bagged into the old bag and merged into the carry.
                pk = StackBuf(2)
                hint_witness(pk, "hx_peak")
                d[l] = 1
                bl[l + 1] = 1
                if ost[l] == 1:
                    t0, t1 = hx_node(pk[0], pk[1], ob[2 * l], ob[2 * l + 1])
                    ob[2 * l + 2] = t0
                    ob[2 * l + 3] = t1
                else:
                    ob[2 * l + 2] = pk[0]
                    ob[2 * l + 3] = pk[1]
                ost[l + 1] = 1
                t0, t1 = hx_node(pk[0], pk[1], cy[2 * l], cy[2 * l + 1])
                cy[2 * l + 2] = t0
                cy[2 * l + 3] = t1
                nb[2 * l + 2] = nb[2 * l]
                nb[2 * l + 3] = nb[2 * l + 1]
                nst[l + 1] = nst[l]
        else:
            bl[l + 1] = 0
            cy[2 * l + 2] = cy[2 * l]
            cy[2 * l + 3] = cy[2 * l + 1]
            if c[GEN ** l] == 1:
                # Above t, a peak in both: bagged into each.
                pk = StackBuf(2)
                hint_witness(pk, "hx_peak")
                d[l] = 1
                if ost[l] == 1:
                    t0, t1 = hx_node(pk[0], pk[1], ob[2 * l], ob[2 * l + 1])
                    ob[2 * l + 2] = t0
                    ob[2 * l + 3] = t1
                else:
                    ob[2 * l + 2] = pk[0]
                    ob[2 * l + 3] = pk[1]
                ost[l + 1] = 1
                t0, t1 = hx_node(pk[0], pk[1], nb[2 * l], nb[2 * l + 1])
                nb[2 * l + 2] = t0
                nb[2 * l + 3] = t1
                nst[l + 1] = 1
            else:
                d[l] = 0
                ob[2 * l + 2] = ob[2 * l]
                ob[2 * l + 3] = ob[2 * l + 1]
                ost[l + 1] = ost[l]
                nb[2 * l + 2] = nb[2 * l]
                nb[2 * l + 3] = nb[2 * l + 1]
                nst[l + 1] = nst[l]
    # q >= 1: t was found.
    assert bl[32] == 0
    # The count before, q - 1, from its digits; the bag before is zero bytes when it is empty.
    n = 0
    for k in unroll(0, 8):
        n = n + (d[4 * k] + d[4 * k + 1] * 2 + d[4 * k + 2] * 4 + d[4 * k + 3] * 8) * GEN ** (4 * k)
    r0, r1 = hx_compress(ob[64], ob[65], n, 0, HX_MD_TOP)
    assert r0 == h0
    assert r1 == h1
    a, b = hx_compress(nb[64], nb[65], e[GEN ** 6], 0, HX_MD_TOP)
    return a, b


def hx_append(e, h0, h1):
    # The history root after appending e to the history whose root is (h0, h1).
    if const(HX_KIND == 0):
        a, b = hx_mmr(e, h0, h1)
    else:
        a, b = hx_fixed(e, h0, h1)
    return a, b


# ======================================================================== history: main


def main():
    # One append alone: published, the root before and the root after, compressed as a node flagged ROOT.
    e = HeapBuf(11)
    hint_witness(e[0:11], "hx_entry")
    h = StackBuf(2)
    hint_witness(h, "hx_old")
    a, b = hx_append(e, h[0], h[1])
    p0, p1 = hx_compress(h[0], h[1], a, b, HX_MD_TOP)
    pub = GEN ** 0
    pub[1] = p0
    pub[GEN] = p1
    return
